"""End-to-end integration tests for RHEL/clone/Fedora, firewalld, dnf, and SELinux."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    EncodedStringIO,
    MockRunner,
    assert_dir_mode,
    assert_file_mode,
    assert_no_secrets_leaked,
    assert_pure_ascii_7bit,
    assert_tree_permissions,
    make_standard_runner,
    make_system_adapter,
)
from wg_setup.cli import main  # noqa: E402
from wg_setup.config import load_server_config_file  # noqa: E402
from wg_setup.crypto import read_secure_file  # noqa: E402
from wg_setup.models import ExitCode, REDACTED_VALUE, TunnelMode  # noqa: E402
from wg_setup.system import CommandResult, SystemAdapter, SystemPaths  # noqa: E402


def _seed_firewalld_dir(paths: SystemPaths, *, zone: str = "public") -> Path:
    """Create an isolated 0750 /etc/firewalld tree with 0644 zone XML and 0640 .xml.old."""
    fwd_dir = paths.firewalld_dir
    zones_dir = fwd_dir / "zones"
    zones_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(fwd_dir, 0o750)
    os.chmod(zones_dir, 0o750)
    zone_xml = zones_dir / f"{zone}.xml"
    zone_xml.write_text("<zone>orig</zone>\n", encoding="utf-8")
    os.chmod(zone_xml, 0o644)
    zone_old_xml = zones_dir / f"{zone}.xml.old"
    zone_old_xml.write_text("<zone>orig-old</zone>\n", encoding="utf-8")
    os.chmod(zone_old_xml, 0o640)
    return zone_xml


def _extract_secrets_from_client_conf(text: str) -> list[str]:
    """Extract raw PrivateKey and PresharedKey values from a WireGuard client config."""
    extracted: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";", "[")) or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        if key.strip().lower() in ("privatekey", "presharedkey"):
            secret = val.strip()
            if secret:
                extracted.append(secret)
    return extracted


class TestRhelFedoraE2E(unittest.TestCase):
    def _assert_firewalld_tree_modes(
        self,
        paths: SystemPaths,
        *,
        zone: str = "public",
        expect_policies: bool = True,
    ) -> None:
        """Verify preserved /etc/firewalld directory (0750) and zone file (0644/0640) modes."""
        assert_dir_mode(paths.firewalld_dir, 0o750)
        assert_dir_mode(paths.firewalld_dir / "zones", 0o750)
        if expect_policies:
            assert_dir_mode(paths.firewalld_dir / "policies", 0o750)
        else:
            self.assertFalse((paths.firewalld_dir / "policies").exists())
        zone_xml = paths.firewalld_dir / "zones" / f"{zone}.xml"
        zone_old_xml = paths.firewalld_dir / "zones" / f"{zone}.xml.old"
        assert_file_mode(zone_xml, 0o644)
        assert_file_mode(zone_old_xml, 0o640)
        self.assertEqual(zone_old_xml.read_text(encoding="utf-8"), "<zone>orig-old</zone>\n")

    def _assert_peer_lifecycle_and_remove(
        self,
        sys_adapter: SystemAdapter,
        runner: MockRunner,
        *,
        peer_name: str,
        server_private_key: str,
        expected_post_up: list[str],
        expected_post_down: list[str],
    ) -> list[str]:
        """Exercise peer list, show (masked/revealed), qr, and remove; return extracted peer secrets."""
        cfg_dir = sys_adapter.paths.default_config_dir
        cfg_path = cfg_dir / "wg0.conf"
        client_path = cfg_dir / "clients" / f"{peer_name}.conf"
        client_text = read_secure_file(client_path)
        peer_secrets = _extract_secrets_from_client_conf(client_text)
        self.assertEqual(len(peer_secrets), 2)

        out_l, err_l = EncodedStringIO(), EncodedStringIO()
        self.assertEqual(
            main(
                ["peer", "list"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_l,
                stderr=err_l,
                env={},
            ),
            int(ExitCode.OK),
        )
        self.assertIn(peer_name, out_l.getvalue())
        assert_pure_ascii_7bit(out_l.getvalue())
        assert_no_secrets_leaked(out_l.getvalue() + err_l.getvalue(), server_private_key, *peer_secrets)

        out_s, err_s = EncodedStringIO(), EncodedStringIO()
        self.assertEqual(
            main(
                ["peer", "show", peer_name],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_s,
                stderr=err_s,
                env={},
            ),
            int(ExitCode.OK),
        )
        self.assertIn(REDACTED_VALUE, out_s.getvalue())
        assert_pure_ascii_7bit(out_s.getvalue() + err_s.getvalue())
        assert_no_secrets_leaked(out_s.getvalue() + err_s.getvalue(), server_private_key, *peer_secrets)

        out_sr, err_sr = EncodedStringIO(), EncodedStringIO()
        self.assertEqual(
            main(
                ["peer", "show", peer_name, "--non-interactive", "--reveal-secrets"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_sr,
                stderr=err_sr,
                env={},
            ),
            int(ExitCode.OK),
        )
        for secret in peer_secrets:
            self.assertIn(secret, out_sr.getvalue())
        self.assertNotIn(REDACTED_VALUE, out_sr.getvalue())
        assert_no_secrets_leaked(err_sr.getvalue(), server_private_key, *peer_secrets)
        assert_no_secrets_leaked(out_sr.getvalue(), server_private_key)

        runner.calls.clear()
        out_q, err_q = EncodedStringIO(), EncodedStringIO()
        rc_q = main(
            ["peer", "qr", peer_name, "--non-interactive", "--qr-format", "ascii"],
            system=sys_adapter,
            stdin=EncodedStringIO("", is_tty=False),
            stdout=out_q,
            stderr=err_q,
            env={},
        )
        self.assertEqual(rc_q, int(ExitCode.OK), err_q.getvalue())
        self.assertEqual(out_q.getvalue().strip(), "### QR-ASCII ###")
        self.assertIn("[WARN] QR encodes client PrivateKey", err_q.getvalue())
        assert_pure_ascii_7bit(out_q.getvalue())
        assert_pure_ascii_7bit(err_q.getvalue())
        qr_calls = [c for c in runner.calls if c.args and c.args[0] == "qrencode"]
        self.assertEqual(len(qr_calls), 1)
        self.assertEqual(qr_calls[0].args, ("qrencode", "-t", "ASCII"))
        self.assertTrue(qr_calls[0].redact_input)
        self.assertEqual(qr_calls[0].input_text, client_text)
        assert_no_secrets_leaked(out_q.getvalue() + err_q.getvalue(), server_private_key, *peer_secrets)

        runner.calls.clear()
        runner.captured_files.clear()
        out_r, err_r = EncodedStringIO(), EncodedStringIO()
        rc_r = main(
            ["peer", "remove", peer_name, "--non-interactive", "--yes"],
            system=sys_adapter,
            stdin=EncodedStringIO("", is_tty=False),
            stdout=out_r,
            stderr=err_r,
            env={},
        )
        self.assertEqual(rc_r, int(ExitCode.OK), err_r.getvalue())
        self.assertFalse(client_path.exists())
        rm_cmds = [c.args for c in runner.calls]
        rm_rc = [cmd for cmd in rm_cmds if cmd and cmd[0] == "restorecon"]
        self.assertEqual(rm_rc, [("restorecon", str(cfg_dir), str(cfg_path))])
        rm_sync_calls = [cmd for cmd in rm_cmds if cmd[:3] == ("wg", "syncconf", "wg0")]
        self.assertEqual(len(rm_sync_calls), 1)
        self.assertLess(
            rm_cmds.index(("restorecon", str(cfg_dir), str(cfg_path))),
            rm_cmds.index(rm_sync_calls[0]),
        )
        self.assertFalse(Path(rm_sync_calls[0][3]).exists())
        self.assertEqual(len(runner.captured_files), 1)
        self.assertEqual(runner.captured_files[0][0], rm_sync_calls[0])
        self.assertNotIn("PostUp", runner.captured_files[0][1])
        self.assertNotIn("PostDown", runner.captured_files[0][1])
        srv_after_rm = load_server_config_file(cfg_path, interface_name="wg0", require_metadata=True)
        self.assertEqual(srv_after_rm.peers, [])
        self.assertEqual(srv_after_rm.post_up, expected_post_up)
        self.assertEqual(srv_after_rm.post_down, expected_post_down)
        assert_tree_permissions(cfg_dir)
        assert_no_secrets_leaked(out_r.getvalue() + err_r.getvalue(), server_private_key, *peer_secrets)
        return peer_secrets

    def test_rocky9_active_firewalld_sshd_socket_nft_nat_selinux_full_lifecycle_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            public_xml = _seed_firewalld_dir(paths, zone="public")

            runner = make_standard_runner(
                public_ip="203.0.113.50",
                ext_nic="eth0",
                has_firewalld=True,
                firewalld_active=True,
                firewalld_default_zone="public",
                firewalld_active_zones={"public": ["eth0"], "trusted": []},
                firewalld_dir=paths.firewalld_dir,
                has_nft=True,
                has_iptables=False,
                has_ip6tables=False,
                ssh_ports=(),
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            runner.set_response(
                [
                    "systemctl",
                    "show",
                    "sshd.socket",
                    "-p",
                    "ActiveState",
                    "-p",
                    "UnitFileState",
                    "-p",
                    "Listen",
                ],
                CommandResult(
                    (
                        "systemctl",
                        "show",
                        "sshd.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ),
                    0,
                    "ActiveState=active\nUnitFileState=enabled\nListen=[::]:2222 (Stream)\n",
                    "",
                ),
            )
            sys_adapter = make_system_adapter(
                root,
                runner,
                is_root=True,
                os_id="rocky",
                os_version="9.4",
                ipv6_available=True,
                ssh_ports=(),
            )

            # 1) init --non-interactive --enable-ipv6 (active firewalld + sshd.socket 2222 + nft NAT + restorecon)
            out_i, err_i = EncodedStringIO(), EncodedStringIO()
            rc_i = main(
                ["init", "--non-interactive", "--enable-ipv6", "--endpoint", "203.0.113.50"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_i,
                stderr=err_i,
                env={},
            )
            self.assertEqual(rc_i, int(ExitCode.OK), err_i.getvalue())
            self.assertEqual(out_i.getvalue(), "")
            assert_pure_ascii_7bit(err_i.getvalue())

            cfg_dir = sys_adapter.paths.default_config_dir
            cfg_path = cfg_dir / "wg0.conf"
            assert_tree_permissions(cfg_dir)
            assert_file_mode(sys_adapter.paths.sysctl_conf_path, 0o644)

            srv = load_server_config_file(cfg_path, interface_name="wg0", require_metadata=True)
            self.assertEqual(srv.metadata.tunnel_mode, TunnelMode.FULL)
            self.assertTrue(any("nft add table inet wg_setup_wg0" in line for line in srv.post_up))
            self.assertTrue(any("ip saddr 10.8.0.0/24 masquerade" in line for line in srv.post_up))
            self.assertTrue(any("ip6 saddr fd42:42:42::/64 masquerade" in line for line in srv.post_up))
            assert_no_secrets_leaked(out_i.getvalue() + err_i.getvalue(), srv.private_key)

            init_cmds = [c.args for c in runner.calls]
            # Verify top-priority SSH rich rule (2222, never port 22) and WG port across active zones,
            # dedicated zone/policy, restorecon, reload before wg-quick enable/start, and preserved modes.
            rich_rule_2222 = (
                'rule priority="-32768" port port="2222" protocol="tcp" accept'
            )
            self.assertFalse(any('port="22"' in " ".join(cmd) for cmd in init_cmds))
            for zone_name in ("public", "trusted"):
                self.assertIn(
                    ("firewall-cmd", "--permanent", f"--zone={zone_name}", f"--add-rich-rule={rich_rule_2222}"),
                    init_cmds,
                )
                self.assertIn(
                    ("firewall-cmd", "--permanent", f"--zone={zone_name}", "--add-port=51820/udp"),
                    init_cmds,
                )
            self.assertIn(("firewall-cmd", "--permanent", "--new-zone=wg-setup-wg0"), init_cmds)
            self.assertIn(("firewall-cmd", "--permanent", "--new-policy=wg-fwd-wg0"), init_cmds)
            self.assertIn(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--set-target=ACCEPT"),
                init_cmds,
            )
            reload_idx = init_cmds.index(("firewall-cmd", "--reload"))
            wg_enable_idx = init_cmds.index(("systemctl", "enable", "--now", "wg-quick@wg0"))
            self.assertLess(
                init_cmds.index(("restorecon", "-R", str(paths.firewalld_dir))),
                reload_idx,
            )
            self.assertLess(reload_idx, wg_enable_idx)
            self.assertTrue((paths.firewalld_dir / "zones" / "wg-setup-wg0.xml").is_file())
            self.assertTrue((paths.firewalld_dir / "policies" / "wg-fwd-wg0.xml").is_file())
            public_xml_text = public_xml.read_text(encoding="utf-8")
            self.assertIn("2222", public_xml_text)
            self.assertNotIn('port="22"', public_xml_text)
            self._assert_firewalld_tree_modes(paths, zone="public", expect_policies=True)
            assert_file_mode(paths.firewalld_dir / "zones" / "wg-setup-wg0.xml", 0o644)
            assert_file_mode(paths.firewalld_dir / "policies" / "wg-fwd-wg0.xml", 0o644)

            self.assertIn(
                ("restorecon", str(cfg_dir), str(cfg_path), str(cfg_dir / "clients")),
                init_cmds,
            )
            self.assertIn(("restorecon", str(sys_adapter.paths.sysctl_conf_path)), init_cmds)

            # 2) peer add alice --qr -> restorecon before wg syncconf + QR ASCII output + secrets protected
            runner.calls.clear()
            out_a, err_a = EncodedStringIO(), EncodedStringIO()
            rc_a = main(
                ["peer", "add", "alice", "--non-interactive", "--qr", "--qr-format", "ascii"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_a,
                stderr=err_a,
                env={},
            )
            self.assertEqual(rc_a, int(ExitCode.OK), err_a.getvalue())
            self.assertEqual(out_a.getvalue().strip(), "### QR-ASCII ###")
            alice_path = cfg_dir / "clients" / "alice.conf"
            assert_tree_permissions(cfg_dir)
            pa_cmds = [c.args for c in runner.calls]
            rc_idx = pa_cmds.index(
                ("restorecon", str(cfg_dir), str(cfg_path), str(cfg_dir / "clients"), str(alice_path))
            )
            sync_idx = next(i for i, a in enumerate(pa_cmds) if a[:2] == ("wg", "syncconf"))
            self.assertLess(rc_idx, sync_idx)

            alice_text = read_secure_file(alice_path)
            alice_secrets = _extract_secrets_from_client_conf(alice_text)
            self.assertEqual(len(alice_secrets), 2)
            assert_no_secrets_leaked(out_a.getvalue() + err_a.getvalue(), srv.private_key, *alice_secrets)
            pa_qr_calls = [c for c in runner.calls if c.args and c.args[0] == "qrencode"]
            self.assertEqual(len(pa_qr_calls), 1)
            self.assertEqual(pa_qr_calls[0].args, ("qrencode", "-t", "ASCII"))
            self.assertTrue(pa_qr_calls[0].redact_input)
            self.assertEqual(pa_qr_calls[0].input_text, alice_text)

            # 3) peer list, peer show (masked and --reveal-secrets), peer qr, peer remove
            alice_secrets = self._assert_peer_lifecycle_and_remove(
                sys_adapter,
                runner,
                peer_name="alice",
                server_private_key=srv.private_key,
                expected_post_up=srv.post_up,
                expected_post_down=srv.post_down,
            )

            # 4) Seed bob before init --force -> archive non-empty clients/, idempotent firewalld, preserved modes
            out_b, err_b = EncodedStringIO(), EncodedStringIO()
            rc_b = main(
                ["peer", "add", "bob", "--non-interactive"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_b,
                stderr=err_b,
                env={},
            )
            self.assertEqual(rc_b, int(ExitCode.OK), err_b.getvalue())
            bob_path = cfg_dir / "clients" / "bob.conf"
            bob_text = read_secure_file(bob_path)
            bob_secrets = _extract_secrets_from_client_conf(bob_text)
            self.assertEqual(len(bob_secrets), 2)

            runner.calls.clear()
            out_f, err_f = EncodedStringIO(), EncodedStringIO()
            rc_f = main(
                ["init", "--non-interactive", "--force", "--endpoint", "203.0.113.51"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_f,
                stderr=err_f,
                env={},
            )
            self.assertEqual(rc_f, int(ExitCode.OK), err_f.getvalue())
            self.assertFalse(bob_path.exists())
            archives = list((cfg_dir / "backups").glob("wg0-*"))
            self.assertEqual(len(archives), 1)
            self.assertTrue((archives[0] / "wg0.conf").is_file())
            self.assertTrue((archives[0] / "clients" / "bob.conf").is_file())
            self.assertEqual(read_secure_file(archives[0] / "clients" / "bob.conf"), bob_text)
            force_cmds = [c.args for c in runner.calls]
            self.assertIn(
                ("restorecon", "-R", str(cfg_dir / "backups"), str(archives[0])),
                force_cmds,
            )
            # Idempotency: existing zone/policy/interface/rules queried and reused without redundant creations
            for query_cmd in (
                ("firewall-cmd", "--permanent", "--zone=public", f"--query-rich-rule={rich_rule_2222}"),
                ("firewall-cmd", "--permanent", "--zone=public", "--query-port=51820/udp"),
                ("firewall-cmd", "--permanent", "--get-zones"),
                ("firewall-cmd", "--permanent", "--zone=wg-setup-wg0", "--query-interface=wg0"),
                ("firewall-cmd", "--permanent", "--get-policies"),
                ("firewall-cmd", "--permanent", "--info-policy=wg-fwd-wg0"),
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--query-ingress-zone=wg-setup-wg0"),
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--query-egress-zone=public"),
            ):
                self.assertIn(query_cmd, force_cmds)
            self.assertFalse(
                any(
                    any(
                        tok.startswith(
                            (
                                "--new-zone=",
                                "--new-policy=",
                                "--add-interface=",
                                "--change-interface=",
                                "--add-ingress-zone=",
                                "--add-egress-zone=",
                                "--remove-ingress-zone=",
                                "--remove-egress-zone=",
                                "--set-target=",
                            )
                        )
                        for tok in cmd
                    )
                    for cmd in force_cmds
                )
            )
            self.assertFalse(
                any(
                    cmd[:3] == ("firewall-cmd", "--permanent", "--zone=public")
                    and any(tok.startswith(("--add-rich-rule=", "--add-port=")) for tok in cmd)
                    for cmd in force_cmds
                )
            )
            self.assertLess(
                force_cmds.index(("restorecon", "-R", str(paths.firewalld_dir))),
                force_cmds.index(("firewall-cmd", "--reload")),
            )
            self.assertLess(
                force_cmds.index(("firewall-cmd", "--reload")),
                force_cmds.index(("systemctl", "enable", "--now", "wg-quick@wg0")),
            )
            self._assert_firewalld_tree_modes(paths, zone="public", expect_policies=True)
            assert_tree_permissions(cfg_dir)
            srv_force = load_server_config_file(cfg_path, interface_name="wg0", require_metadata=True)
            assert_no_secrets_leaked(
                out_f.getvalue() + err_f.getvalue(),
                srv.private_key,
                srv_force.private_key,
                *alice_secrets,
                *bob_secrets,
            )

    def test_fedora41_none_to_firewalld_offline_cmd_dnf_auto_install_and_isolation_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            _seed_firewalld_dir(paths, zone="public")

            runner = make_standard_runner(
                public_ip="203.0.113.60",
                ext_nic="eth0",
                wg_installed=False,
                qrencode_installed=False,
                has_firewalld=True,
                firewalld_active=False,
                has_ufw=True,
                has_nft=True,
                has_iptables=True,
                firewalld_dir=paths.firewalld_dir,
                selinux_mode="Enforcing",
                has_restorecon=True,
                ssh_ports=(22,),
            )
            sys_adapter = make_system_adapter(
                root,
                runner,
                is_root=True,
                os_id="fedora",
                os_version="41",
                ssh_ports=(22,),
            )

            # 1) init --enable-firewall --auto-install-deps (dnf + firewall-offline-cmd + SELinux)
            out_i, err_i = EncodedStringIO(), EncodedStringIO()
            rc_i = main(
                [
                    "init",
                    "--non-interactive",
                    "--enable-firewall",
                    "--auto-install-deps",
                    "--endpoint",
                    "203.0.113.60",
                ],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_i,
                stderr=err_i,
                env={},
            )
            self.assertEqual(rc_i, int(ExitCode.OK), err_i.getvalue())
            self.assertEqual(out_i.getvalue(), "")
            self.assertIn("Installed: wireguard-tools", err_i.getvalue())
            assert_pure_ascii_7bit(err_i.getvalue())

            cfg_dir = sys_adapter.paths.default_config_dir
            cfg_path = cfg_dir / "wg0.conf"
            assert_tree_permissions(cfg_dir)
            assert_file_mode(sys_adapter.paths.sysctl_conf_path, 0o644)
            srv = load_server_config_file(cfg_path, interface_name="wg0", require_metadata=True)
            assert_no_secrets_leaked(out_i.getvalue() + err_i.getvalue(), srv.private_key)

            # dnf used cleanly (no apt-get, no ufw) and firewall-offline-cmd precedes systemctl enable --now firewalld
            dnf_calls = [c for c in runner.calls if c.args and c.args[0] == "dnf"]
            self.assertEqual([c.args for c in dnf_calls], [("dnf", "install", "-y", "-q", "wireguard-tools")])
            self.assertIs(dnf_calls[0].stream_to_stderr, err_i)
            self.assertIsNone(dnf_calls[0].input_text)
            self.assertEqual(dnf_calls[0].env, {"LC_ALL": "C"})
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner.calls))
            self.assertFalse(
                any(
                    c.args[0] == "ufw" and c.args not in (("ufw", "status"), ("ufw", "--version"))
                    for c in runner.calls
                )
            )

            fwd_cmds = [c.args for c in runner.calls if c.args and c.args[0] == "firewall-offline-cmd"]
            self.assertTrue(fwd_cmds)
            self.assertFalse(any("--permanent" in cmd for cmd in fwd_cmds))
            self.assertFalse(any(c.args[0] == "firewall-cmd" and "--permanent" in c.args for c in runner.calls))

            all_args = [c.args for c in runner.calls]
            last_offline = max(i for i, a in enumerate(all_args) if a[0] == "firewall-offline-cmd")
            rc_fwd_idx = all_args.index(("restorecon", "-R", str(paths.firewalld_dir)))
            en_fwd_idx = all_args.index(("systemctl", "enable", "--now", "firewalld"))
            wg_en_idx = all_args.index(("systemctl", "enable", "--now", "wg-quick@wg0"))
            self.assertLess(last_offline, rc_fwd_idx)
            self.assertLess(rc_fwd_idx, en_fwd_idx)
            self.assertLess(en_fwd_idx, wg_en_idx)
            self._assert_firewalld_tree_modes(paths, zone="public", expect_policies=True)

            # 2) peer add bob --qr --auto-install-deps uses dnf for qrencode and isolates QR on stdout
            runner.calls.clear()
            out_p, err_p = EncodedStringIO(), EncodedStringIO()
            rc_p = main(
                ["peer", "add", "bob", "--non-interactive", "--qr", "--auto-install-deps", "--qr-format", "ascii"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_p,
                stderr=err_p,
                env={},
            )
            self.assertEqual(rc_p, int(ExitCode.OK), err_p.getvalue())
            self.assertEqual(out_p.getvalue().strip(), "### QR-ASCII ###")
            self.assertIn("Installed: qrencode", err_p.getvalue())
            self.assertIn(("dnf", "install", "-y", "-q", "qrencode"), [c.args for c in runner.calls])
            assert_tree_permissions(cfg_dir)
            bob_path = cfg_dir / "clients" / "bob.conf"
            bob_text = read_secure_file(bob_path)
            bob_secrets = _extract_secrets_from_client_conf(bob_text)
            self.assertEqual(len(bob_secrets), 2)
            assert_no_secrets_leaked(out_p.getvalue() + err_p.getvalue(), srv.private_key, *bob_secrets)
            pa_cmds = [c.args for c in runner.calls]
            self.assertLess(
                pa_cmds.index(("restorecon", str(cfg_dir), str(cfg_path), str(cfg_dir / "clients"), str(bob_path))),
                next(i for i, a in enumerate(pa_cmds) if a[:2] == ("wg", "syncconf")),
            )
            pa_qr_calls = [c for c in runner.calls if c.args and c.args[0] == "qrencode"]
            self.assertEqual(len(pa_qr_calls), 1)
            self.assertEqual(pa_qr_calls[0].args, ("qrencode", "-t", "ASCII"))
            self.assertTrue(pa_qr_calls[0].redact_input)
            self.assertEqual(pa_qr_calls[0].input_text, bob_text)

            # 3-6) peer list, peer show (masked and --reveal-secrets), peer qr, peer remove
            self._assert_peer_lifecycle_and_remove(
                sys_adapter,
                runner,
                peer_name="bob",
                server_private_key=srv.private_key,
                expected_post_up=srv.post_up,
                expected_post_down=srv.post_down,
            )

            # 7) Seed carol and run init --force (now against active firewalld) -> archive + idempotent re-apply
            rc_c = main(
                ["peer", "add", "carol", "--non-interactive"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=EncodedStringIO(),
                env={},
            )
            self.assertEqual(rc_c, int(ExitCode.OK))
            carol_path = cfg_dir / "clients" / "carol.conf"
            carol_text = read_secure_file(carol_path)
            carol_secrets = _extract_secrets_from_client_conf(carol_text)
            self.assertEqual(len(carol_secrets), 2)

            runner.calls.clear()
            out_f, err_f = EncodedStringIO(), EncodedStringIO()
            rc_f = main(
                ["init", "--non-interactive", "--force", "--endpoint", "203.0.113.61"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_f,
                stderr=err_f,
                env={},
            )
            self.assertEqual(rc_f, int(ExitCode.OK), err_f.getvalue())
            self.assertFalse(carol_path.exists())
            archives = list((cfg_dir / "backups").glob("wg0-*"))
            self.assertEqual(len(archives), 1)
            self.assertTrue((archives[0] / "wg0.conf").is_file())
            self.assertTrue((archives[0] / "clients" / "carol.conf").is_file())
            self.assertEqual(read_secure_file(archives[0] / "clients" / "carol.conf"), carol_text)
            force_cmds = [c.args for c in runner.calls]
            self.assertFalse(any(cmd[0] == "firewall-offline-cmd" for cmd in force_cmds))
            self.assertFalse(
                any(
                    any(
                        tok.startswith(("--new-zone=", "--new-policy=", "--add-interface="))
                        for tok in cmd
                    )
                    for cmd in force_cmds
                )
            )
            self.assertLess(
                force_cmds.index(("restorecon", "-R", str(paths.firewalld_dir))),
                force_cmds.index(("firewall-cmd", "--reload")),
            )
            self.assertLess(
                force_cmds.index(("firewall-cmd", "--reload")),
                force_cmds.index(("systemctl", "enable", "--now", "wg-quick@wg0")),
            )
            self._assert_firewalld_tree_modes(paths, zone="public", expect_policies=True)
            assert_tree_permissions(cfg_dir)
            srv_force = load_server_config_file(cfg_path, interface_name="wg0", require_metadata=True)
            assert_no_secrets_leaked(
                out_f.getvalue() + err_f.getvalue(),
                srv.private_key,
                srv_force.private_key,
                *bob_secrets,
                *carol_secrets,
            )

    def test_conservative_epel_policy_rhel_vs_fedora_and_el8_rejection_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) RHEL clone dnf failure -> Exit 3 + OS-specific EPEL/CRB guidance, zero repo-enabling calls
            for os_id, os_ver in (("rocky", "9.4"), ("rhel", "9.4"), ("almalinux", "9"), ("ol", "10"), ("centos", "9")):
                runner_r = make_standard_runner(wg_installed=False, qrencode_installed=False)
                runner_r.set_response(
                    ["dnf", "install", "-y", "-q", "wireguard-tools"],
                    CommandResult(
                        ("dnf", "install", "-y", "-q", "wireguard-tools"),
                        1,
                        "",
                        "Error: Unable to find a match: wireguard-tools",
                    ),
                )
                sys_r = make_system_adapter(
                    root / f"epel-{os_id}", runner_r, is_root=True, os_id=os_id, os_version=os_ver
                )
                out_r, err_r = EncodedStringIO(), EncodedStringIO()
                rc_r = main(
                    ["init", "--non-interactive", "--auto-install-deps", "--endpoint", "203.0.113.10"],
                    system=sys_r,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_r,
                    stderr=err_r,
                    env={},
                )
                self.assertEqual(rc_r, int(ExitCode.ENV_ERROR), f"{os_id}: {err_r.getvalue()}")
                self.assertEqual(out_r.getvalue(), "")
                self.assertIn("epel-release", err_r.getvalue())
                self.assertIn("crb", err_r.getvalue().lower())
                assert_pure_ascii_7bit(err_r.getvalue())
                self.assertFalse(
                    any(
                        "config-manager" in c.args
                        or "epel-release" in " ".join(c.args)
                        or c.args[0] == "subscription-manager"
                        for c in runner_r.calls
                    )
                )

            # 2) Fedora dnf failure -> Exit 3 WITHOUT EPEL/CRB guidance
            runner_f = make_standard_runner(wg_installed=False, qrencode_installed=False)
            runner_f.set_response(
                ["dnf", "install", "-y", "-q", "wireguard-tools"],
                CommandResult(("dnf", "install", "-y", "-q", "wireguard-tools"), 1, "", "dnf repo error"),
            )
            sys_f = make_system_adapter(
                root / "fed-fail", runner_f, is_root=True, os_id="fedora", os_version="41"
            )
            out_f, err_f = EncodedStringIO(), EncodedStringIO()
            rc_f = main(
                ["init", "--non-interactive", "--auto-install-deps", "--endpoint", "203.0.113.10"],
                system=sys_f,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_f,
                stderr=err_f,
                env={},
            )
            self.assertEqual(rc_f, int(ExitCode.ENV_ERROR))
            self.assertNotIn("epel-release", err_f.getvalue())
            self.assertNotIn("crb", err_f.getvalue().lower())

            # 3) Unsupported EL8 & Fedora 39 rejected cleanly with Exit 3
            for bad_id, bad_ver in (("rhel", "8"), ("centos", "8"), ("rocky", "8"), ("fedora", "39")):
                runner_bad = make_standard_runner()
                sys_bad = make_system_adapter(
                    root / f"bad-{bad_id}-{bad_ver}",
                    runner_bad,
                    is_root=True,
                    os_id=bad_id,
                    os_version=bad_ver,
                )
                out_b, err_b = EncodedStringIO(), EncodedStringIO()
                rc_b = main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                    system=sys_bad,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_b,
                    stderr=err_b,
                    env={},
                )
                self.assertEqual(rc_b, int(ExitCode.ENV_ERROR))
                self.assertEqual(out_b.getvalue(), "")
                self.assertIn("Unsupported operating system", err_b.getvalue())
                self.assertIn("Fedora 40+", err_b.getvalue())
                self.assertFalse(sys_bad.paths.default_config_dir.exists())
                self.assertEqual(runner_bad.calls, [])

    def test_firewalld_rollback_exit5_sigint_exit130_and_exit6_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) NONE -> FIREWALLD failure rollback -> Exit 5
            paths1 = SystemPaths.under_root(root / "rb5")
            pub_xml1 = _seed_firewalld_dir(paths1, zone="public")
            pub_old1 = pub_xml1.with_name("public.xml.old")
            runner1 = make_standard_runner(
                has_firewalld=True,
                firewalld_active=False,
                firewalld_dir=paths1.firewalld_dir,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            runner1.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "wg start fail"),
            )
            sys1 = make_system_adapter(
                root / "rb5", runner1, is_root=True, os_id="rocky", os_version="9.4"
            )
            out1, err1 = EncodedStringIO(), EncodedStringIO()
            rc1 = main(
                ["init", "--non-interactive", "--enable-firewall", "--endpoint", "203.0.113.10"],
                system=sys1,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out1,
                stderr=err1,
                env={},
            )
            self.assertEqual(rc1, int(ExitCode.ROLLBACK_OK), err1.getvalue())
            self.assertIn("[ROLLED BACK]", err1.getvalue())
            self.assertEqual(pub_xml1.read_text(encoding="utf-8"), "<zone>orig</zone>\n")
            self._assert_firewalld_tree_modes(paths1, zone="public", expect_policies=False)
            self.assertFalse((paths1.firewalld_dir / "zones" / "wg-setup-wg0.xml").exists())
            self.assertFalse(sys1.paths.default_config_dir.exists())
            self.assertFalse(sys1.paths.sysctl_conf_path.exists())

            calls1 = [c.args for c in runner1.calls]
            self.assertIn(("firewall-offline-cmd", "--new-policy=wg-fwd-wg0"), calls1)
            dis_idx = calls1.index(("systemctl", "disable", "--now", "firewalld"))
            post_dis_rc = calls1.index(("restorecon", str(pub_xml1), str(pub_old1)), dis_idx)
            self.assertLess(dis_idx, post_dis_rc)
            self.assertFalse(any("wg-setup-wg0.xml" in arg for cmd in calls1[dis_idx:] for arg in cmd))

            # 2) Active FIREWALLD SIGINT rollback -> Exit 130
            paths2 = SystemPaths.under_root(root / "sigint")
            pub_xml2 = _seed_firewalld_dir(paths2, zone="public")
            pub_old2 = pub_xml2.with_name("public.xml.old")
            runner2 = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                firewalld_dir=paths2.firewalld_dir,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            runner2.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], KeyboardInterrupt())
            sys2 = make_system_adapter(
                root / "sigint", runner2, is_root=True, os_id="fedora", os_version="41"
            )
            out2, err2 = EncodedStringIO(), EncodedStringIO()
            rc2 = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                system=sys2,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out2,
                stderr=err2,
                env={},
            )
            self.assertEqual(rc2, int(ExitCode.SIGINT), err2.getvalue())
            self.assertIn("[ROLLED BACK]", err2.getvalue())
            self.assertEqual(pub_xml2.read_text(encoding="utf-8"), "<zone>orig</zone>\n")
            self._assert_firewalld_tree_modes(paths2, zone="public", expect_policies=False)
            self.assertFalse((paths2.firewalld_dir / "zones" / "wg-setup-wg0.xml").exists())
            calls2 = [c.args for c in runner2.calls]
            self.assertIn(("firewall-cmd", "--permanent", "--new-policy=wg-fwd-wg0"), calls2)
            kb_rc_idx = max(
                i for i, a in enumerate(calls2) if a == ("restorecon", str(pub_xml2), str(pub_old2))
            )
            last_reload_idx = len(calls2) - 1 - calls2[::-1].index(("firewall-cmd", "--reload"))
            self.assertLess(kb_rc_idx, last_reload_idx)

            # 3) Active FIREWALLD rollback failure (firewall-cmd --reload fails on undo) -> Exit 6
            paths3 = SystemPaths.under_root(root / "rb6")
            _seed_firewalld_dir(paths3, zone="public")
            runner3 = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                firewalld_dir=paths3.firewalld_dir,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            runner3.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "wg start fail"),
            )
            runner3.queue_responses(
                ["firewall-cmd", "--reload"],
                [
                    CommandResult(("firewall-cmd", "--reload"), 0, "success\n", ""),
                    CommandResult(("firewall-cmd", "--reload"), 1, "", "reload failed on undo"),
                ],
            )
            sys3 = make_system_adapter(
                root / "rb6", runner3, is_root=True, os_id="rocky", os_version="9.4"
            )
            out3, err3 = EncodedStringIO(), EncodedStringIO()
            rc3 = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                system=sys3,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out3,
                stderr=err3,
                env={},
            )
            self.assertEqual(rc3, int(ExitCode.ROLLBACK_FAILED), err3.getvalue())
            self.assertIn("[ROLLBACK FAILED]", err3.getvalue())
            self.assertIn("Preserved transaction snapshot for manual restore:", err3.getvalue())
            self.assertTrue(list(sys3.paths.default_config_dir.glob(".wg-setup-tx-*")))

    def test_rhel9_nftables_sysconfig_and_rhel10_iptables_persistence_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) RHEL 9 NONE -> NFTABLES persists to /etc/sysconfig/nftables.conf & rolls back cleanly
            runner_nft = make_standard_runner(
                has_firewalld=False,
                has_ufw=False,
                has_nft=True,
                nft_active=False,
                has_iptables=False,
                has_ip6tables=False,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            sys_nft = make_system_adapter(
                root / "rhel9-nft", runner_nft, is_root=True, os_id="rhel", os_version="9.4", ssh_ports=(22,)
            )
            out_n, err_n = EncodedStringIO(), EncodedStringIO()
            rc_n = main(
                ["init", "--non-interactive", "--enable-firewall", "--enable-ipv6", "--endpoint", "203.0.113.70"],
                system=sys_nft,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_n,
                stderr=err_n,
                env={},
            )
            self.assertEqual(rc_n, int(ExitCode.OK), err_n.getvalue())
            self.assertTrue(sys_nft.paths.nftables_sysconfig_conf.is_file())
            self.assertFalse(sys_nft.paths.nftables_conf.exists())
            assert_file_mode(sys_nft.paths.nftables_sysconfig_conf, 0o644)
            nft_conf_text = sys_nft.paths.nftables_sysconfig_conf.read_text(encoding="utf-8")
            self.assertIn("flush ruleset", nft_conf_text)
            self.assertIn("table inet wg_setup_filter", nft_conf_text)
            self.assertIn("tcp dport { 22 } accept", nft_conf_text)
            self.assertIn("udp dport 51820 accept", nft_conf_text)
            nft_args = [c.args for c in runner_nft.calls]
            self.assertIn(("systemctl", "enable", "--now", "nftables"), nft_args)
            self.assertIn(("restorecon", str(sys_nft.paths.nftables_sysconfig_conf)), nft_args)
            self.assertLess(
                nft_args.index(("restorecon", str(sys_nft.paths.nftables_sysconfig_conf))),
                nft_args.index(("systemctl", "enable", "--now", "nftables")),
            )
            self.assertLess(
                nft_args.index(("systemctl", "enable", "--now", "nftables")),
                nft_args.index(("systemctl", "enable", "--now", "wg-quick@wg0")),
            )

            # Rollback test for RHEL 9 NONE -> NFTABLES: disable --now nftables BEFORE unlink & nft -f -
            runner_nft_rb = make_standard_runner(
                has_firewalld=False,
                has_ufw=False,
                has_nft=True,
                nft_active=False,
                has_iptables=False,
                has_ip6tables=False,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            runner_nft_rb.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "wg start fail"),
            )
            sys_nft_rb = make_system_adapter(
                root / "rhel9-nft-rb", runner_nft_rb, is_root=True, os_id="rhel", os_version="9.4", ssh_ports=(22,)
            )
            rc_nrb = main(
                ["init", "--non-interactive", "--enable-firewall", "--endpoint", "203.0.113.70"],
                system=sys_nft_rb,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=EncodedStringIO(),
                env={},
            )
            self.assertEqual(rc_nrb, int(ExitCode.ROLLBACK_OK))
            self.assertFalse(sys_nft_rb.paths.nftables_sysconfig_conf.exists())
            nrb_args = [c.args for c in runner_nft_rb.calls]
            self.assertLess(
                nrb_args.index(("systemctl", "disable", "--now", "nftables")),
                nrb_args.index(("nft", "-f", "-")),
            )

            # Rollback test for RHEL 9 active NFTABLES with pre-existing /etc/sysconfig/nftables.conf
            runner_nft_act_rb = make_standard_runner(
                has_firewalld=False,
                has_ufw=False,
                has_nft=True,
                nft_active=True,
                has_iptables=False,
                has_ip6tables=False,
                selinux_mode="Enforcing",
                has_restorecon=True,
                ssh_ports=(22,),
            )
            runner_nft_act_rb.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "wg start fail"),
            )
            sys_nft_act_rb = make_system_adapter(
                root / "rhel9-nft-active-rb",
                runner_nft_act_rb,
                is_root=True,
                os_id="rhel",
                os_version="9.4",
                ssh_ports=(22,),
            )
            pre_nft_path = sys_nft_act_rb.paths.nftables_sysconfig_conf
            pre_nft_path.parent.mkdir(parents=True, exist_ok=True)
            pre_nft_content = "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n}\n"
            pre_nft_path.write_text(pre_nft_content, encoding="utf-8")
            os.chmod(pre_nft_path, 0o640)

            out_narb, err_narb = EncodedStringIO(), EncodedStringIO()
            rc_narb = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.70"],
                system=sys_nft_act_rb,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_narb,
                stderr=err_narb,
                env={},
            )
            self.assertEqual(rc_narb, int(ExitCode.ROLLBACK_OK), err_narb.getvalue())
            self.assertIn("[ROLLED BACK]", err_narb.getvalue())
            self.assertEqual(pre_nft_path.read_text(encoding="utf-8"), pre_nft_content)
            assert_file_mode(pre_nft_path, 0o640)
            self.assertFalse(sys_nft_act_rb.paths.nftables_conf.exists())
            self.assertFalse(sys_nft_act_rb.paths.default_config_dir.exists())
            self.assertFalse(sys_nft_act_rb.paths.sysctl_conf_path.exists())
            narb_args = [c.args for c in runner_nft_act_rb.calls]
            self.assertNotIn(("systemctl", "disable", "--now", "nftables"), narb_args)
            wg_fail_idx = narb_args.index(("systemctl", "enable", "--now", "wg-quick@wg0"))
            self.assertIn(("restorecon", str(pre_nft_path)), narb_args[:wg_fail_idx])
            rb_rc_idx = narb_args.index(("restorecon", str(pre_nft_path)), wg_fail_idx)
            rb_nft_idx = narb_args.index(("nft", "-f", "-"), wg_fail_idx)
            self.assertLess(rb_rc_idx, rb_nft_idx)
            restore_nft_call = runner_nft_act_rb.calls[rb_nft_idx]
            self.assertIn("flush ruleset", restore_nft_call.input_text or "")
            self.assertIn("table inet filter", restore_nft_call.input_text or "")

            # 2) RHEL 10 NONE -> IPTABLES without iptables.init/ip6tables.init warns gracefully (Exit 0)
            runner_el10 = make_standard_runner(
                has_firewalld=False,
                has_ufw=False,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=True,
                iptables_active=False,
                ssh_ports=(22, 2222),
            )
            sys_el10 = make_system_adapter(
                root / "rhel10-ipt", runner_el10, is_root=True, os_id="rhel", os_version="10", ssh_ports=(22, 2222)
            )
            out_10, err_10 = EncodedStringIO(), EncodedStringIO()
            rc_10 = main(
                ["init", "--non-interactive", "--enable-firewall", "--enable-ipv6", "--endpoint", "203.0.113.71"],
                system=sys_el10,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_10,
                stderr=err_10,
                env={},
            )
            self.assertEqual(rc_10, int(ExitCode.OK), err_10.getvalue())
            self.assertIn("[WARN]", err_10.getvalue())
            self.assertIn("iptables", err_10.getvalue().lower())
            el10_args = [c.args for c in runner_el10.calls]
            ipt_inputs = [a for a in el10_args if a[:4] == ("iptables", "-I", "INPUT", "1")]
            # Reverse-order -I INPUT 1: WG 51820/udp first, then SSH 2222, then SSH 22 -> final order 22, 2222, 51820
            self.assertEqual(
                [a[a.index("--dport") + 1] for a in ipt_inputs if "--dport" in a],
                ["51820", "2222", "22"],
            )
            self.assertIn(("iptables", "-P", "INPUT", "DROP"), el10_args)
            self.assertIn(("ip6tables", "-P", "INPUT", "DROP"), el10_args)
            self.assertFalse(any(a[0] == "netfilter-persistent" or a[-1] == "save" for a in el10_args))

            # 3) RHEL 9 with SystemPaths.iptables_init and ip6tables_init present invokes both save scripts
            runner_el9_ipt = make_standard_runner(
                has_firewalld=False,
                has_ufw=False,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=True,
                iptables_active=False,
                ssh_ports=(22,),
            )
            sys_el9_ipt = make_system_adapter(
                root / "rhel9-ipt", runner_el9_ipt, is_root=True, os_id="rhel", os_version="9.4", ssh_ports=(22,)
            )
            for init_script in (sys_el9_ipt.paths.iptables_init, sys_el9_ipt.paths.ip6tables_init):
                init_script.parent.mkdir(parents=True, exist_ok=True)
                init_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(init_script, 0o755)
            out_9i, err_9i = EncodedStringIO(), EncodedStringIO()
            rc_9i = main(
                ["init", "--non-interactive", "--enable-firewall", "--enable-ipv6", "--endpoint", "203.0.113.72"],
                system=sys_el9_ipt,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_9i,
                stderr=err_9i,
                env={},
            )
            self.assertEqual(rc_9i, int(ExitCode.OK), err_9i.getvalue())
            el9_args = [c.args for c in runner_el9_ipt.calls]
            self.assertIn((str(sys_el9_ipt.paths.iptables_init), "save"), el9_args)
            self.assertIn((str(sys_el9_ipt.paths.ip6tables_init), "save"), el9_args)


if __name__ == "__main__":
    unittest.main()
