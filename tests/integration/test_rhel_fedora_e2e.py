"""End-to-end integration tests for RHEL/clone/Fedora, firewalld, dnf, and SELinux."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    EncodedStringIO,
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
from wg_setup.models import ExitCode, TunnelMode  # noqa: E402
from wg_setup.system import CommandResult, SystemPaths  # noqa: E402


def _seed_firewalld_dir(paths: SystemPaths, *, zone: str = "public") -> Path:
    """Create an isolated 0750 /etc/firewalld tree with a 0644 pre-existing zone XML."""
    fwd_dir = paths.firewalld_dir
    zones_dir = fwd_dir / "zones"
    zones_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(fwd_dir, 0o750)
    os.chmod(zones_dir, 0o750)
    zone_xml = zones_dir / f"{zone}.xml"
    zone_xml.write_text("<zone>orig</zone>\n", encoding="utf-8")
    os.chmod(zone_xml, 0o644)
    return zone_xml


class TestRhelFedoraE2E(unittest.TestCase):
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
            assert_no_secrets_leaked(err_i.getvalue(), srv.private_key)

            init_cmds = [c.args for c in runner.calls]
            # Verify top-priority SSH rich rule (2222) and WG port across active zones, dedicated zone/policy, restorecon, reload
            rich_rule_2222 = (
                'rule priority="-32768" port port="2222" protocol="tcp" accept'
            )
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
            self.assertLess(
                init_cmds.index(("restorecon", "-R", str(paths.firewalld_dir))),
                init_cmds.index(("firewall-cmd", "--reload")),
            )
            self.assertTrue((paths.firewalld_dir / "zones" / "wg-setup-wg0.xml").is_file())
            self.assertTrue((paths.firewalld_dir / "policies" / "wg-fwd-wg0.xml").is_file())
            self.assertIn("2222", public_xml.read_text(encoding="utf-8"))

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
            assert_no_secrets_leaked(err_a.getvalue(), srv.private_key, alice_text)

            # 3) peer list, peer show, peer qr, peer remove
            out_l, err_l = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "list"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_l,
                    stderr=err_l,
                ),
                int(ExitCode.OK),
            )
            self.assertIn("alice", out_l.getvalue())
            assert_pure_ascii_7bit(out_l.getvalue())

            out_s, err_s = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "show", "alice"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_s,
                    stderr=err_s,
                ),
                int(ExitCode.OK),
            )
            self.assertIn("***REDACTED***", out_s.getvalue())

            runner.calls.clear()
            out_r, err_r = EncodedStringIO(), EncodedStringIO()
            rc_r = main(
                ["peer", "remove", "alice", "--non-interactive", "--yes"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_r,
                stderr=err_r,
            )
            self.assertEqual(rc_r, int(ExitCode.OK), err_r.getvalue())
            self.assertFalse(alice_path.exists())
            rm_rc = [c.args for c in runner.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(rm_rc, [("restorecon", str(cfg_dir), str(cfg_path))])

            # 4) init --force idempotent firewalld re-apply & archive restorecon
            runner.calls.clear()
            out_f, err_f = EncodedStringIO(), EncodedStringIO()
            rc_f = main(
                ["init", "--non-interactive", "--force", "--endpoint", "203.0.113.51"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_f,
                stderr=err_f,
            )
            self.assertEqual(rc_f, int(ExitCode.OK), err_f.getvalue())
            archives = list((cfg_dir / "backups").glob("wg0-*"))
            self.assertEqual(len(archives), 1)
            self.assertIn(
                ("restorecon", "-R", str(cfg_dir / "backups"), str(archives[0])),
                [c.args for c in runner.calls],
            )
            assert_tree_permissions(cfg_dir)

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
            )
            self.assertEqual(rc_i, int(ExitCode.OK), err_i.getvalue())
            self.assertEqual(out_i.getvalue(), "")
            self.assertIn("Installed: wireguard-tools", err_i.getvalue())
            assert_pure_ascii_7bit(err_i.getvalue())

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
            self.assertLess(last_offline, rc_fwd_idx)
            self.assertLess(rc_fwd_idx, en_fwd_idx)

            # peer add bob --qr --auto-install-deps uses dnf for qrencode and isolates QR on stdout
            out_p, err_p = EncodedStringIO(), EncodedStringIO()
            rc_p = main(
                ["peer", "add", "bob", "--non-interactive", "--qr", "--auto-install-deps", "--qr-format", "ascii"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_p,
                stderr=err_p,
            )
            self.assertEqual(rc_p, int(ExitCode.OK), err_p.getvalue())
            self.assertEqual(out_p.getvalue().strip(), "### QR-ASCII ###")
            self.assertIn("Installed: qrencode", err_p.getvalue())
            self.assertIn(("dnf", "install", "-y", "-q", "qrencode"), [c.args for c in runner.calls])
            assert_tree_permissions(sys_adapter.paths.default_config_dir)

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
            )
            self.assertEqual(rc1, int(ExitCode.ROLLBACK_OK), err1.getvalue())
            self.assertIn("[ROLLED BACK]", err1.getvalue())
            self.assertEqual(pub_xml1.read_text(encoding="utf-8"), "<zone>orig</zone>\n")
            self.assertEqual(stat.S_IMODE(pub_xml1.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(paths1.firewalld_dir.stat().st_mode), 0o750)
            self.assertFalse((paths1.firewalld_dir / "zones" / "wg-setup-wg0.xml").exists())
            self.assertFalse((paths1.firewalld_dir / "policies").exists())
            self.assertFalse(sys1.paths.default_config_dir.exists())
            self.assertFalse(sys1.paths.sysctl_conf_path.exists())

            calls1 = [c.args for c in runner1.calls]
            dis_idx = calls1.index(("systemctl", "disable", "--now", "firewalld"))
            post_dis_rc = calls1.index(("restorecon", str(pub_xml1)), dis_idx)
            self.assertLess(dis_idx, post_dis_rc)
            self.assertFalse(any("wg-setup-wg0.xml" in arg for cmd in calls1[dis_idx:] for arg in cmd))

            # 2) Active FIREWALLD SIGINT rollback -> Exit 130
            paths2 = SystemPaths.under_root(root / "sigint")
            pub_xml2 = _seed_firewalld_dir(paths2, zone="public")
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
            )
            self.assertEqual(rc2, int(ExitCode.SIGINT), err2.getvalue())
            self.assertIn("[ROLLED BACK]", err2.getvalue())
            self.assertEqual(pub_xml2.read_text(encoding="utf-8"), "<zone>orig</zone>\n")
            self.assertFalse((paths2.firewalld_dir / "zones" / "wg-setup-wg0.xml").exists())
            calls2 = [c.args for c in runner2.calls]
            kb_rc_idx = max(i for i, a in enumerate(calls2) if a == ("restorecon", str(pub_xml2)))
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
            )
            self.assertEqual(rc_n, int(ExitCode.OK), err_n.getvalue())
            self.assertTrue(sys_nft.paths.nftables_sysconfig_conf.is_file())
            self.assertFalse(sys_nft.paths.nftables_conf.exists())
            nft_args = [c.args for c in runner_nft.calls]
            self.assertIn(("systemctl", "enable", "--now", "nftables"), nft_args)
            self.assertIn(("restorecon", str(sys_nft.paths.nftables_sysconfig_conf)), nft_args)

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
            )
            self.assertEqual(rc_nrb, int(ExitCode.ROLLBACK_OK))
            self.assertFalse(sys_nft_rb.paths.nftables_sysconfig_conf.exists())
            nrb_args = [c.args for c in runner_nft_rb.calls]
            self.assertLess(
                nrb_args.index(("systemctl", "disable", "--now", "nftables")),
                nrb_args.index(("nft", "-f", "-")),
            )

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
            )
            self.assertEqual(rc_9i, int(ExitCode.OK), err_9i.getvalue())
            el9_args = [c.args for c in runner_el9_ipt.calls]
            self.assertIn((str(sys_el9_ipt.paths.iptables_init), "save"), el9_args)
            self.assertIn((str(sys_el9_ipt.paths.ip6tables_init), "save"), el9_args)


if __name__ == "__main__":
    unittest.main()
