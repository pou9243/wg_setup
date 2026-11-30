"""End-to-end integration tests for init, peer lifecycle, firewall/SSH, and storage policies."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    EncodedStringIO,
    PEER1_PRIV,
    SERVER_PRIV,
    UNMANAGED_PUB,
    assert_file_mode,
    assert_no_secrets_leaked,
    assert_pure_ascii_7bit,
    assert_tree_permissions,
    make_standard_runner,
    make_system_adapter,
    write_sample_server,
)
from wg_setup.cli import main  # noqa: E402
from wg_setup.config import load_server_config_file  # noqa: E402
from wg_setup.crypto import ensure_secure_dir, read_secure_file  # noqa: E402
from wg_setup.models import (  # noqa: E402
    ExitCode,
    NOT_STORED_SECRET_VALUE,
    PeerConfig,
    REDACTED_VALUE,
    TunnelMode,
)
from wg_setup.service import ExecutionContext  # noqa: E402


class TestInitAndPeersE2E(unittest.TestCase):
    def test_full_noninteractive_system_lifecycle_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(public_ip="93.184.216.34", ssh_ports=(22,))
            sys_adapter = make_system_adapter(root, runner, is_root=True, ssh_ports=(22,))
            wg_dir = sys_adapter.paths.default_config_dir

            # 1) init (system mode)
            out1, err1 = EncodedStringIO(), EncodedStringIO()
            code1 = main(
                ["init", "--non-interactive", "--port", "51820"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out1,
                stderr=err1,
            )
            self.assertEqual(code1, 0, err1.getvalue())
            self.assertEqual(out1.getvalue(), "")
            assert_pure_ascii_7bit(err1.getvalue())
            assert_tree_permissions(wg_dir)
            self.assertTrue(sys_adapter.paths.sysctl_conf_path.exists())
            self.assertIn("net.ipv4.ip_forward = 1", sys_adapter.paths.sysctl_conf_path.read_text(encoding="utf-8"))

            srv1 = load_server_config_file(wg_dir / "wg0.conf", interface_name="wg0", require_metadata=True)
            srv1_priv = srv1.private_key
            self.assertEqual(srv1.metadata.endpoint, "93.184.216.34")
            self.assertEqual(srv1.metadata.tunnel_mode, TunnelMode.FULL)
            assert_no_secrets_leaked(out1.getvalue() + err1.getvalue(), srv1_priv)

            # 2) peer add alice (inherits full + PSK)
            out2, err2 = EncodedStringIO(), EncodedStringIO()
            code2 = main(
                ["peer", "add", "alice", "--non-interactive"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out2,
                stderr=err2,
            )
            self.assertEqual(code2, 0, err2.getvalue())
            alice_raw = read_secure_file(wg_dir / "clients" / "alice.conf")
            alice_cfg = load_server_config_file(wg_dir / "wg0.conf", interface_name="wg0")
            alice_peer = next(p for p in alice_cfg.peers if p.name == "alice")
            self.assertEqual(alice_peer.allowed_ips, ["10.8.0.2/32"])
            self.assertIn("AllowedIPs = 0.0.0.0/0", alice_raw)
            self.assertIn("DNS = 1.1.1.1", alice_raw)
            self.assertIn("PresharedKey = ", alice_raw)
            self.assertGreaterEqual(len(runner.captured_files), 1)
            last_sync_args, last_sync_text = runner.captured_files[-1]
            self.assertEqual(last_sync_args[:3], ("wg", "syncconf", "wg0"))
            self.assertNotIn("Address =", last_sync_text)
            self.assertNotIn("PostUp =", last_sync_text)
            self.assertFalse(Path(last_sync_args[3]).exists())
            assert_no_secrets_leaked(out2.getvalue() + err2.getvalue(), srv1_priv)

            # 3) peer add bob (split override, --dns none, --no-psk, --keepalive 15)
            out3, err3 = EncodedStringIO(), EncodedStringIO()
            code3 = main(
                [
                    "peer",
                    "add",
                    "bob",
                    "--non-interactive",
                    "--tunnel-mode",
                    "split",
                    "--allowed-ips",
                    "192.168.50.0/24",
                    "--dns",
                    "none",
                    "--no-psk",
                    "--keepalive",
                    "15",
                ],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out3,
                stderr=err3,
            )
            self.assertEqual(code3, 0, err3.getvalue())
            bob_raw = read_secure_file(wg_dir / "clients" / "bob.conf")
            self.assertIn("Address = 10.8.0.3/32", bob_raw)
            self.assertIn("AllowedIPs = 10.8.0.0/24, 192.168.50.0/24", bob_raw)
            self.assertNotIn("DNS =", bob_raw)
            self.assertNotIn("PresharedKey", bob_raw)
            self.assertIn("PersistentKeepalive = 15", bob_raw)

            # 4) peer list
            out4, err4 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(["peer", "list"], system=sys_adapter, stdin=EncodedStringIO("", is_tty=False), stdout=out4, stderr=err4),
                0,
            )
            self.assertIn("alice", out4.getvalue())
            self.assertIn("bob", out4.getvalue())
            assert_pure_ascii_7bit(out4.getvalue())

            # 5) peer show alice (masked) vs --reveal-secrets (plaintext)
            out5, err5 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(["peer", "show", "alice"], system=sys_adapter, stdin=EncodedStringIO("", is_tty=False), stdout=out5, stderr=err5),
                0,
            )
            self.assertIn(REDACTED_VALUE, out5.getvalue())
            alice_priv = next(
                line.split("=", 1)[1].strip()
                for line in alice_raw.splitlines()
                if line.strip().startswith("PrivateKey")
            )
            assert_no_secrets_leaked(out5.getvalue() + err5.getvalue(), alice_priv, srv1_priv)

            out5r, err5r = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "show", "alice", "--non-interactive", "--reveal-secrets"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out5r,
                    stderr=err5r,
                ),
                0,
            )
            self.assertIn(alice_priv, out5r.getvalue())

            # 6) peer qr alice (--qr-format ascii)
            out6, err6 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--non-interactive", "--qr-format", "ascii"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out6,
                    stderr=err6,
                ),
                0,
            )
            self.assertIn("### QR-ASCII ###", out6.getvalue())
            self.assertIn("[WARN] QR encodes client PrivateKey", err6.getvalue())
            qr_calls = [c for c in runner.calls if c.args and c.args[0] == "qrencode"]
            self.assertEqual(len(qr_calls), 1)
            self.assertEqual(qr_calls[0].args, ("qrencode", "-t", "ASCII"))
            self.assertTrue(qr_calls[0].redact_input)
            self.assertIn(alice_priv, qr_calls[0].input_text or "")
            assert_no_secrets_leaked(out6.getvalue() + err6.getvalue(), alice_priv, srv1_priv)

            # 7) peer remove alice --yes
            out7, err7 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "remove", "alice", "--non-interactive", "--yes"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out7,
                    stderr=err7,
                ),
                0,
            )
            self.assertFalse((wg_dir / "clients" / "alice.conf").exists())
            self.assertTrue((wg_dir / "clients" / "bob.conf").exists())
            srv_after_rm = load_server_config_file(wg_dir / "wg0.conf", interface_name="wg0")
            self.assertEqual([p.name for p in srv_after_rm.peers], ["bob"])

            # 8) init --force with IPv6 + split tunnel archives previous config & clients
            out8, err8 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    [
                        "init",
                        "--non-interactive",
                        "--force",
                        "--enable-ipv6",
                        "--tunnel-mode",
                        "split",
                        "--allowed-ips",
                        "172.16.0.0/16",
                        "--dns",
                        "9.9.9.9",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out8,
                    stderr=err8,
                ),
                0,
                err8.getvalue(),
            )
            self.assertFalse((wg_dir / "clients" / "bob.conf").exists())
            archive_dirs = list((wg_dir / "backups").glob("wg0-*"))
            self.assertEqual(len(archive_dirs), 1)
            self.assertTrue((archive_dirs[0] / "wg0.conf").exists())
            self.assertTrue((archive_dirs[0] / "clients" / "bob.conf").exists())
            srv_reinit = load_server_config_file(wg_dir / "wg0.conf", interface_name="wg0", require_metadata=True)
            self.assertEqual(srv_reinit.metadata.tunnel_mode, TunnelMode.SPLIT)
            self.assertEqual(srv_reinit.metadata.ipv6_subnet, "fd42:42:42::/64")
            self.assertEqual(srv_reinit.metadata.dns, ["9.9.9.9"])
            self.assertIn("fd42:42:42::1/64", srv_reinit.addresses)
            assert_tree_permissions(wg_dir)

    def test_interactive_standalone_menu_init_first_peer_and_management_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(public_ip="93.184.216.35", ssh_ports=(22,))
            sys_adapter = make_system_adapter(root, runner, is_root=True, ssh_ports=(22,))
            wg_dir = sys_adapter.paths.default_config_dir

            scripted = "\n".join(
                [
                    "y",      # Start initial setup
                    "",       # Endpoint default (198.51.100.5)
                    "",       # Port default (51820)
                    "",       # IPv4 subnet default
                    "n",      # Enable IPv6?
                    "1",      # Full Tunnel
                    "",       # DNS default (1.1.1.1)
                    "y",      # Standard security defaults
                    "1",      # Leave firewall unchanged
                    "d",      # Detailed preview
                    "y",      # Apply init plan
                    "y",      # Add first peer now
                    "alice",  # Peer name
                    "y",      # Use server default tunneling/DNS
                    "2",      # Save on server (0600) only
                    "y",      # Confirm peer add plan
                    "3",      # Menu: List peers
                    "4",      # Menu: Show / QR peer
                    "1",      # Select alice
                    "2",      # Show masked config
                    "4",      # Menu: Show / QR peer
                    "1",      # Select alice
                    "1",      # Print QR code
                    "2",      # Menu: Remove peer
                    "1",      # Select alice
                    "y",      # Confirm removal
                    "0",      # Exit menu
                ]
            ) + "\n"
            out = EncodedStringIO(is_tty=True)
            err = EncodedStringIO(is_tty=True)
            code = main(
                [],
                system=sys_adapter,
                stdin=EncodedStringIO(scripted, is_tty=True),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, 0, err.getvalue())
            assert_pure_ascii_7bit(err.getvalue())
            self.assertIn("OS        :", err.getvalue())
            self.assertIn("Rendered Config Previews (Secrets Masked):", err.getvalue())
            self.assertIn(REDACTED_VALUE, out.getvalue())
            self.assertIn("### QR-ASCII ###", out.getvalue())
            self.assertFalse((wg_dir / "clients" / "alice.conf").exists())
            assert_tree_permissions(wg_dir)
            srv = load_server_config_file(wg_dir / "wg0.conf", interface_name="wg0")
            self.assertEqual(srv.peers, [])
            assert_no_secrets_leaked(out.getvalue() + err.getvalue(), srv.private_key)

            # Interactive init with partial overrides (--endpoint, --port, --force) and cancelled first peer preserves init
            reinit_script = "\n".join(
                [
                    "",       # IPv4 subnet default
                    "n",      # IPv6 no
                    "1",      # Full tunnel
                    "",       # DNS default
                    "y",      # Security preset
                    "1",      # Leave firewall unchanged
                    "y",      # Apply init
                    "y",      # Add first peer
                    "dave",   # Peer name
                    "y",      # Server defaults
                    "2",      # Save 0600 only
                    "n",      # Cancel peer confirmation -> init remains intact!
                ]
            ) + "\n"
            out_ov, err_ov = EncodedStringIO(is_tty=True), EncodedStringIO(is_tty=True)
            code_ov = main(
                ["init", "--endpoint", "93.184.216.36", "--port", "51821", "--force"],
                system=sys_adapter,
                stdin=EncodedStringIO(reinit_script, is_tty=True),
                stdout=out_ov,
                stderr=err_ov,
            )
            self.assertEqual(code_ov, 0, err_ov.getvalue())
            self.assertIn("First peer setup skipped. Server initialization remains intact.", err_ov.getvalue())
            srv_ov = load_server_config_file(wg_dir / "wg0.conf", interface_name="wg0", require_metadata=True)
            self.assertEqual(srv_ov.listen_port, 51821)
            self.assertEqual(srv_ov.metadata.endpoint, "93.184.216.36")
            self.assertEqual(srv_ov.peers, [])

    def test_firewall_ufw_nft_ssh_priority_ipv6_endpoint_and_unmanaged_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case A: active UFW + multiple SSH ports + IPv6 endpoint
            runner_ufw = make_standard_runner(
                has_ufw=True,
                ufw_active=True,
                ssh_ports=(22, 2222),
            )
            sys_ufw = make_system_adapter(root / "ufw-host", runner_ufw, is_root=True, ssh_ports=(22, 2222))
            out_a, err_a = EncodedStringIO(), EncodedStringIO()
            code_a = main(
                [
                    "init",
                    "--non-interactive",
                    "--endpoint",
                    "2001:db8::1",
                    "--port",
                    "51820",
                ],
                system=sys_ufw,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_a,
                stderr=err_a,
            )
            self.assertEqual(code_a, 0, err_a.getvalue())
            ufw_prepend_calls = [
                c.args for c in runner_ufw.calls if c.args[:2] == ("ufw", "prepend")
            ]
            self.assertEqual(
                ufw_prepend_calls,
                [
                    ("ufw", "prepend", "allow", "2222/tcp", "comment", "wg-setup-ssh"),
                    ("ufw", "prepend", "allow", "22/tcp", "comment", "wg-setup-ssh"),
                ],
            )
            self.assertEqual(
                main(
                    ["peer", "add", "v6peer", "--non-interactive"],
                    system=sys_ufw,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            v6_client = read_secure_file(sys_ufw.paths.default_config_dir / "clients" / "v6peer.conf")
            self.assertIn("Endpoint = [2001:db8::1]:51820", v6_client)

            # Inject an unmanaged peer into wg0.conf and verify list/add/remove preservation
            wg_conf_path = sys_ufw.paths.default_config_dir / "wg0.conf"
            srv_obj = load_server_config_file(wg_conf_path, interface_name="wg0")
            srv_obj.peers.append(
                PeerConfig(
                    public_key=UNMANAGED_PUB,
                    managed=False,
                    allowed_ips=["10.8.0.3/32"],
                )
            )
            from wg_setup.config import save_server_config_file

            save_server_config_file(
                wg_conf_path,
                srv_obj,
                config_dir=sys_ufw.paths.default_config_dir,
                check_managed_dir=True,
                allow_overwrite=True,
            )
            out_list, err_list = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(["peer", "list"], system=sys_ufw, stdin=EncodedStringIO("", is_tty=False), stdout=out_list, stderr=err_list),
                0,
            )
            self.assertIn("(unmanaged)", out_list.getvalue())
            self.assertIn("unmanaged peer(s)", err_list.getvalue())
            # Next managed peer skips 10.8.0.3 (used by unmanaged) -> gets 10.8.0.4/32
            self.assertEqual(
                main(
                    ["peer", "add", "carol", "--non-interactive"],
                    system=sys_ufw,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            srv_with_carol = load_server_config_file(wg_conf_path, interface_name="wg0")
            carol = next(p for p in srv_with_carol.peers if p.name == "carol")
            self.assertEqual(carol.allowed_ips, ["10.8.0.4/32"])
            self.assertTrue(any((not p.managed) and p.public_key == UNMANAGED_PUB for p in srv_with_carol.peers))

            # Removing unmanaged peer name fails Exit 4
            self.assertEqual(
                main(
                    ["peer", "remove", "unmanaged", "--non-interactive", "--yes"],
                    system=sys_ufw,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.CONFLICT_ERROR),
            )

            # Case B: inactive firewall + --enable-firewall with nftables writes isolated nftables.conf
            runner_nft = make_standard_runner(
                has_ufw=False,
                has_nft=True,
                has_iptables=False,
                has_ip6tables=False,
                ssh_ports=(2222,),
            )
            sys_nft = make_system_adapter(root / "nft-host", runner_nft, is_root=True, ssh_ports=(2222,))
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.55", "--enable-firewall"],
                    system=sys_nft,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            self.assertTrue(sys_nft.paths.nftables_conf.exists())
            nft_conf_text = sys_nft.paths.nftables_conf.read_text(encoding="utf-8")
            self.assertIn("table inet wg_setup_filter", nft_conf_text)
            self.assertIn("2222", nft_conf_text)
            srv_nft = load_server_config_file(sys_nft.paths.default_config_dir / "wg0.conf", interface_name="wg0")
            self.assertTrue(any("inet wg_setup_wg0" in cmd for cmd in srv_nft.post_up))
            self.assertTrue(all(cmd.endswith("2>/dev/null || true") for cmd in srv_nft.post_down))

    def test_no_store_client_key_external_output_and_subnet_exhaustion_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner()
            sys_adapter = make_system_adapter(root, runner, is_root=True)
            ext_dir = ensure_secure_dir(root / "external-out", mode=0o700)
            ext1 = ext_dir / "alice.conf"
            ext2 = ext_dir / "bob.conf"

            # Custom interface wg1 + /30 subnet (server .1, max 1 peer .2)
            self.assertEqual(
                main(
                    [
                        "init",
                        "--non-interactive",
                        "--interface",
                        "wg1",
                        "--subnet",
                        "10.99.0.0/30",
                        "--endpoint",
                        "vpn.example.com",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )

            # Peer with default store=True AND --output saves BOTH locations (0600)
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "alice",
                        "--interface",
                        "wg1",
                        "--non-interactive",
                        "--output",
                        str(ext1),
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            wg_dir = sys_adapter.paths.default_config_dir
            self.assertTrue((wg_dir / "clients" / "alice.conf").exists())
            self.assertTrue(ext1.exists())
            assert_file_mode(wg_dir / "clients" / "alice.conf", 0o600)
            assert_file_mode(ext1, 0o600)
            self.assertEqual(
                read_secure_file(wg_dir / "clients" / "alice.conf"),
                read_secure_file(ext1),
            )

            # IP exhaustion on /30 blocks second peer with Exit 4
            self.assertEqual(
                main(
                    ["peer", "add", "second", "--interface", "wg1", "--non-interactive"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.CONFLICT_ERROR),
            )

            # Separate server for --no-store-client-key tests
            custom_dir = root / "unstored-wg"
            ctx = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=False)

            # --no-store-client-key + --output writes external only
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "bob",
                        "--config-dir",
                        str(custom_dir),
                        "--non-interactive",
                        "--no-store-client-key",
                        "--output",
                        str(ext2),
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            self.assertFalse((custom_dir / "clients" / "bob.conf").exists())
            assert_file_mode(ext2, 0o600)

            # peer show bob returns metadata with <NOT STORED ON SERVER> (Exit 0)
            out_meta, err_meta = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "show", "bob", "--config-dir", str(custom_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_meta,
                    stderr=err_meta,
                ),
                0,
            )
            self.assertIn(NOT_STORED_SECRET_VALUE, out_meta.getvalue())

            # peer show --reveal-secrets and peer qr on unstored peer -> Exit 4
            self.assertEqual(
                main(
                    ["peer", "show", "bob", "--non-interactive", "--reveal-secrets", "--config-dir", str(custom_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.CONFLICT_ERROR),
            )
            self.assertEqual(
                main(
                    ["peer", "qr", "bob", "--non-interactive", "--config-dir", str(custom_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.CONFLICT_ERROR),
            )

            # Overwriting existing ext2 without --force -> Exit 4; with --force -> Exit 0
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "carol",
                        "--config-dir",
                        str(custom_dir),
                        "--non-interactive",
                        "--no-store-client-key",
                        "--output",
                        str(ext2),
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.CONFLICT_ERROR),
            )
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "carol",
                        "--config-dir",
                        str(custom_dir),
                        "--non-interactive",
                        "--no-store-client-key",
                        "--output",
                        str(ext2),
                        "--force",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            carol_text = read_secure_file(ext2)
            self.assertIn("Address = 10.8.0.3/32", carol_text)

            # --no-store-client-key + --qr prints QR to stdout without storing client file
            out_qr, err_qr = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "erin",
                        "--config-dir",
                        str(custom_dir),
                        "--non-interactive",
                        "--no-store-client-key",
                        "--qr",
                        "--qr-format",
                        "ascii",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_qr,
                    stderr=err_qr,
                ),
                0,
                err_qr.getvalue(),
            )
            self.assertIn("### QR-ASCII ###", out_qr.getvalue())
            self.assertFalse((custom_dir / "clients" / "erin.conf").exists())
            assert_no_secrets_leaked(out_qr.getvalue() + err_qr.getvalue(), SERVER_PRIV)

            # Repeatable + CSV --ssh-port protected in nftables firewall rules
            runner_ssh = make_standard_runner(has_nft=True, has_iptables=False, has_ip6tables=False, ssh_ports=())
            sys_ssh = make_system_adapter(root / "ssh-multi", runner_ssh, is_root=True, ssh_ports=())
            self.assertEqual(
                main(
                    [
                        "init",
                        "--non-interactive",
                        "--endpoint",
                        "93.184.216.40",
                        "--enable-firewall",
                        "--ssh-port",
                        "22",
                        "--ssh-port",
                        "2222,2200",
                    ],
                    system=sys_ssh,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            nft_text = sys_ssh.paths.nftables_conf.read_text(encoding="utf-8")
            for port_str in ("22", "2200", "2222"):
                self.assertIn(port_str, nft_text)

    def test_m12_p2_34_multi_cidr_allowed_ips_inheritance_and_full_to_split_recalc_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner()
            sys_adapter = make_system_adapter(root, runner, is_root=False)
            split_dir = root / "split-multi"

            # 1) init split with multi-CIDR CSV --allowed-ips & --dns none
            err1 = EncodedStringIO()
            self.assertEqual(
                main(
                    [
                        "init",
                        "--non-interactive",
                        "--config-dir",
                        str(split_dir),
                        "--endpoint",
                        "203.0.113.10",
                        "--tunnel-mode",
                        "split",
                        "--allowed-ips",
                        "192.168.10.0/24,10.20.0.0/16",
                        "--dns",
                        "none",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=err1,
                ),
                0,
                err1.getvalue(),
            )
            srv_split = load_server_config_file(
                split_dir / "wg0.conf",
                interface_name="wg0",
                require_metadata=True,
            )
            self.assertEqual(
                srv_split.metadata.allowed_ips,
                ["10.8.0.0/24", "192.168.10.0/24", "10.20.0.0/16"],
            )
            self.assertIsNone(srv_split.metadata.dns)

            # 2) peer add p1 inherits multi-CIDR & DNS=none
            self.assertEqual(
                main(
                    ["peer", "add", "p1", "--non-interactive", "--config-dir", str(split_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            p1_text = read_secure_file(split_dir / "clients" / "p1.conf")
            self.assertIn("AllowedIPs = 10.8.0.0/24, 192.168.10.0/24, 10.20.0.0/16", p1_text)
            self.assertNotIn("DNS =", p1_text)

            # 3) peer add p2 overrides extra CIDRs with new multi-CIDR CSV
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "p2",
                        "--non-interactive",
                        "--config-dir",
                        str(split_dir),
                        "--allowed-ips",
                        "172.16.0.0/16,172.17.0.0/16",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            p2_text = read_secure_file(split_dir / "clients" / "p2.conf")
            self.assertIn("AllowedIPs = 10.8.0.0/24, 172.16.0.0/16, 172.17.0.0/16", p2_text)

            # 4) IPv6 FULL server -> peer add --tunnel-mode split recalculates default AllowedIPs
            full_v6_dir = root / "full-v6"
            self.assertEqual(
                main(
                    [
                        "init",
                        "--non-interactive",
                        "--config-dir",
                        str(full_v6_dir),
                        "--endpoint",
                        "203.0.113.11",
                        "--enable-ipv6",
                        "--tunnel-mode",
                        "full",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "p3",
                        "--non-interactive",
                        "--config-dir",
                        str(full_v6_dir),
                        "--tunnel-mode",
                        "split",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            p3_text = read_secure_file(full_v6_dir / "clients" / "p3.conf")
            self.assertIn("AllowedIPs = 10.8.0.0/24, fd42:42:42::/64", p3_text)

            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "p4",
                        "--non-interactive",
                        "--config-dir",
                        str(full_v6_dir),
                        "--tunnel-mode",
                        "split",
                        "--allowed-ips",
                        "192.168.50.0/24,fc00:1::/64",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            p4_text = read_secure_file(full_v6_dir / "clients" / "p4.conf")
            self.assertIn(
                "AllowedIPs = 10.8.0.0/24, fd42:42:42::/64, 192.168.50.0/24, fc00:1::/64",
                p4_text,
            )

    def test_m12_p2_34_firewall_nftables_iptables_ufw_active_and_enable_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) Active NFTABLES
            runner_nft_act = make_standard_runner(
                has_nft=True,
                nft_active=True,
                has_iptables=False,
                has_ip6tables=False,
                ssh_ports=(22, 2222),
            )
            sys_nft_act = make_system_adapter(root / "nft-act", runner_nft_act, is_root=True, ssh_ports=(22, 2222))
            err_nft_act = EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.20"],
                    system=sys_nft_act,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=err_nft_act,
                ),
                0,
                err_nft_act.getvalue(),
            )
            nft_inserts = [c.args for c in runner_nft_act.calls if c.args[:3] == ("nft", "insert", "rule")]
            self.assertTrue(any("tcp" in args and "{ 22, 2222 }" in args for args in nft_inserts))
            self.assertTrue(any("udp" in args and "51820" in args for args in nft_inserts))

            # 2) Active IPTABLES
            runner_ipt_act = make_standard_runner(
                has_iptables=True,
                has_ip6tables=True,
                iptables_active=True,
                ssh_ports=(22, 2222),
            )
            sys_ipt_act = make_system_adapter(root / "ipt-act", runner_ipt_act, is_root=True, ssh_ports=(22, 2222))
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.21"],
                    system=sys_ipt_act,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            ipt_v4_inputs = [
                c.args for c in runner_ipt_act.calls if c.args[:4] == ("iptables", "-I", "INPUT", "1")
            ]
            self.assertEqual(
                [args[args.index("--dport") + 1] for args in ipt_v4_inputs if "--dport" in args],
                ["51820", "2222", "22"],
            )
            self.assertTrue(any(c.args[:4] == ("ip6tables", "-I", "INPUT", "1") for c in runner_ipt_act.calls))

            # 3) NONE -> IPTABLES (--enable-firewall)
            runner_ipt_en = make_standard_runner(
                has_ufw=False,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=True,
                iptables_active=False,
                ssh_ports=(22, 2222),
            )
            sys_ipt_en = make_system_adapter(root / "ipt-en", runner_ipt_en, is_root=True, ssh_ports=(22, 2222))
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.22", "--enable-firewall"],
                    system=sys_ipt_en,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            self.assertTrue(any(c.args == ("iptables", "-P", "INPUT", "DROP") for c in runner_ipt_en.calls))
            self.assertTrue(any(c.args == ("ip6tables", "-P", "INPUT", "DROP") for c in runner_ipt_en.calls))

            # 4) NONE -> UFW (--enable-firewall)
            runner_ufw_en = make_standard_runner(
                has_ufw=True,
                ufw_active=False,
                ssh_ports=(22, 2222),
            )
            sys_ufw_en = make_system_adapter(root / "ufw-en", runner_ufw_en, is_root=True, ssh_ports=(22, 2222))
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.23", "--enable-firewall"],
                    system=sys_ufw_en,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            self.assertEqual(
                [c.args for c in runner_ufw_en.calls if c.args[:2] == ("ufw", "prepend")],
                [
                    ("ufw", "prepend", "allow", "2222/tcp", "comment", "wg-setup-ssh"),
                    ("ufw", "prepend", "allow", "22/tcp", "comment", "wg-setup-ssh"),
                ],
            )
            self.assertTrue(any(c.args == ("ufw", "--force", "enable") for c in runner_ufw_en.calls))
            self.assertIn("IPV6=yes", sys_ufw_en.paths.ufw_default_conf.read_text(encoding="utf-8"))

    def test_m12_p2_34_standalone_menu_reinit_reveal_secrets_and_zero_peer_info_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(public_ip="93.184.216.34", ssh_ports=(22,))
            sys_adapter = make_system_adapter(root, runner, is_root=True, ssh_ports=(22,))
            cfg_dir = root / "menu-e2e"
            ctx = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=True)

            scripted = "\n".join(
                [
                    "4",                   # Show / QR peer
                    "1",                   # alice
                    "3",                   # Reveal plaintext secrets
                    "y",                   # Confirm scrollback warning
                    "5",                   # Re-initialize server
                    "reinit.example.com",  # Endpoint
                    "",                    # Port
                    "",                    # Subnet
                    "n",                   # IPv6
                    "1",                   # Full tunnel
                    "",                    # DNS
                    "y",                   # Security preset
                    "y",                   # Confirm re-init
                    "n",                   # Skip first peer
                    "2",                   # Remove peer with 0 peers -> [INFO]
                    "4",                   # Show/QR with 0 peers -> [INFO]
                    "0",                   # Exit
                ]
            ) + "\n"
            out = EncodedStringIO(is_tty=True)
            err = EncodedStringIO(is_tty=True)
            rc = main(
                ["--config-dir", str(cfg_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO(scripted, is_tty=True),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn(PEER1_PRIV, out.getvalue())
            self.assertIn(
                "[WARN] Existing config and clients/ will be archived to backups/ before replacement.",
                err.getvalue(),
            )
            self.assertIn("[INFO] No managed peers found.", err.getvalue())
            archives = list(ctx.backups_dir.glob("wg0-*"))
            self.assertEqual(len(archives), 1)
            reloaded = load_server_config_file(ctx.config_path, interface_name="wg0", require_metadata=True)
            self.assertEqual(reloaded.metadata.endpoint, "reinit.example.com")
            self.assertEqual(reloaded.peers, [])
            assert_tree_permissions(cfg_dir)


if __name__ == "__main__":
    unittest.main()
