"""Unit tests for wg_setup.config server/client parsing, rendering, SSOT resolution, and stripping."""

from __future__ import annotations

import base64
import os
from pathlib import Path
import stat
import tempfile
import unittest

from wg_setup.config import (
    WG_QUICK_STRIP_KEYS,
    WG_SETUP_HEADER_KEYS,
    build_client_config_from_server,
    load_client_config_file,
    load_server_config_file,
    mask_client_config,
    parse_server_config,
    render_client_config,
    render_server_config,
    resolve_peer_allowed_ips,
    save_client_config_file,
    save_server_config_file,
    strip_wg_quick_directives,
)
from wg_setup.models import (
    ClientConfig,
    ConflictError,
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    ExitCode,
    NOT_STORED_SECRET_VALUE,
    PeerConfig,
    REDACTED_VALUE,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    ValidationError,
)


def _make_key(seed: bytes) -> str:
    """Return a valid canonical 32-byte Base64 WireGuard key for tests."""
    assert len(seed) == 1
    return base64.b64encode(seed * 32).decode("ascii")


SERVER_PRIV = _make_key(b"\x11")
SERVER_PUB = _make_key(b"\x12")
PEER1_PUB = _make_key(b"\x21")
PEER1_PSK = _make_key(b"\x22")
PEER1_PRIV = _make_key(b"\x23")
PEER2_PUB = _make_key(b"\x31")
PEER2_PSK = _make_key(b"\x32")
UNMANAGED_PUB_1 = _make_key(b"\x41")
UNMANAGED_PSK_1 = _make_key(b"\x42")
UNMANAGED_PUB_2 = _make_key(b"\x51")


def _full_headers_block(
    *,
    version: str = "1",
    tunnel_mode: str = "full",
    allowed_ips: str = "0.0.0.0/0",
    dns: str = "1.1.1.1",
    endpoint: str = "vpn.example.com",
    client_dir: str = "/etc/wireguard/clients",
    use_psk: str = "true",
    keepalive: str = "25",
    store_client_key: str = "true",
    ipv6_subnet: str = "none",
) -> str:
    return "\n".join(
        [
            f"# WG_SETUP_VERSION={version}",
            f"# WG_SETUP_TUNNEL_MODE={tunnel_mode}",
            f"# WG_SETUP_ALLOWED_IPS={allowed_ips}",
            f"# WG_SETUP_DNS={dns}",
            f"# WG_SETUP_ENDPOINT={endpoint}",
            f"# WG_SETUP_CLIENT_DIR={client_dir}",
            f"# WG_SETUP_USE_PSK={use_psk}",
            f"# WG_SETUP_KEEPALIVE={keepalive}",
            f"# WG_SETUP_STORE_CLIENT_KEY={store_client_key}",
            f"# WG_SETUP_IPV6_SUBNET={ipv6_subnet}",
        ]
    )


class TestServerMetadataAndInterfaceParsing(unittest.TestCase):
    """Tests for # WG_SETUP_* header parsing, defaults, and [Interface] rules."""

    def test_parses_full_headers_and_interface_directives_losslessly(self) -> None:
        text = "\n".join(
            [
                _full_headers_block(
                    tunnel_mode="split",
                    allowed_ips="10.8.0.0/24,fd42:42:42::/64,192.168.10.0/24",
                    dns="none",
                    endpoint="2001:db8::1",
                    use_psk="false",
                    keepalive="15",
                    store_client_key="false",
                    ipv6_subnet="fd42:42:42::/64",
                ),
                "# Leading user comment before Interface",
                "; Semicolon comment before Interface",
                "",
                "[Interface]",
                "Address = 10.8.0.1/24, fd42:42:42::1/64",
                "Address = 10.8.0.1/24",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
                "PostUp = ip6tables -A FORWARD -i %i -j ACCEPT",
                "PostDown = iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true; true",
                "# Custom interface note",
                "MTU = 1420",
                "FwMark = 0xca6c",
                "Table = off",
            ]
        )

        cfg = parse_server_config(text, interface_name="wg1")
        self.assertEqual(cfg.interface_name, "wg1")
        self.assertEqual(cfg.addresses, ["10.8.0.1/24", "fd42:42:42::1/64"])
        self.assertEqual(cfg.listen_port, 51820)
        self.assertEqual(cfg.private_key, SERVER_PRIV)
        self.assertEqual(
            cfg.post_up,
            [
                "iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
                "ip6tables -A FORWARD -i %i -j ACCEPT",
            ],
        )
        self.assertEqual(
            cfg.post_down,
            ["iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true; true"],
        )
        self.assertEqual(
            cfg.extra_interface_lines,
            [
                "# Leading user comment before Interface",
                "; Semicolon comment before Interface",
                "# Custom interface note",
                "MTU = 1420",
                "FwMark = 0xca6c",
                "Table = off",
            ],
        )

        meta = cfg.metadata
        self.assertEqual(meta.version, 1)
        self.assertEqual(meta.tunnel_mode, TunnelMode.SPLIT)
        self.assertEqual(
            meta.allowed_ips, ["10.8.0.0/24", "fd42:42:42::/64", "192.168.10.0/24"]
        )
        self.assertIsNone(meta.dns)
        self.assertEqual(meta.endpoint, "2001:db8::1")
        self.assertEqual(meta.client_dir, "/etc/wireguard/clients")
        self.assertFalse(meta.use_psk)
        self.assertEqual(meta.keepalive, 15)
        self.assertFalse(meta.store_client_key)
        self.assertEqual(meta.ipv6_subnet, "fd42:42:42::/64")

    def test_missing_headers_fallback_to_defaults_or_require_metadata_errors(self) -> None:
        minimal_text = "\n".join(
            [
                "# WG_SETUP_TUNNEL_MODE=split",
                "# WG_SETUP_ENDPOINT=",
                "[Interface]",
                "Address = 10.8.0.1/24",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
            ]
        )
        cfg = parse_server_config(minimal_text)
        defaults = ServerMetadata()
        self.assertEqual(cfg.metadata.version, defaults.version)
        self.assertEqual(cfg.metadata.tunnel_mode, TunnelMode.SPLIT)
        self.assertEqual(cfg.metadata.allowed_ips, defaults.allowed_ips)
        self.assertEqual(cfg.metadata.dns, defaults.dns)
        self.assertEqual(cfg.metadata.endpoint, "")
        self.assertEqual(cfg.metadata.use_psk, defaults.use_psk)
        self.assertEqual(cfg.metadata.keepalive, defaults.keepalive)
        self.assertEqual(cfg.metadata.store_client_key, defaults.store_client_key)
        self.assertIsNone(cfg.metadata.ipv6_subnet)

        no_headers_text = "\n".join(
            [
                "[Interface]",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
            ]
        )
        cfg_no_meta = parse_server_config(no_headers_text)
        self.assertEqual(cfg_no_meta.metadata, ServerMetadata())

        with self.assertRaises(ConflictError) as ctx:
            parse_server_config(minimal_text, require_metadata=True)
        self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)
        self.assertIn("WG_SETUP_VERSION", str(ctx.exception))

    def test_rejects_duplicate_unknown_and_invalid_headers(self) -> None:
        bad_header_cases = [
            "# WG_SETUP_UNKNOWN=1",
            "# WG_SETUP_NO_EQUALS",
            "# WG_SETUP_VERSION=1\n# WG_SETUP_VERSION=1",
            "# WG_SETUP_VERSION=2",
            "# WG_SETUP_VERSION=abc",
            "# WG_SETUP_TUNNEL_MODE=hybrid",
            "# WG_SETUP_ALLOWED_IPS=10.8.0.1/24",
            "# WG_SETUP_DNS=1.1.1.1,none",
            "# WG_SETUP_DNS=fe80::1%eth0",
            "# WG_SETUP_ENDPOINT=bad host",
            "# WG_SETUP_CLIENT_DIR=/tmp/bad\tdir",
            "# WG_SETUP_CLIENT_DIR=/tmp/bad\x00dir",
            "# WG_SETUP_USE_PSK=yes",
            "# WG_SETUP_KEEPALIVE=70000",
            "# WG_SETUP_STORE_CLIENT_KEY=0",
            "# WG_SETUP_IPV6_SUBNET=10.8.0.0/24",
        ]
        for header_line in bad_header_cases:
            text = f"{header_line}\n[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
            with self.subTest(header_line=header_line):
                with self.assertRaises(ConflictError) as ctx:
                    parse_server_config(text)
                self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_interface_structure_and_secret_non_leak_errors(self) -> None:
        secret_sentinel = "SECRET_PRIVATE_KEY_DO_NOT_LEAK_XYZ"
        conf_path = "/tmp/isolated/wg0.conf"

        # Invalid PrivateKey must include path & field name, never key or raw line.
        bad_priv_text = f"[Interface]\nListenPort = 51820\nPrivateKey = {secret_sentinel}\n"
        with self.assertRaises(ConflictError) as ctx:
            parse_server_config(bad_priv_text, source_path=conf_path)
        self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)
        self.assertIn(conf_path, str(ctx.exception))
        self.assertIn("PrivateKey", str(ctx.exception))
        self.assertNotIn(secret_sentinel, str(ctx.exception))

        # Placeholders / redacted markers on disk are also invalid PrivateKeys.
        for placeholder in (DRY_RUN_KEY_PLACEHOLDER, REDACTED_VALUE):
            with self.assertRaises(ConflictError):
                parse_server_config(
                    f"[Interface]\nListenPort = 51820\nPrivateKey = {placeholder}\n",
                    source_path=conf_path,
                )

        # Missing PrivateKey / missing ListenPort
        with self.assertRaises(ConflictError) as missing_pk:
            parse_server_config("[Interface]\nListenPort = 51820\n", source_path=conf_path)
        self.assertIn(conf_path, str(missing_pk.exception))
        self.assertIn("PrivateKey", str(missing_pk.exception))

        with self.assertRaises(ConflictError) as missing_port:
            parse_server_config(f"[Interface]\nPrivateKey = {SERVER_PRIV}\n", source_path=conf_path)
        self.assertIn(conf_path, str(missing_port.exception))
        self.assertIn("ListenPort", str(missing_port.exception))

        # Duplicate PrivateKey / duplicate ListenPort / invalid ListenPort
        with self.assertRaises(ConflictError) as dup_pk:
            parse_server_config(
                f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\nPrivateKey = {secret_sentinel}\n",
                source_path=conf_path,
            )
        self.assertNotIn(secret_sentinel, str(dup_pk.exception))
        self.assertNotIn(SERVER_PRIV, str(dup_pk.exception))

        bad_configs = [
            "",  # missing [Interface]
            f"[Peer]\nPublicKey = {PEER1_PUB}\n[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n",
            f"ListenPort = 51820\n[Interface]\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n[Interface]\n",
            f"[Interface]\nListenPort = 51820\nListenPort = 51821\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nListenPort = 65536\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nListenPort = 0\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nAddress = fe80::1%eth0/64\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nAddress = 10.8.0.1/24,\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n[CustomSection]\n",
            f"[Interface\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n",
            f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\nBadLineNoEquals\n",
        ]
        for bad in bad_configs:
            with self.assertRaises(ConflictError):
                parse_server_config(bad, source_path=conf_path)

        with self.assertRaises(ValidationError) as iface_err:
            parse_server_config(
                f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n",
                interface_name="../evil",
            )
        self.assertEqual(iface_err.exception.exit_code, ExitCode.USAGE_ERROR)


class TestPeerMarkersAndUnmanagedParsing(unittest.TestCase):
    """Tests for managed # BEGIN_PEER/# END_PEER blocks and unmanaged peers."""

    def test_parses_mixed_managed_and_unmanaged_peers_with_preceding_comments(self) -> None:
        text = "\n".join(
            [
                _full_headers_block(),
                "",
                "[Interface]",
                "Address = 10.8.0.1/24",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "# Interface trailing note",
                "",
                "# Unmanaged laptop peer",
                "; Added manually by admin",
                "[Peer]",
                f"PublicKey = {UNMANAGED_PUB_1}",
                f"PresharedKey = {UNMANAGED_PSK_1}",
                "AllowedIPs = 10.8.0.5/24, fd42:42:42::5/128",
                "PersistentKeepalive = 30",
                "Endpoint = 198.51.100.10:51820",
                "",
                "",
                "# BEGIN_PEER alice",
                "[Peer]",
                f"PublicKey = {PEER1_PUB}",
                f"PresharedKey = {PEER1_PSK}",
                "AllowedIPs = 10.8.0.2/32, fd42:42:42::2/128",
                "Endpoint = [2001:db8::50]:51821",
                "PersistentKeepalive = 25",
                "# Custom managed peer comment",
                "CustomPeerKey = foo",
                "# END_PEER alice",
                "",
                "# Unmanaged server-to-server peer",
                "[Peer]",
                f"PublicKey = {UNMANAGED_PUB_2}",
                "AllowedIPs = 10.8.0.9/32",
                "",
                "# BEGIN_PEER bob",
                "[Peer]",
                f"PublicKey = {PEER2_PUB}",
                "AllowedIPs = 10.8.0.3/32",
                "# END_PEER bob",
                "",
            ]
        )

        cfg = parse_server_config(text)
        self.assertEqual(cfg.extra_interface_lines, ["# Interface trailing note"])
        self.assertEqual(len(cfg.peers), 4)

        p0, p1, p2, p3 = cfg.peers
        self.assertFalse(p0.managed)
        self.assertIsNone(p0.name)
        self.assertEqual(p0.public_key, UNMANAGED_PUB_1)
        self.assertEqual(p0.preshared_key, UNMANAGED_PSK_1)
        # strict=False masks host bits in structured allowed_ips while raw_lines stays exact
        self.assertEqual(p0.allowed_ips, ["10.8.0.0/24", "fd42:42:42::5/128"])
        self.assertEqual(p0.persistent_keepalive, 30)
        self.assertEqual(p0.endpoint, "198.51.100.10:51820")
        self.assertEqual(
            p0.raw_lines,
            [
                "# Unmanaged laptop peer",
                "; Added manually by admin",
                "[Peer]",
                f"PublicKey = {UNMANAGED_PUB_1}",
                f"PresharedKey = {UNMANAGED_PSK_1}",
                "AllowedIPs = 10.8.0.5/24, fd42:42:42::5/128",
                "PersistentKeepalive = 30",
                "Endpoint = 198.51.100.10:51820",
            ],
        )

        self.assertTrue(p1.managed)
        self.assertEqual(p1.name, "alice")
        self.assertEqual(p1.public_key, PEER1_PUB)
        self.assertEqual(p1.preshared_key, PEER1_PSK)
        self.assertEqual(p1.allowed_ips, ["10.8.0.2/32", "fd42:42:42::2/128"])
        self.assertEqual(p1.endpoint, "[2001:db8::50]:51821")
        self.assertEqual(p1.persistent_keepalive, 25)
        self.assertEqual(p1.extra_lines, ["# Custom managed peer comment", "CustomPeerKey = foo"])

        self.assertFalse(p2.managed)
        self.assertEqual(
            p2.raw_lines,
            [
                "# Unmanaged server-to-server peer",
                "[Peer]",
                f"PublicKey = {UNMANAGED_PUB_2}",
                "AllowedIPs = 10.8.0.9/32",
            ],
        )

        self.assertTrue(p3.managed)
        self.assertEqual(p3.name, "bob")
        self.assertIsNone(p3.preshared_key)
        self.assertEqual(p3.allowed_ips, ["10.8.0.3/32"])

    def test_rejects_corrupted_peer_markers_and_secret_leaks(self) -> None:
        header = f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
        bad_psk = "SECRET_PSK_MUST_NOT_APPEAR"

        bad_blocks = [
            # Nested BEGIN_PEER
            f"# BEGIN_PEER a\n# BEGIN_PEER b\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER b\n# END_PEER a\n",
            # Unclosed BEGIN_PEER
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n",
            # Unmatched END_PEER
            "# END_PEER a\n",
            # Name mismatch
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER b\n",
            # Invalid peer name
            f"# BEGIN_PEER bad/name\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER bad/name\n",
            # Empty peer name
            f"# BEGIN_PEER\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER\n",
            # Duplicate managed peer name
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER a\n"
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER2_PUB}\nAllowedIPs = 10.8.0.3/32\n# END_PEER a\n",
            # Missing [Peer] inside block
            "# BEGIN_PEER a\n# END_PEER a\n",
            # Multiple [Peer] inside block
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n[Peer]\n# END_PEER a\n",
            # Wrong section inside block
            "# BEGIN_PEER a\n[Other]\n# END_PEER a\n",
            # Directive before [Peer]
            f"# BEGIN_PEER a\nPublicKey = {PEER1_PUB}\n[Peer]\nAllowedIPs = 10.8.0.2/32\n# END_PEER a\n",
            # Non-strict CIDR in managed peer
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/24\n# END_PEER a\n",
            # Managed peer missing PublicKey
            "# BEGIN_PEER a\n[Peer]\nAllowedIPs = 10.8.0.2/32\n# END_PEER a\n",
            # Managed peer missing AllowedIPs
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\n# END_PEER a\n",
            # Unmanaged peer missing PublicKey
            "[Peer]\nAllowedIPs = 10.8.0.5/32\n",
            # Directive after # END_PEER outside section
            f"# BEGIN_PEER a\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER a\nStrayKey = 1\n",
        ]
        for body in bad_blocks:
            with self.subTest(body=body):
                with self.assertRaises(ConflictError) as ctx:
                    parse_server_config(header + body)
                self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # Corrupted PresharedKey must not leak raw secret
        bad_psk_text = (
            header
            + f"# BEGIN_PEER alice\n[Peer]\nPublicKey = {PEER1_PUB}\nPresharedKey = {bad_psk}\nAllowedIPs = 10.8.0.2/32\n# END_PEER alice\n"
        )
        with self.assertRaises(ConflictError) as psk_ctx:
            parse_server_config(bad_psk_text, source_path="/tmp/wg0.conf")
        self.assertIn("PresharedKey", str(psk_ctx.exception))
        self.assertNotIn(bad_psk, str(psk_ctx.exception))
        self.assertNotIn(bad_psk, repr(psk_ctx.exception))
        self.assertIsNone(psk_ctx.exception.__cause__)

    def test_rejects_unexpected_secret_directives_and_duplicate_keys_with_no_cause(self) -> None:
        secret = "SUPER_SECRET_SENTINEL_VALUE_999"
        conf_path = "/tmp/isolated/wg0.conf"

        # [Interface] PresharedKey must be rejected without leaking secret and with __cause__ is None
        iface_psk_text = (
            f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
            f"PresharedKey = {secret}\n"
        )
        with self.assertRaises(ConflictError) as ctx_iface_psk:
            parse_server_config(iface_psk_text, source_path=conf_path)
        self.assertEqual(ctx_iface_psk.exception.exit_code, ExitCode.CONFLICT_ERROR)
        self.assertNotIn(secret, str(ctx_iface_psk.exception))
        self.assertNotIn(secret, repr(ctx_iface_psk.exception))
        self.assertIsNone(ctx_iface_psk.exception.__cause__)

        # Managed [Peer] PrivateKey must be rejected without leaking secret and with __cause__ is None
        peer_priv_text = (
            f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
            f"# BEGIN_PEER alice\n[Peer]\nPublicKey = {PEER1_PUB}\n"
            f"PrivateKey = {secret}\nAllowedIPs = 10.8.0.2/32\n# END_PEER alice\n"
        )
        with self.assertRaises(ConflictError) as ctx_peer_priv:
            parse_server_config(peer_priv_text, source_path=conf_path)
        self.assertEqual(ctx_peer_priv.exception.exit_code, ExitCode.CONFLICT_ERROR)
        self.assertNotIn(secret, str(ctx_peer_priv.exception))
        self.assertNotIn(secret, repr(ctx_peer_priv.exception))
        self.assertIsNone(ctx_peer_priv.exception.__cause__)

        # Verify __cause__ is None on invalid/duplicate PrivateKey and duplicate PresharedKey
        for secret_err_text in (
            f"[Interface]\nListenPort = 51820\nPrivateKey = {secret}\n",
            f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\nPrivateKey = {secret}\n",
            (
                f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
                f"# BEGIN_PEER alice\n[Peer]\nPublicKey = {PEER1_PUB}\n"
                f"PresharedKey = {PEER1_PSK}\nPresharedKey = {secret}\n"
                "AllowedIPs = 10.8.0.2/32\n# END_PEER alice\n"
            ),
            (
                f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
                f"[Peer]\nPublicKey = {UNMANAGED_PUB_1}\n"
                f"PresharedKey = {UNMANAGED_PSK_1}\nPresharedKey = {secret}\n"
                "AllowedIPs = 10.8.0.5/32\n"
            ),
        ):
            with self.subTest(secret_err_text=secret_err_text):
                with self.assertRaises(ConflictError) as ctx_secret:
                    parse_server_config(secret_err_text, source_path=conf_path)
                self.assertEqual(ctx_secret.exception.exit_code, ExitCode.CONFLICT_ERROR)
                self.assertNotIn(secret, str(ctx_secret.exception))
                self.assertNotIn(secret, repr(ctx_secret.exception))
                self.assertIsNone(ctx_secret.exception.__cause__)

        # Duplicate PublicKey inside a single [Peer] block (managed and unmanaged)
        for dup_pub_block in (
            f"# BEGIN_PEER alice\n[Peer]\nPublicKey = {PEER1_PUB}\nPublicKey = {PEER2_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER alice\n",
            f"[Peer]\nPublicKey = {UNMANAGED_PUB_1}\nPublicKey = {UNMANAGED_PUB_2}\nAllowedIPs = 10.8.0.5/32\n",
        ):
            with self.assertRaises(ConflictError) as ctx_dup_pub:
                parse_server_config(
                    f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n{dup_pub_block}"
                )
            self.assertEqual(ctx_dup_pub.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_postup_bracket_directives_parse_and_malformed_section_fails(self) -> None:
        text = "\n".join(
            [
                _full_headers_block(),
                "",
                "[Interface]",
                "Address = 10.8.0.1/24",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "PostUp = [ -f /tmp/x ]",
                "PostUp = logger [wg0]",
                "PostDown = [ -e /run/wg0 ]",
            ]
        )
        cfg = parse_server_config(text)
        self.assertEqual(cfg.post_up, ["[ -f /tmp/x ]", "logger [wg0]"])
        self.assertEqual(cfg.post_down, ["[ -e /run/wg0 ]"])

        rendered = render_server_config(cfg)
        self.assertIn("PostUp = [ -f /tmp/x ]", rendered)
        self.assertIn("PostUp = logger [wg0]", rendered)
        self.assertIn("PostDown = [ -e /run/wg0 ]", rendered)
        reparsed = parse_server_config(rendered)
        self.assertEqual(reparsed.post_up, cfg.post_up)
        self.assertEqual(reparsed.post_down, cfg.post_down)

        for malformed in ("Interface]", "[Interface"):
            with self.assertRaises(ConflictError) as ctx:
                parse_server_config(f"{malformed}\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n")
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_duplicate_public_key_across_peer_blocks_rejected_on_parse(self) -> None:
        base_iface = f"[Interface]\nListenPort = 51820\nPrivateKey = {SERVER_PRIV}\n"
        cases = [
            # managed + managed
            (
                f"# BEGIN_PEER alice\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER alice\n"
                f"# BEGIN_PEER bob\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.3/32\n# END_PEER bob\n"
            ),
            # managed + unmanaged
            (
                f"# BEGIN_PEER alice\n[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.2/32\n# END_PEER alice\n"
                f"[Peer]\nPublicKey = {PEER1_PUB}\nAllowedIPs = 10.8.0.3/32\n"
            ),
            # unmanaged + managed
            (
                f"[Peer]\nPublicKey = {UNMANAGED_PUB_1}\nAllowedIPs = 10.8.0.5/32\n"
                f"# BEGIN_PEER bob\n[Peer]\nPublicKey = {UNMANAGED_PUB_1}\nAllowedIPs = 10.8.0.3/32\n# END_PEER bob\n"
            ),
            # unmanaged + unmanaged
            (
                f"[Peer]\nPublicKey = {UNMANAGED_PUB_1}\nAllowedIPs = 10.8.0.5/32\n"
                f"[Peer]\nPublicKey = {UNMANAGED_PUB_1}\nAllowedIPs = 10.8.0.6/32\n"
            ),
        ]
        for body in cases:
            with self.subTest(body=body):
                with self.assertRaises(ConflictError) as ctx:
                    parse_server_config(base_iface + body)
                self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)


class TestServerConfigRenderingAndRoundtrip(unittest.TestCase):
    """Tests for render_server_config, header formatting, placeholders, and roundtrip."""

    def test_roundtrip_preserves_metadata_directives_managed_and_unmanaged_peers(self) -> None:
        original = ServerConfig(
            interface_name="wg0",
            addresses=["10.8.0.1/24", "fd42:42:42::1/64"],
            listen_port=51820,
            private_key=SERVER_PRIV,
            post_up=["iptables -A FORWARD -i %i -j ACCEPT; true"],
            post_down=["iptables -D FORWARD -i %i -j ACCEPT 2>/dev/null || true"],
            extra_interface_lines=["# Custom interface note", "MTU = 1420"],
            metadata=ServerMetadata(
                version=1,
                tunnel_mode=TunnelMode.SPLIT,
                allowed_ips=["10.8.0.0/24", "fd42:42:42::/64", "192.168.10.0/24"],
                dns=None,
                endpoint="vpn.example.com",
                client_dir="/etc/wireguard/clients",
                use_psk=True,
                keepalive=25,
                store_client_key=True,
                ipv6_subnet="fd42:42:42::/64",
            ),
            peers=[
                PeerConfig(
                    public_key=UNMANAGED_PUB_1,
                    name=None,
                    managed=False,
                    allowed_ips=["10.8.0.0/24"],
                    raw_lines=[
                        "# Manual peer preserved verbatim",
                        "[Peer]",
                        f"PublicKey = {UNMANAGED_PUB_1}",
                        "AllowedIPs = 10.8.0.99/24",
                    ],
                ),
                PeerConfig(
                    public_key=PEER1_PUB,
                    name="alice",
                    managed=True,
                    preshared_key=PEER1_PSK,
                    allowed_ips=["10.8.0.2/32", "fd42:42:42::2/128"],
                    persistent_keepalive=25,
                    endpoint="[2001:db8::5]:51820",
                    extra_lines=["# alice note"],
                ),
                PeerConfig(
                    public_key=UNMANAGED_PUB_2,
                    name=None,
                    managed=False,
                    allowed_ips=["10.8.0.50/32"],
                    raw_lines=[],  # fallback to structured fields
                ),
            ],
        )

        rendered = render_server_config(original)
        header_lines = rendered.splitlines()[: len(WG_SETUP_HEADER_KEYS)]
        for expected_key, line in zip(WG_SETUP_HEADER_KEYS, header_lines):
            self.assertTrue(line.startswith(f"# {expected_key}="), line)
        self.assertIn("# WG_SETUP_ALLOWED_IPS=10.8.0.0/24,fd42:42:42::/64,192.168.10.0/24", header_lines)
        self.assertIn("# WG_SETUP_DNS=none", header_lines)
        self.assertIn("# WG_SETUP_USE_PSK=true", header_lines)

        reparsed = parse_server_config(rendered)
        self.assertEqual(reparsed.metadata, original.metadata)
        self.assertEqual(reparsed.addresses, original.addresses)
        self.assertEqual(reparsed.listen_port, original.listen_port)
        self.assertEqual(reparsed.private_key, original.private_key)
        self.assertEqual(reparsed.post_up, original.post_up)
        self.assertEqual(reparsed.post_down, original.post_down)
        self.assertEqual(reparsed.extra_interface_lines, original.extra_interface_lines)
        self.assertEqual(len(reparsed.peers), 3)
        self.assertEqual(reparsed.peers[0].raw_lines, original.peers[0].raw_lines)
        self.assertEqual(reparsed.peers[1], original.peers[1])
        self.assertFalse(reparsed.peers[2].managed)
        self.assertEqual(reparsed.peers[2].public_key, UNMANAGED_PUB_2)
        self.assertEqual(reparsed.peers[2].allowed_ips, ["10.8.0.50/32"])

    def test_render_supports_dry_run_placeholder_and_redact_secrets(self) -> None:
        dry_cfg = ServerConfig(
            addresses=["10.8.0.1/24"],
            listen_port=51820,
            private_key=DRY_RUN_KEY_PLACEHOLDER,
            metadata=ServerMetadata(endpoint="198.51.100.1"),
            peers=[
                PeerConfig(
                    public_key=PEER1_PUB,
                    name="alice",
                    managed=True,
                    preshared_key=PEER1_PSK,
                    allowed_ips=["10.8.0.2/32"],
                )
            ],
        )
        rendered_redacted = render_server_config(dry_cfg, redact_secrets=True)
        self.assertIn(f"PrivateKey = {DRY_RUN_KEY_PLACEHOLDER}", rendered_redacted)
        self.assertIn(f"PresharedKey = {REDACTED_VALUE}", rendered_redacted)
        self.assertNotIn(PEER1_PSK, rendered_redacted)

        real_cfg = ServerConfig(
            addresses=["10.8.0.1/24"],
            listen_port=51820,
            private_key=SERVER_PRIV,
            metadata=ServerMetadata(endpoint="198.51.100.1"),
        )
        masked_real = render_server_config(real_cfg, redact_secrets=True)
        self.assertIn(f"PrivateKey = {REDACTED_VALUE}", masked_real)
        self.assertNotIn(SERVER_PRIV, masked_real)

    def test_render_rejects_secret_section_marker_extra_lines_and_duplicate_public_keys(self) -> None:
        secret = "SECRET_PROGRAMMATIC_LINE_LEAK_GUARD"
        dangerous_lines = [
            f"PrivateKey = {secret}",
            f"PresharedKey = {secret}",
            f"pRiVaTeKeY={secret}",
            f"pReShArEdKeY\t=\t{secret}",
            "[Peer]",
            "[Interface]",
            "Interface]",
            "# BEGIN_PEER injected",
            "# END_PEER injected",
            "#BEGIN_PEER injected",
            "# END_PEER",
        ]
        for bad_line in dangerous_lines:
            with self.subTest(bad_line=bad_line):
                cfg_iface = ServerConfig(
                    addresses=["10.8.0.1/24"],
                    listen_port=51820,
                    private_key=SERVER_PRIV,
                    extra_interface_lines=[bad_line],
                    metadata=ServerMetadata(endpoint="198.51.100.1"),
                )
                with self.assertRaises(ValidationError) as ctx_i:
                    render_server_config(cfg_iface)
                self.assertNotIn(secret, str(ctx_i.exception))
                self.assertNotIn(secret, repr(ctx_i.exception))

                cfg_peer = ServerConfig(
                    addresses=["10.8.0.1/24"],
                    listen_port=51820,
                    private_key=SERVER_PRIV,
                    metadata=ServerMetadata(endpoint="198.51.100.1"),
                    peers=[
                        PeerConfig(
                            public_key=PEER1_PUB,
                            name="alice",
                            managed=True,
                            allowed_ips=["10.8.0.2/32"],
                            extra_lines=[bad_line],
                        )
                    ],
                )
                with self.assertRaises(ValidationError) as ctx_p:
                    render_server_config(cfg_peer)
                self.assertNotIn(secret, str(ctx_p.exception))
                self.assertNotIn(secret, repr(ctx_p.exception))

        # Duplicate PublicKey across managed+managed, managed+unmanaged, unmanaged+unmanaged on render
        dup_render_cases = [
            [
                PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, allowed_ips=["10.8.0.2/32"]),
                PeerConfig(public_key=PEER1_PUB, name="bob", managed=True, allowed_ips=["10.8.0.3/32"]),
            ],
            [
                PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, allowed_ips=["10.8.0.2/32"]),
                PeerConfig(
                    public_key=PEER1_PUB,
                    managed=False,
                    allowed_ips=["10.8.0.5/32"],
                    raw_lines=["[Peer]", f"PublicKey = {PEER1_PUB}", "AllowedIPs = 10.8.0.5/32"],
                ),
            ],
            [
                PeerConfig(public_key=UNMANAGED_PUB_1, managed=False, allowed_ips=["10.8.0.5/32"]),
                PeerConfig(
                    public_key="",
                    managed=False,
                    allowed_ips=["10.8.0.6/32"],
                    raw_lines=["[Peer]", f"PublicKey = {UNMANAGED_PUB_1}", "AllowedIPs = 10.8.0.6/32"],
                ),
            ],
        ]
        for peers in dup_render_cases:
            with self.subTest(peers=peers):
                dup_cfg = ServerConfig(
                    addresses=["10.8.0.1/24"],
                    listen_port=51820,
                    private_key=SERVER_PRIV,
                    metadata=ServerMetadata(endpoint="198.51.100.1"),
                    peers=peers,
                )
                with self.assertRaises(ConflictError) as ctx_dup:
                    render_server_config(dup_cfg)
                self.assertEqual(ctx_dup.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_multi_step_roundtrip_preserves_unmanaged_and_interface_directives(self) -> None:
        initial_text = "\n".join(
            [
                _full_headers_block(),
                "",
                "[Interface]",
                "Address = 10.8.0.1/24",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "PostUp = [ -f /tmp/wg-hook ]",
                "# Interface custom comment",
                "MTU = 1420",
                "FwMark = 0xca6c",
                "",
                "# Unmanaged remote site",
                "[Peer]",
                f"PublicKey = {UNMANAGED_PUB_1}",
                f"PresharedKey = {UNMANAGED_PSK_1}",
                "",
                "# Unmanaged note inside peer",
                "AllowedIPs = 10.8.0.50/24",
                "PersistentKeepalive = 30",
            ]
        ) + "\n"

        cfg1 = parse_server_config(initial_text)
        cfg1.peers.append(
            PeerConfig(
                public_key=PEER1_PUB,
                name="alice",
                managed=True,
                preshared_key=PEER1_PSK,
                allowed_ips=["10.8.0.2/32"],
                persistent_keepalive=25,
            )
        )
        rendered1 = render_server_config(cfg1)
        self.assertTrue(rendered1.isascii())

        cfg2 = parse_server_config(rendered1)
        self.assertEqual(len(cfg2.peers), 2)
        cfg2.peers = [p for p in cfg2.peers if not (p.managed and p.name == "alice")]
        rendered2 = render_server_config(cfg2)
        self.assertTrue(rendered2.isascii())

        cfg3 = parse_server_config(rendered2)
        self.assertEqual(cfg3.extra_interface_lines, ["# Interface custom comment", "MTU = 1420", "FwMark = 0xca6c"])
        self.assertEqual(cfg3.post_up, ["[ -f /tmp/wg-hook ]"])
        self.assertEqual(len(cfg3.peers), 1)
        self.assertFalse(cfg3.peers[0].managed)
        self.assertEqual(cfg3.peers[0].preshared_key, UNMANAGED_PSK_1)
        self.assertEqual(cfg3.peers[0].raw_lines, cfg1.peers[0].raw_lines)

    def test_roundtrip_preserves_bracket_comments_while_rejecting_non_comment_sections_and_markers(
        self,
    ) -> None:
        bracket_comments = ["# [disabled]", "; old [Peer]", "# note [tag]"]
        text = "\n".join(
            [
                _full_headers_block(),
                "",
                "[Interface]",
                "Address = 10.8.0.1/24",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                *bracket_comments,
                "",
                "# BEGIN_PEER alice",
                "[Peer]",
                f"PublicKey = {PEER1_PUB}",
                "AllowedIPs = 10.8.0.2/32",
                *bracket_comments,
                "# END_PEER alice",
            ]
        ) + "\n"

        cfg1 = parse_server_config(text)
        self.assertEqual(cfg1.extra_interface_lines, bracket_comments)
        self.assertEqual(len(cfg1.peers), 1)
        self.assertEqual(cfg1.peers[0].extra_lines, bracket_comments)

        rendered = render_server_config(cfg1)
        cfg2 = parse_server_config(rendered)
        self.assertEqual(cfg2.extra_interface_lines, bracket_comments)
        self.assertEqual(cfg2.peers[0].extra_lines, bracket_comments)

        # Also accept indented bracket comments and region tags in ServerConfig rendering
        extra_comment_cfg = ServerConfig(
            addresses=["10.8.0.1/24"],
            listen_port=51820,
            private_key=SERVER_PRIV,
            extra_interface_lines=["# region [eu-west]", "  # [disabled]"],
            metadata=ServerMetadata(endpoint="198.51.100.1"),
            peers=[
                PeerConfig(
                    public_key=PEER1_PUB,
                    name="alice",
                    managed=True,
                    allowed_ips=["10.8.0.2/32"],
                    extra_lines=["# region [eu-west]", "  ; old [Peer]"],
                )
            ],
        )
        reparsed_extra = parse_server_config(render_server_config(extra_comment_cfg))
        self.assertEqual(reparsed_extra.extra_interface_lines, ["# region [eu-west]", "  # [disabled]"])
        self.assertEqual(reparsed_extra.peers[0].extra_lines, ["# region [eu-west]", "  ; old [Peer]"])

        # Non-comment section headers and peer marker comments remain rejected
        for forbidden in ("[Peer]", "Interface]", "# BEGIN_PEER x", "# END_PEER x"):
            with self.subTest(forbidden=forbidden):
                bad_iface = ServerConfig(
                    addresses=["10.8.0.1/24"],
                    listen_port=51820,
                    private_key=SERVER_PRIV,
                    extra_interface_lines=[forbidden],
                    metadata=ServerMetadata(endpoint="198.51.100.1"),
                )
                with self.assertRaises(ValidationError):
                    render_server_config(bad_iface)

                bad_peer = ServerConfig(
                    addresses=["10.8.0.1/24"],
                    listen_port=51820,
                    private_key=SERVER_PRIV,
                    metadata=ServerMetadata(endpoint="198.51.100.1"),
                    peers=[
                        PeerConfig(
                            public_key=PEER1_PUB,
                            name="alice",
                            managed=True,
                            allowed_ips=["10.8.0.2/32"],
                            extra_lines=[forbidden],
                        )
                    ],
                )
                with self.assertRaises(ValidationError):
                    render_server_config(bad_peer)


class TestClientConfigRenderingAndSSOTResolution(unittest.TestCase):
    """Tests for §4.4 SSOT AllowedIPs resolution, DNS inheritance, and client rendering."""

    def _make_server(
        self,
        *,
        tunnel_mode: TunnelMode = TunnelMode.FULL,
        allowed_ips: list[str] | None = None,
        dns: list[str] | None = None,
        endpoint: str = "2001:db8::1",
        ipv6: bool = False,
    ) -> ServerConfig:
        addrs = ["10.8.0.1/24"]
        ipv6_subnet = None
        if ipv6:
            addrs.append("fd42:42:42::1/64")
            ipv6_subnet = "fd42:42:42::/64"
        return ServerConfig(
            addresses=addrs,
            listen_port=51820,
            private_key=SERVER_PRIV,
            metadata=ServerMetadata(
                tunnel_mode=tunnel_mode,
                allowed_ips=allowed_ips if allowed_ips is not None else ["0.0.0.0/0"],
                dns=dns,
                endpoint=endpoint,
                ipv6_subnet=ipv6_subnet,
            ),
        )

    def test_resolve_peer_allowed_ips_all_spec_branches(self) -> None:
        srv_full_v4 = self._make_server(tunnel_mode=TunnelMode.FULL, ipv6=False)
        srv_full_dual = self._make_server(tunnel_mode=TunnelMode.FULL, ipv6=True)
        srv_split_v4 = self._make_server(
            tunnel_mode=TunnelMode.SPLIT,
            allowed_ips=["10.8.0.0/24", "172.16.0.0/12"],
            ipv6=False,
        )
        srv_split_dual = self._make_server(
            tunnel_mode=TunnelMode.SPLIT,
            allowed_ips=["10.8.0.0/24", "fd42:42:42::/64", "172.16.0.0/12"],
            ipv6=True,
        )

        # Full without override
        self.assertEqual(resolve_peer_allowed_ips(srv_full_v4), ["0.0.0.0/0"])
        self.assertEqual(resolve_peer_allowed_ips(srv_full_dual), ["0.0.0.0/0", "::/0"])
        self.assertEqual(
            resolve_peer_allowed_ips(srv_split_dual, tunnel_mode=TunnelMode.FULL),
            ["0.0.0.0/0", "::/0"],
        )

        # Effective full + explicit allowed_ips -> ValidationError (Exit 2)
        with self.assertRaises(ValidationError) as full_err:
            resolve_peer_allowed_ips(srv_full_v4, allowed_ips=["192.168.1.0/24"])
        self.assertEqual(full_err.exception.exit_code, ExitCode.USAGE_ERROR)

        with self.assertRaises(ValidationError):
            resolve_peer_allowed_ips(
                srv_split_v4,
                tunnel_mode=TunnelMode.FULL,
                allowed_ips=["192.168.1.0/24"],
            )

        # Split + explicit allowed_ips -> replaces SSOT extra CIDRs and prepends server subnets
        self.assertEqual(
            resolve_peer_allowed_ips(
                srv_split_dual,
                allowed_ips=["192.168.1.0/24", "10.8.0.0/24"],
            ),
            ["10.8.0.0/24", "fd42:42:42::/64", "192.168.1.0/24"],
        )

        # Split + no allowed_ips + omitted or same mode -> inherits full SSOT list
        self.assertEqual(
            resolve_peer_allowed_ips(srv_split_v4),
            ["10.8.0.0/24", "172.16.0.0/12"],
        )
        self.assertEqual(
            resolve_peer_allowed_ips(srv_split_v4, tunnel_mode=TunnelMode.SPLIT),
            ["10.8.0.0/24", "172.16.0.0/12"],
        )

        # Full -> split override without explicit allowed_ips -> recalculates server subnets only
        self.assertEqual(
            resolve_peer_allowed_ips(srv_full_v4, tunnel_mode=TunnelMode.SPLIT),
            ["10.8.0.0/24"],
        )
        self.assertEqual(
            resolve_peer_allowed_ips(srv_full_dual, tunnel_mode=TunnelMode.SPLIT),
            ["10.8.0.0/24", "fd42:42:42::/64"],
        )

        # Non-canonical IPv6 CIDR dedup equivalence & str inputs for tunnel_mode / allowed_ips
        self.assertEqual(
            resolve_peer_allowed_ips(
                srv_split_dual,
                tunnel_mode="split",
                allowed_ips="192.168.1.0/24,fd42:42:42:0:0:0:0:0/64",
            ),
            ["10.8.0.0/24", "fd42:42:42::/64", "192.168.1.0/24"],
        )
        self.assertEqual(
            resolve_peer_allowed_ips(srv_split_dual, tunnel_mode="full"),
            ["0.0.0.0/0", "::/0"],
        )

    def test_build_client_config_dns_inheritance_addresses_and_missing_endpoint(self) -> None:
        srv_full = self._make_server(
            tunnel_mode=TunnelMode.FULL,
            dns=["1.1.1.1"],
            endpoint="2001:db8::1",
            ipv6=True,
        )
        peer = PeerConfig(
            public_key=PEER1_PUB,
            name="alice",
            managed=True,
            preshared_key=PEER1_PSK,
            allowed_ips=["10.8.0.2/32", "fd42:42:42::2/128"],
        )

        # Overriding tunnel_mode only (dns unset) recalculates AllowedIPs & inherits server DNS
        client = build_client_config_from_server(
            srv_full,
            peer,
            SERVER_PUB,
            client_private_key=PEER1_PRIV,
            tunnel_mode=TunnelMode.SPLIT,
        )
        self.assertEqual(client.addresses, ["10.8.0.2/32", "fd42:42:42::2/128"])
        self.assertEqual(client.allowed_ips, ["10.8.0.0/24", "fd42:42:42::/64"])
        self.assertEqual(client.dns, ["1.1.1.1"])
        self.assertEqual(client.formatted_endpoint, "[2001:db8::1]:51820")

        # Explicit dns=None clears DNS; explicit dns=[...] overrides DNS
        client_no_dns = build_client_config_from_server(
            srv_full,
            peer,
            SERVER_PUB,
            dns=None,
        )
        self.assertIsNone(client_no_dns.dns)

        client_custom_dns = build_client_config_from_server(
            srv_full,
            peer,
            SERVER_PUB,
            dns=["9.9.9.9", "8.8.8.8"],
        )
        self.assertEqual(client_custom_dns.dns, ["9.9.9.9", "8.8.8.8"])

        # Empty WG_SETUP_ENDPOINT raises ConflictError (Exit 4)
        srv_no_endpoint = self._make_server(endpoint="")
        with self.assertRaises(ConflictError) as ep_ctx:
            build_client_config_from_server(srv_no_endpoint, peer, SERVER_PUB)
        self.assertEqual(ep_ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # Explicit overrides for keepalive, mtu, endpoint_host, endpoint_port, and split->full dns inheritance
        srv_split_no_dns = self._make_server(
            tunnel_mode=TunnelMode.SPLIT,
            allowed_ips=["10.8.0.0/24"],
            dns=None,
            endpoint="198.51.100.2",
        )
        overridden = build_client_config_from_server(
            srv_split_no_dns,
            peer,
            DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
            client_private_key=DRY_RUN_KEY_PLACEHOLDER,
            tunnel_mode=TunnelMode.FULL,
            keepalive=0,
            mtu=1280,
            endpoint_host="override.example.com",
            endpoint_port=51821,
        )
        self.assertIsNone(overridden.dns)
        self.assertEqual(overridden.allowed_ips, ["0.0.0.0/0"])
        self.assertEqual(overridden.persistent_keepalive, 0)
        self.assertEqual(overridden.mtu, 1280)
        self.assertEqual(overridden.formatted_endpoint, "override.example.com:51821")
        self.assertEqual(overridden.private_key, DRY_RUN_KEY_PLACEHOLDER)
        self.assertEqual(overridden.server_public_key, DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER)

    def test_render_client_config_omits_dns_none_formats_ipv6_and_masks_secrets(self) -> None:
        client = ClientConfig(
            peer_name="alice",
            addresses=["10.8.0.2/32", "fd42:42:42::2/128"],
            private_key=PEER1_PRIV,
            dns=None,
            server_public_key=SERVER_PUB,
            preshared_key=PEER1_PSK,
            endpoint_host="2001:db8::1",
            endpoint_port=51820,
            allowed_ips=["0.0.0.0/0", "::/0"],
            persistent_keepalive=0,
            mtu=1420,
        )
        rendered = render_client_config(client)
        self.assertNotIn("DNS =", rendered)
        self.assertNotIn("PersistentKeepalive", rendered)
        self.assertIn("MTU = 1420", rendered)
        self.assertIn("Endpoint = [2001:db8::1]:51820", rendered)
        self.assertIn(f"PrivateKey = {PEER1_PRIV}", rendered)
        self.assertIn(f"PresharedKey = {PEER1_PSK}", rendered)

        masked = mask_client_config(rendered)
        self.assertIn(f"PrivateKey = {REDACTED_VALUE}", masked)
        self.assertIn(f"PresharedKey = {REDACTED_VALUE}", masked)
        self.assertNotIn(PEER1_PRIV, masked)
        self.assertNotIn(PEER1_PSK, masked)

        # Not-stored key & dry-run server key placeholder
        unstored_client = ClientConfig(
            peer_name="alice",
            addresses=["10.8.0.2/32"],
            private_key=None,
            dns=["1.1.1.1"],
            server_public_key=DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
            preshared_key=None,
            endpoint_host="vpn.example.com",
            endpoint_port=51820,
            allowed_ips=["0.0.0.0/0"],
            persistent_keepalive=25,
        )
        unstored_text = render_client_config(unstored_client, redact_secrets=True)
        self.assertIn(f"PrivateKey = {NOT_STORED_SECRET_VALUE}", unstored_text)
        self.assertIn(f"PublicKey = {DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER}", unstored_text)
        self.assertIn("DNS = 1.1.1.1", unstored_text)
        self.assertIn("PersistentKeepalive = 25", unstored_text)

        # Invalid MTU (including bool!) must be rejected
        for bad_mtu in (True, False, 0, -1, 65536):
            bad_client = ClientConfig(
                peer_name="alice",
                addresses=["10.8.0.2/32"],
                private_key=PEER1_PRIV,
                server_public_key=SERVER_PUB,
                endpoint_host="198.51.100.1",
                endpoint_port=51820,
                allowed_ips=["0.0.0.0/0"],
                mtu=bad_mtu,  # type: ignore[arg-type]
            )
            with self.assertRaises(ValidationError):
                render_client_config(bad_client)


class TestServerAndClientFileIO(unittest.TestCase):
    """Tests for secure 0700/0600 file loading/saving and error handling."""

    def test_save_and_load_server_and_client_configs_with_0600_and_0700(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "wireguard"
            server_path = cfg_dir / "wg0.conf"
            client_path = cfg_dir / "clients" / "alice.conf"

            server_cfg = ServerConfig(
                interface_name="wg0",
                addresses=["10.8.0.1/24"],
                listen_port=51820,
                private_key=SERVER_PRIV,
                metadata=ServerMetadata(endpoint="vpn.example.com"),
                peers=[
                    PeerConfig(
                        public_key=PEER1_PUB,
                        name="alice",
                        managed=True,
                        preshared_key=PEER1_PSK,
                        allowed_ips=["10.8.0.2/32"],
                    )
                ],
            )
            save_server_config_file(
                server_path,
                server_cfg,
                config_dir=cfg_dir,
                check_managed_dir=True,
            )
            self.assertEqual(stat.S_IMODE(os.stat(cfg_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(server_path).st_mode), 0o600)

            loaded_server = load_server_config_file(server_path, require_metadata=True)
            self.assertEqual(loaded_server.private_key, SERVER_PRIV)
            self.assertEqual(loaded_server.peers[0].name, "alice")

            client_cfg = build_client_config_from_server(
                loaded_server,
                loaded_server.peers[0],
                SERVER_PUB,
                client_private_key=PEER1_PRIV,
            )
            save_client_config_file(
                client_path,
                client_cfg,
                config_dir=cfg_dir,
                check_managed_dir=True,
            )
            self.assertEqual(stat.S_IMODE(os.stat(client_path.parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(client_path).st_mode), 0o600)

            client_text = load_client_config_file(client_path)
            self.assertIn(f"PrivateKey = {PEER1_PRIV}", client_text)

            # External --output target safety enforcement
            ext_out = Path(tmp) / "export.conf"
            save_client_config_file(
                ext_out,
                client_cfg,
                allow_overwrite=False,
                force=False,
                config_dir=cfg_dir,
            )
            self.assertEqual(stat.S_IMODE(os.stat(ext_out).st_mode), 0o600)
            with self.assertRaises(ConflictError):
                save_client_config_file(
                    ext_out,
                    client_cfg,
                    allow_overwrite=False,
                    force=False,
                    config_dir=cfg_dir,
                )
            save_client_config_file(
                ext_out,
                client_cfg,
                allow_overwrite=False,
                force=True,
                config_dir=cfg_dir,
            )

            # External write targeting inside config_dir must be blocked
            with self.assertRaises(ConflictError):
                save_client_config_file(
                    cfg_dir / "clients" / "invade.conf",
                    client_cfg,
                    allow_overwrite=False,
                    force=False,
                    config_dir=cfg_dir,
                )

    def test_missing_file_raises_conflict_and_symlink_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.conf"
            with self.assertRaises(ConflictError) as srv_err:
                load_server_config_file(missing)
            self.assertEqual(srv_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            with self.assertRaises(ConflictError) as cli_err:
                load_client_config_file(missing)
            self.assertEqual(cli_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            real_file = Path(tmp) / "real.conf"
            real_file.write_text("[Interface]\n", encoding="utf-8")
            link_file = Path(tmp) / "link.conf"
            os.symlink(real_file, link_file)
            with self.assertRaises(ValidationError):
                load_client_config_file(link_file)


class TestStripWgQuickDirectives(unittest.TestCase):
    """Tests for strip_wg_quick_directives used before wg syncconf."""

    def test_strips_comments_blank_lines_and_case_insensitive_wg_quick_keys(self) -> None:
        self.assertEqual(
            WG_QUICK_STRIP_KEYS,
            frozenset(
                {
                    "address",
                    "dns",
                    "mtu",
                    "table",
                    "preup",
                    "postup",
                    "predown",
                    "postdown",
                    "saveconfig",
                }
            ),
        )

        raw_conf = "\n".join(
            [
                "# WG_SETUP_VERSION=1",
                "; semicolon header comment",
                "",
                "   # indented comment",
                "[Interface]",
                "Address = 10.8.0.1/24",
                "aDdReSs = fd42:42:42::1/64",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "FwMark = 0x1234",
                "DNS = 1.1.1.1",
                "mTu = 1420",
                "Table = off",
                "PreUp = echo preup",
                "POSTUP = iptables -A FORWARD -i %i -j ACCEPT",
                "PreDown = echo predown",
                "postdown = iptables -D FORWARD -i %i -j ACCEPT",
                "SaveConfig = true",
                "",
                "# BEGIN_PEER alice",
                "[Peer]",
                f"PublicKey = {PEER1_PUB}",
                f"PresharedKey = {PEER1_PSK}",
                "AllowedIPs = 10.8.0.2/32",
                "PersistentKeepalive = 25",
                "# END_PEER alice",
                "",
            ]
        )

        stripped = strip_wg_quick_directives(raw_conf)
        expected = "\n".join(
            [
                "[Interface]",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "FwMark = 0x1234",
                "[Peer]",
                f"PublicKey = {PEER1_PUB}",
                f"PresharedKey = {PEER1_PSK}",
                "AllowedIPs = 10.8.0.2/32",
                "PersistentKeepalive = 25",
            ]
        ) + "\n"
        self.assertEqual(stripped, expected)
        self.assertEqual(strip_wg_quick_directives("# only comments\n\n; more\n"), "")

    def test_strip_wg_quick_case_insensitive_sections_tabs_equals_crlf_and_peer_preserve(self) -> None:
        raw_conf = "\r\n".join(
            [
                "[interface]",
                "Address\t=\t10.8.0.1/24",
                "MTU=1420",
                "ListenPort=51820",
                f"PrivateKey\t=\t{SERVER_PRIV}",
                "",
                "[PEER]",
                f"PublicKey = {PEER1_PUB}",
                "Address = 10.8.0.2/32",
                "MTU\t=\t1280",
                "AllowedIPs=10.8.0.2/32",
                "",
                "[INTERFACE]",
                "PreUp=echo hi",
                "FwMark\t=\t0x42",
                "",
            ]
        )
        stripped = strip_wg_quick_directives(raw_conf)
        expected = "\n".join(
            [
                "[interface]",
                "ListenPort=51820",
                f"PrivateKey\t=\t{SERVER_PRIV}",
                "[PEER]",
                f"PublicKey = {PEER1_PUB}",
                "Address = 10.8.0.2/32",
                "MTU\t=\t1280",
                "AllowedIPs=10.8.0.2/32",
                "[INTERFACE]",
                "FwMark\t=\t0x42",
            ]
        ) + "\n"
        self.assertEqual(stripped, expected)
        self.assertNotIn("\r", stripped)

    def test_v020_nft_nat_postup_postdown_roundtrip_and_strip(self) -> None:
        nft_post_up = [
            "nft add table inet wg_setup_wg0",
            "nft add chain inet wg_setup_wg0 postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'",
            'nft add rule inet wg_setup_wg0 postrouting oifname \'"eth0"\' ip saddr 10.8.0.0/24 masquerade',
            'nft add rule inet wg_setup_wg0 postrouting oifname \'"eth0"\' ip6 saddr fd42:42:42::/64 masquerade',
        ]
        nft_post_down = ["nft delete table inet wg_setup_wg0 2>/dev/null || true"]
        cfg = ServerConfig(
            addresses=["10.8.0.1/24", "fd42:42:42::1/64"],
            listen_port=51820,
            private_key=SERVER_PRIV,
            post_up=nft_post_up,
            post_down=nft_post_down,
            metadata=ServerMetadata(
                endpoint="198.51.100.1",
                ipv6_subnet="fd42:42:42::/64",
            ),
            peers=[
                PeerConfig(
                    public_key=PEER1_PUB,
                    name="alice",
                    managed=True,
                    allowed_ips=["10.8.0.2/32", "fd42:42:42::2/128"],
                )
            ],
        )

        rendered = render_server_config(cfg)
        reparsed = parse_server_config(rendered)
        self.assertEqual(reparsed.post_up, nft_post_up)
        self.assertEqual(reparsed.post_down, nft_post_down)

        stripped = strip_wg_quick_directives(rendered)
        expected = "\n".join(
            [
                "[Interface]",
                "ListenPort = 51820",
                f"PrivateKey = {SERVER_PRIV}",
                "[Peer]",
                f"PublicKey = {PEER1_PUB}",
                "AllowedIPs = 10.8.0.2/32, fd42:42:42::2/128",
            ]
        ) + "\n"
        self.assertEqual(stripped, expected)


if __name__ == "__main__":
    unittest.main()
