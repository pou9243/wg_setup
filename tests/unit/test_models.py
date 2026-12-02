"""Unit tests for wg_setup domain models, exit codes, exceptions, and validators."""

from __future__ import annotations

import builtins
from ipaddress import IPv4Network, IPv6Network
import unittest

import wg_setup
from wg_setup import (
    ClientConfig,
    ConflictError,
    ExecutionError,
    ExecutionPlan,
    ExitCode,
    FirewallBackend,
    PeerConfig,
    PlanStep,
    PreflightResult,
    QrFormat,
    SSHDetectionResult,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    UndoAction,
    UndoStatus,
    ValidationError,
    WgEnvironmentError,
    WgSetupError,
    __version__,
)
from wg_setup.models import (
    DEFAULT_FULL_DNS,
    DEFAULT_INTERFACE,
    DEFAULT_IPV4_SUBNET,
    DEFAULT_IPV6_SUBNET,
    DEFAULT_KEEPALIVE,
    DEFAULT_PORT,
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    NOT_STORED_SECRET_VALUE,
    REDACTED_VALUE,
    format_endpoint_address,
    validate_allowed_ips_csv,
    validate_dns_csv,
    validate_endpoint,
    validate_interface_name,
    validate_ipv4_subnet,
    validate_ipv6_subnet,
    validate_keepalive,
    validate_nic_name,
    validate_no_ini_or_control_chars,
    validate_output_path_syntax,
    validate_peer_name,
    validate_port,
    validate_ssh_ports,
)


def _assert_safe_ascii_message(testcase: unittest.TestCase, exc: ValidationError) -> None:
    msg = str(exc)
    testcase.assertTrue(msg)
    testcase.assertTrue(msg.isascii(), f"Error message is not 7-bit ASCII: {msg!r}")
    for ch in msg:
        code = ord(ch)
        testcase.assertGreaterEqual(code, 0x20, f"Control char in error message: {msg!r}")
        testcase.assertNotEqual(code, 0x7F, f"DEL char in error message: {msg!r}")


class TestPackageExportsAndConstants(unittest.TestCase):
    def test_version_and_all_exports(self) -> None:
        self.assertEqual(__version__, "0.2.0")
        expected_all = [
            "__version__",
            "ExitCode",
            "WgSetupError",
            "ValidationError",
            "WgEnvironmentError",
            "ConflictError",
            "ExecutionError",
            "TunnelMode",
            "QrFormat",
            "FirewallBackend",
            "UndoStatus",
            "ServerMetadata",
            "PeerConfig",
            "ServerConfig",
            "ClientConfig",
            "PlanStep",
            "ExecutionPlan",
            "UndoAction",
            "SSHDetectionResult",
            "PreflightResult",
        ]
        self.assertEqual(wg_setup.__all__, expected_all)
        for symbol in expected_all:
            with self.subTest(symbol=symbol):
                self.assertTrue(hasattr(wg_setup, symbol))

    def test_constants(self) -> None:
        self.assertEqual(DEFAULT_INTERFACE, "wg0")
        self.assertEqual(DEFAULT_PORT, 51820)
        self.assertEqual(DEFAULT_IPV4_SUBNET, "10.8.0.0/24")
        self.assertEqual(DEFAULT_IPV6_SUBNET, "fd42:42:42::/64")
        self.assertEqual(DEFAULT_FULL_DNS, "1.1.1.1")
        self.assertEqual(DEFAULT_KEEPALIVE, 25)
        self.assertEqual(REDACTED_VALUE, "***REDACTED***")
        self.assertEqual(NOT_STORED_SECRET_VALUE, "<NOT STORED ON SERVER>")
        self.assertEqual(DRY_RUN_KEY_PLACEHOLDER, "<DRY_RUN_KEY>")
        self.assertEqual(
            DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
            "<DRY_RUN_SERVER_PUBLIC_KEY>",
        )


class TestExitCodesExceptionsAndEnums(unittest.TestCase):
    def test_exit_codes(self) -> None:
        expected = {
            ExitCode.OK: 0,
            ExitCode.RUNTIME_ERROR: 1,
            ExitCode.USAGE_ERROR: 2,
            ExitCode.ENV_ERROR: 3,
            ExitCode.CONFLICT_ERROR: 4,
            ExitCode.ROLLBACK_OK: 5,
            ExitCode.ROLLBACK_FAILED: 6,
            ExitCode.SIGINT: 130,
        }
        for code, numeric in expected.items():
            with self.subTest(code=code):
                self.assertEqual(int(code), numeric)
                self.assertEqual(code, numeric)

    def test_exception_hierarchy_and_default_exit_codes(self) -> None:
        cases = [
            (WgSetupError("base"), ExitCode.RUNTIME_ERROR),
            (ValidationError("bad arg"), ExitCode.USAGE_ERROR),
            (WgEnvironmentError("missing wg"), ExitCode.ENV_ERROR),
            (ConflictError("exists"), ExitCode.CONFLICT_ERROR),
            (ExecutionError("cmd failed"), ExitCode.RUNTIME_ERROR),
        ]
        for err, expected_code in cases:
            with self.subTest(err_type=type(err).__name__):
                self.assertIsInstance(err, WgSetupError)
                self.assertEqual(err.exit_code, expected_code)
                self.assertEqual(str(err), err.message)

    def test_exception_explicit_exit_code_override(self) -> None:
        err = ExecutionError("rolled back", exit_code=ExitCode.ROLLBACK_OK)
        self.assertEqual(err.exit_code, ExitCode.ROLLBACK_OK)
        self.assertEqual(err.message, "rolled back")

        sig_err = WgSetupError("interrupted", exit_code=ExitCode.SIGINT)
        self.assertEqual(sig_err.exit_code, ExitCode.SIGINT)

    def test_does_not_shadow_builtin_environment_error(self) -> None:
        self.assertIs(builtins.EnvironmentError, OSError)
        self.assertIsNot(WgEnvironmentError, builtins.EnvironmentError)
        self.assertFalse(issubclass(WgEnvironmentError, builtins.EnvironmentError))
        self.assertFalse(hasattr(wg_setup, "EnvironmentError"))

    def test_string_enums(self) -> None:
        self.assertEqual(TunnelMode.FULL, "full")
        self.assertEqual(TunnelMode.SPLIT, "split")
        self.assertEqual(str(TunnelMode.FULL), "full")
        self.assertEqual(f"{TunnelMode.SPLIT}", "split")

        self.assertEqual(QrFormat.AUTO, "auto")
        self.assertEqual(QrFormat.UTF8, "utf8")
        self.assertEqual(QrFormat.ASCII, "ascii")
        self.assertEqual(str(QrFormat.UTF8), "utf8")

        self.assertEqual(FirewallBackend.NONE, "none")
        self.assertEqual(FirewallBackend.UFW, "ufw")
        self.assertEqual(FirewallBackend.FIREWALLD, "firewalld")
        self.assertEqual(FirewallBackend.NFTABLES, "nftables")
        self.assertEqual(FirewallBackend.IPTABLES, "iptables")
        self.assertEqual(str(FirewallBackend.FIREWALLD), "firewalld")
        self.assertEqual(f"{FirewallBackend.FIREWALLD}", "firewalld")
        self.assertEqual(f"{FirewallBackend.NFTABLES}", "nftables")
        self.assertEqual(
            list(FirewallBackend),
            [
                FirewallBackend.NONE,
                FirewallBackend.UFW,
                FirewallBackend.FIREWALLD,
                FirewallBackend.NFTABLES,
                FirewallBackend.IPTABLES,
            ],
        )

        self.assertEqual(UndoStatus.ROLLED_BACK, "ROLLED BACK")
        self.assertEqual(UndoStatus.NOT_TOUCHED, "NOT TOUCHED")
        self.assertEqual(UndoStatus.ROLLBACK_FAILED, "ROLLBACK FAILED")
        self.assertEqual(str(UndoStatus.ROLLBACK_FAILED), "ROLLBACK FAILED")


class TestDataclassModels(unittest.TestCase):
    def test_defaults_and_mutable_isolation(self) -> None:
        m1 = ServerMetadata()
        m2 = ServerMetadata()
        m1.allowed_ips.append("192.168.1.0/24")
        self.assertEqual(m2.allowed_ips, ["0.0.0.0/0"])
        self.assertEqual(m1.version, 1)
        self.assertEqual(m1.tunnel_mode, TunnelMode.FULL)
        self.assertEqual(m1.dns, ["1.1.1.1"])
        self.assertEqual(m1.keepalive, 25)
        self.assertTrue(m1.use_psk)
        self.assertTrue(m1.store_client_key)
        self.assertIsNone(m1.ipv6_subnet)

        s1 = ServerConfig()
        s2 = ServerConfig()
        s1.addresses.append("10.8.0.1/24")
        s1.peers.append(PeerConfig(public_key="pub1"))
        self.assertEqual(s2.addresses, [])
        self.assertEqual(s2.peers, [])
        self.assertEqual(s2.interface_name, "wg0")
        self.assertEqual(s2.listen_port, 51820)

        p1 = PreflightResult()
        p2 = PreflightResult()
        p1.warnings.append("warn")
        p1.ssh_detection.ports.append(22)
        self.assertEqual(p2.warnings, [])
        self.assertEqual(p2.ssh_detection.ports, [])
        self.assertEqual(p2.firewall_backend, FirewallBackend.NONE)
        self.assertFalse(p2.has_firewalld)

        plan1 = ExecutionPlan(action="init")
        plan2 = ExecutionPlan(action="peer add")
        plan1.rendered_configs["wg0.conf"] = "cfg"
        self.assertEqual(plan2.rendered_configs, {})

    def test_secret_fields_not_in_repr(self) -> None:
        psk = "SUPER_SECRET_PSK_VALUE_12345"
        srv_priv = "SUPER_SECRET_SERVER_PRIVATE_KEY"
        cli_priv = "SUPER_SECRET_CLIENT_PRIVATE_KEY"

        peer = PeerConfig(public_key="PEER_PUBLIC_KEY", name="alice", preshared_key=psk)
        unmanaged_peer = PeerConfig(
            public_key="UNMANAGED_PUBLIC_KEY",
            managed=False,
            raw_lines=["[Peer]", f"PresharedKey = {psk}"],
        )
        self.assertNotIn(psk, repr(peer))
        self.assertNotIn(psk, str(peer))
        self.assertIn("PEER_PUBLIC_KEY", repr(peer))
        self.assertNotIn(psk, repr(unmanaged_peer))
        self.assertNotIn(psk, str(unmanaged_peer))
        self.assertIn("UNMANAGED_PUBLIC_KEY", repr(unmanaged_peer))

        server = ServerConfig(private_key=srv_priv, peers=[peer, unmanaged_peer])
        server_repr = repr(server)
        server_str = str(server)
        self.assertNotIn(srv_priv, server_repr)
        self.assertNotIn(srv_priv, server_str)
        self.assertNotIn(psk, server_repr)
        self.assertNotIn(psk, server_str)

        client = ClientConfig(
            peer_name="alice",
            private_key=cli_priv,
            preshared_key=psk,
            server_public_key="SERVER_PUB_KEY",
            endpoint_host="203.0.113.10",
            endpoint_port=51820,
        )
        client_repr = repr(client)
        client_str = str(client)
        self.assertNotIn(cli_priv, client_repr)
        self.assertNotIn(cli_priv, client_str)
        self.assertNotIn(psk, client_repr)
        self.assertNotIn(psk, client_str)
        self.assertIn("SERVER_PUB_KEY", client_repr)

    def test_undo_action_repr_and_equality(self) -> None:
        def fn_a() -> None:
            return None

        def fn_b() -> None:
            return None

        a1 = UndoAction(name="step1", description="desc", undo_fn=fn_a)
        a2 = UndoAction(name="step1", description="desc", undo_fn=fn_b)
        self.assertEqual(a1, a2)
        self.assertNotIn("fn_a", repr(a1))
        self.assertTrue(a1.reversible)

    def test_client_config_formatted_endpoint(self) -> None:
        c_v4 = ClientConfig(peer_name="alice", endpoint_host="203.0.113.5", endpoint_port=51820)
        self.assertEqual(c_v4.formatted_endpoint, "203.0.113.5:51820")

        c_v6 = ClientConfig(
            peer_name="bob",
            endpoint_host="2001:0db8:0000:0000::1",
            endpoint_port=51821,
        )
        self.assertEqual(c_v6.formatted_endpoint, "[2001:db8::1]:51821")

        c_host = ClientConfig(peer_name="carol", endpoint_host="vpn.example.com", endpoint_port=443)
        self.assertEqual(c_host.formatted_endpoint, "vpn.example.com:443")

        c_empty = ClientConfig(peer_name="dave")
        self.assertIn("dave", repr(c_empty))
        with self.assertRaises(ValidationError):
            _ = c_empty.formatted_endpoint


class TestControlAndIdentifierValidators(unittest.TestCase):
    def test_validate_no_ini_or_control_chars(self) -> None:
        self.assertEqual(validate_no_ini_or_control_chars("", "field"), "")
        self.assertEqual(validate_no_ini_or_control_chars("vpn.example.com", "endpoint"), "vpn.example.com")
        self.assertEqual(validate_no_ini_or_control_chars("10.8.0.0/24,fd42::/64", "cidrs"), "10.8.0.0/24,fd42::/64")

        bad_inputs = [
            "abc def",
            "abc\tdef",
            "abc\ndef",
            "abc\rdef",
            "abc\x00def",
            "\x01",
            "\x1f",
            "abc\x7fdef",
            "abc\x80def",
            "abc\x85def",
            "abc\x9fdef",
            "abc\u00a0def",
            "abc\u2003def",
            "abc#comment",
            "abc;comment",
            "[Section]",
            "a[0]",
            "key=val",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_no_ini_or_control_chars(bad, "test field")
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)
                _assert_safe_ascii_message(self, ctx.exception)

        with self.assertRaises(ValidationError) as ctx:
            validate_no_ini_or_control_chars("bad\n", "한글\nfield")
        _assert_safe_ascii_message(self, ctx.exception)

        with self.assertRaises(ValidationError):
            validate_no_ini_or_control_chars(123, "test field")  # type: ignore[arg-type]

    def test_validate_interface_name(self) -> None:
        for ok in ["wg0", "a", "0", "wg_0+1.2-3", "a" * 15]:
            with self.subTest(ok=ok):
                self.assertEqual(validate_interface_name(ok), ok)

        bad_cases = [
            "",
            "a" * 16,
            ".",
            "..",
            ".wg0",
            "-wg0",
            "_wg0",
            "+wg0",
            "wg/0",
            "wg=0",
            "wg:0",
            "wg 0",
            "wg0\n",
            "wg#0",
            "wg[0]",
            "ｗｇ０",
            None,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_interface_name(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_peer_name(self) -> None:
        for ok in ["a", "alice", "laptop-01_prod", "Z" * 32]:
            with self.subTest(ok=ok):
                self.assertEqual(validate_peer_name(ok), ok)

        bad_cases = [
            "",
            "a" * 33,
            "alice.bob",
            "alice/bob",
            "alice bob",
            "alice\n",
            "alice=1",
            "alice#1",
            "alice;1",
            "[alice]",
            "ａｌｉｃｅ",
            None,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_peer_name(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_nic_name(self) -> None:
        for ok in ["eth0", "enp0s3", "eth0.100", "eth0:1", "br_lan-1", "a" * 15]:
            with self.subTest(ok=ok):
                self.assertEqual(validate_nic_name(ok), ok)

        bad_cases = [
            "",
            "a" * 16,
            ".eth0",
            "-eth0",
            ":eth0",
            "_eth0",
            "eth0+1",
            "eth0/1",
            "eth0=1",
            "eth0\n",
            "eth 0",
            "ｅｔｈ０",
            None,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_nic_name(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)


class TestNetworkAndPortValidators(unittest.TestCase):
    def test_validate_ipv4_subnet(self) -> None:
        self.assertEqual(validate_ipv4_subnet("10.8.0.0/24"), IPv4Network("10.8.0.0/24"))
        self.assertEqual(validate_ipv4_subnet("192.168.1.0/30"), IPv4Network("192.168.1.0/30"))
        self.assertEqual(validate_ipv4_subnet("128.0.0.0/1"), IPv4Network("128.0.0.0/1"))

        bad_cases: list[object] = [
            "",
            "0.0.0.0/0",
            "10.8.0.0/31",
            "10.8.0.1/32",
            "10.8.0.1",
            "10.8.0.1/24",
            " 10.8.0.0/24",
            "10.8.0.0/24 ",
            "10.8.0.0/24\n",
            "10.8.0.0/24#bad",
            "fd42:42:42::/64",
            "not-a-cidr",
            None,
            True,
            123,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_ipv4_subnet(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_ipv6_subnet(self) -> None:
        self.assertEqual(validate_ipv6_subnet("fd42:42:42::/64"), IPv6Network("fd42:42:42::/64"))
        self.assertEqual(validate_ipv6_subnet("2001:db8:1::/126"), IPv6Network("2001:db8:1::/126"))
        self.assertEqual(validate_ipv6_subnet("fd00::/96"), IPv6Network("fd00::/96"))

        bad_cases: list[object] = [
            "",
            "::/0",
            "fd42:42:42::/63",
            "2001:db8::/48",
            "fd42:42:42::/127",
            "fd42:42:42::1/128",
            "fd42:42:42::1",
            "fd42:42:42::1/64",
            "fe80::/64%eth0",
            "fe80::1%eth0/64",
            " 2001:db8::/64",
            "2001:db8::/64\n",
            "10.8.0.0/24",
            None,
            True,
            123,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_ipv6_subnet(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_port(self) -> None:
        for val, expected in [
            (1, 1),
            (22, 22),
            (51820, 51820),
            (65535, 65535),
            ("1", 1),
            ("22", 22),
            ("022", 22),
            ("0" * 10000 + "22", 22),
            ("65535", 65535),
        ]:
            with self.subTest(val=val):
                self.assertEqual(validate_port(val), expected)

        bad_cases: list[object] = [
            True,
            False,
            0,
            -1,
            65536,
            "0",
            "0" * 10000,
            "-1",
            "65536",
            "9" * 10000,
            "",
            " 22",
            "22 ",
            "22\n",
            "\t22",
            "+22",
            "22.0",
            "abc",
            "22#comment",
            "٢٢",
            "２２",
            "²",
            22.5,
            None,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_port(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_ssh_ports(self) -> None:
        self.assertEqual(validate_ssh_ports([]), [])
        self.assertEqual(validate_ssh_ports(["22"]), [22])
        self.assertEqual(validate_ssh_ports(["2222", "22"]), [22, 2222])
        self.assertEqual(validate_ssh_ports(["2222,22", "8022,22"]), [22, 2222, 8022])
        self.assertEqual(validate_ssh_ports(("2200", "22")), [22, 2200])

        bad_cases: list[object] = [
            "",
            "22",
            b"22",
            bytearray(b"22"),
            {"22"},
            [""],
            ["22,"],
            [",22"],
            ["22,,2222"],
            ["22, 2222"],
            ["22\n"],
            ["22#x"],
            ["0"],
            ["65536"],
            ["٢٢"],
            [22],
            None,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_ssh_ports(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_keepalive(self) -> None:
        for val, expected in [
            (0, 0),
            (25, 25),
            (65535, 65535),
            ("0", 0),
            ("25", 25),
            ("022", 22),
            ("0" * 10000 + "22", 22),
            ("65535", 65535),
        ]:
            with self.subTest(val=val):
                self.assertEqual(validate_keepalive(val), expected)

        for bad in [
            True,
            False,
            -1,
            65536,
            "-1",
            "65536",
            "9" * 10000,
            "",
            " 25",
            "25\n",
            "+25",
            "٢٥",
            "25;x",
            None,
            25.0,
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_keepalive(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)


class TestEndpointAllowedIpsDnsAndOutputValidators(unittest.TestCase):
    def test_validate_endpoint(self) -> None:
        valid_cases = [
            ("203.0.113.10", "203.0.113.10"),
            ("2001:db8::1", "2001:db8::1"),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
            ("2001:DB8::1", "2001:db8::1"),
            ("::1", "::1"),
            ("vpn.example.com", "vpn.example.com"),
            ("localhost", "localhost"),
            ("a", "a"),
            ("vpn-01.eu-west.example.org", "vpn-01.eu-west.example.org"),
            ("a" * 63 + ".example.com", "a" * 63 + ".example.com"),
        ]
        for raw, expected in valid_cases:
            with self.subTest(raw=raw):
                self.assertEqual(validate_endpoint(raw), expected)

        max_len_253 = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 57}.com"
        self.assertEqual(len(max_len_253), 253)
        self.assertEqual(validate_endpoint(max_len_253), max_len_253)

        too_long_254 = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 58}.com"
        self.assertEqual(len(too_long_254), 254)

        bad_cases: list[object] = [
            "",
            "[2001:db8::1]",
            "[::1]",
            "[2001:db8::1]:51820",
            "fe80::1%eth0",
            "203.0.113.10:51820",
            "vpn.example.com:51820",
            "2001::db8::1",
            "vpn.example.com ",
            " vpn.example.com",
            "vpn.example.com\n",
            "vpn.example.com#comment",
            "vpn=1.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "vpn..example.com",
            ".example.com",
            "example.com.",
            "a" * 64 + ".example.com",
            too_long_254,
            "192.168.1.999",
            "12345",
            "foo.123",
            "vpn.한국.com",
            None,
            True,
            123,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_endpoint(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_format_endpoint_address(self) -> None:
        self.assertEqual(format_endpoint_address("203.0.113.10", 51820), "203.0.113.10:51820")
        self.assertEqual(format_endpoint_address("vpn.example.com", 51820), "vpn.example.com:51820")
        self.assertEqual(format_endpoint_address("2001:db8::1", 51820), "[2001:db8::1]:51820")
        self.assertEqual(
            format_endpoint_address("2001:0db8:0000:0000::1", "51820"),  # type: ignore[arg-type]
            "[2001:db8::1]:51820",
        )

        with self.assertRaises(ValidationError):
            format_endpoint_address("[2001:db8::1]", 51820)
        with self.assertRaises(ValidationError):
            format_endpoint_address("2001:db8::1", 0)
        with self.assertRaises(ValidationError):
            format_endpoint_address("2001:db8::1", True)

    def test_validate_allowed_ips_csv(self) -> None:
        self.assertEqual(validate_allowed_ips_csv("0.0.0.0/0"), ["0.0.0.0/0"])
        self.assertEqual(validate_allowed_ips_csv("0.0.0.0/0,::/0"), ["0.0.0.0/0", "::/0"])
        self.assertEqual(
            validate_allowed_ips_csv("192.168.1.0/24,10.0.0.0/8,192.168.1.0/24"),
            ["192.168.1.0/24", "10.0.0.0/8"],
        )
        self.assertEqual(validate_allowed_ips_csv("192.168.1.5"), ["192.168.1.5/32"])
        self.assertEqual(
            validate_allowed_ips_csv("2001:0db8::/32,2001:db8::/32"),
            ["2001:db8::/32"],
        )

        bad_cases: list[object] = [
            "",
            ",",
            "10.8.0.0/24,",
            ",10.8.0.0/24",
            "10.8.0.0/24,,192.168.1.0/24",
            "10.8.0.0/24, 192.168.1.0/24",
            "192.168.1.5/24",
            "fd42::1/64",
            "fe80::/64%eth0",
            "10.8.0.0/24\n",
            "10.8.0.0/24#x",
            "not_a_cidr",
            None,
            True,
            123,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_allowed_ips_csv(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_dns_csv(self) -> None:
        self.assertIsNone(validate_dns_csv("none"))
        self.assertIsNone(validate_dns_csv("NONE"))
        self.assertIsNone(validate_dns_csv("None"))
        self.assertEqual(validate_dns_csv("1.1.1.1"), ["1.1.1.1"])
        self.assertEqual(validate_dns_csv("1.1.1.1,8.8.8.8,1.1.1.1"), ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(
            validate_dns_csv("1.1.1.1,2606:4700:4700::1111"),
            ["1.1.1.1", "2606:4700:4700::1111"],
        )
        self.assertEqual(
            validate_dns_csv("2001:4860:4860:0:0:0:0:8888,2001:4860:4860::8888"),
            ["2001:4860:4860::8888"],
        )

        bad_cases: list[object] = [
            "",
            ",",
            "1.1.1.1,",
            ",1.1.1.1",
            "1.1.1.1,,8.8.8.8",
            "1.1.1.1,none",
            "none,1.1.1.1",
            "none,none",
            "1.1.1.1, 8.8.8.8",
            "none ",
            "fe80::1%eth0",
            "1.1.1.1/32",
            "999.999.999.999",
            "1.1.1.1\n",
            "1.1.1.1;x",
            None,
            True,
            123,
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_dns_csv(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_validate_output_path_syntax(self) -> None:
        valid_paths = [
            "/tmp/client.conf",
            "client.conf",
            "/tmp/my client.conf",
            "/tmp/.hidden.conf",
            "./out/client.conf",
        ]
        for path in valid_paths:
            with self.subTest(path=path):
                self.assertEqual(validate_output_path_syntax(path), path)

        bad_paths: list[object] = [
            "",
            "   ",
            "\t",
            "/tmp/out/",
            "out/",
            "/tmp/out/.",
            "/",
            ".",
            "..",
            "/tmp/.",
            "/tmp/..",
            "/tmp/a\x00b.conf",
            "/tmp/a\nb.conf",
            "/tmp/a\rb.conf",
            "/tmp/a\tb.conf",
            "/tmp/a\x7fb.conf",
            "/tmp/a\x85b.conf",
            None,
        ]
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError) as ctx:
                    validate_output_path_syntax(bad)  # type: ignore[arg-type]
                _assert_safe_ascii_message(self, ctx.exception)

    def test_injection_payload_never_leaks_in_exception_message(self) -> None:
        secret = "SECRET_TOKEN_XYZ"
        payload = f"{secret}\n[Peer]\nPrivateKey=ABC"
        validators = [
            lambda p: validate_no_ini_or_control_chars(p, "endpoint"),
            validate_interface_name,
            validate_peer_name,
            validate_nic_name,
            validate_ipv4_subnet,
            validate_ipv6_subnet,
            validate_port,
            lambda p: validate_ssh_ports([p]),
            validate_keepalive,
            validate_endpoint,
            validate_allowed_ips_csv,
            validate_dns_csv,
            validate_output_path_syntax,
        ]
        for fn in validators:
            with self.subTest(fn=fn):
                with self.assertRaises(ValidationError) as ctx:
                    fn(payload)
                _assert_safe_ascii_message(self, ctx.exception)
                self.assertNotIn(secret, str(ctx.exception))

        # Non-control, non-INI secret payloads must also never leak via downstream parsing errors.
        non_ini_cases = [
            ("validate_ipv4_subnet", lambda: validate_ipv4_subnet(f"{secret}/24")),
            ("validate_ipv6_subnet", lambda: validate_ipv6_subnet(f"{secret}/64")),
            ("validate_allowed_ips_csv", lambda: validate_allowed_ips_csv(f"{secret}/24")),
            ("validate_allowed_ips_csv_plain", lambda: validate_allowed_ips_csv(secret)),
            ("validate_dns_csv", lambda: validate_dns_csv(secret)),
            ("format_endpoint_address_host", lambda: format_endpoint_address(f"{secret}/24", 51820)),
            ("format_endpoint_address_colon", lambda: format_endpoint_address(f"{secret}:51820", 51820)),
            ("format_endpoint_address_port", lambda: format_endpoint_address("2001:db8::1", secret)),  # type: ignore[arg-type]
        ]
        for label, call in non_ini_cases:
            with self.subTest(non_ini_case=label):
                with self.assertRaises(ValidationError) as ctx:
                    call()
                _assert_safe_ascii_message(self, ctx.exception)
                self.assertNotIn(secret, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
