"""Unit tests for wg_setup.network IP allocation, routing, NIC/IP probing, and SSH detection."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
import os
from pathlib import Path
import tempfile
import unittest

from wg_setup.models import (
    ConflictError,
    ExitCode,
    PeerConfig,
    SSHDetectionResult,
    ServerConfig,
    ServerMetadata,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.network import (
    _resolve_sshd_include_pattern,
    allocate_peer_ips,
    check_subnet_route_conflict,
    detect_default_interface,
    detect_public_ip,
    detect_ssh_ports,
    extract_used_ips,
    get_server_addresses,
    list_host_routes,
    merge_ssh_ports,
)
from wg_setup.system import CommandResult, DryRunCommandRunner, SystemPaths


@dataclass(frozen=True)
class _RecordedCall:
    args: tuple[str, ...]
    env: dict[str, str] | None
    check: bool


class MockRunner:
    """Isolated in-memory CommandRunner test double."""

    def __init__(
        self,
        *,
        responses: Mapping[tuple[str, ...], CommandResult | Exception | Callable[..., CommandResult]]
        | None = None,
        which_map: Mapping[str, str | None] | None = None,
        default_returncode: int = 1,
    ) -> None:
        self._responses: dict[
            tuple[str, ...], CommandResult | Exception | Callable[..., CommandResult]
        ] = {}
        if responses:
            for key, value in responses.items():
                self._responses[tuple(key)] = value
        self.which_map: dict[str, str | None] = dict(which_map) if which_map else {}
        self.default_returncode = default_returncode
        self.calls: list[_RecordedCall] = []

    def run(
        self,
        args: Sequence[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        env: Mapping[str, str] | None = None,
        redact_input: bool = False,
        stream_to_stderr: object | None = None,
    ) -> CommandResult:
        del input_text, redact_input, stream_to_stderr
        args_tuple = tuple(args)
        self.calls.append(
            _RecordedCall(
                args=args_tuple,
                env=dict(env) if env is not None else None,
                check=check,
            )
        )
        outcome = self._responses.get(
            args_tuple,
            CommandResult(args=args_tuple, returncode=self.default_returncode, stdout="", stderr=""),
        )
        if isinstance(outcome, Exception):
            raise outcome
        if callable(outcome):
            return outcome(args_tuple, env=env, check=check)
        return outcome

    def which(self, binary: str) -> str | None:
        return self.which_map.get(binary)


class TestServerAndPeerIpAllocation(unittest.TestCase):
    def test_get_server_addresses_ipv4_and_dual_stack_and_validation(self) -> None:
        self.assertEqual(get_server_addresses("10.8.0.0/24"), ["10.8.0.1/24"])
        self.assertEqual(get_server_addresses("10.8.0.0/30"), ["10.8.0.1/30"])
        self.assertEqual(
            get_server_addresses("10.8.0.0/24", "fd42:42:42:0:0:0:0:0/64"),
            ["10.8.0.1/24", "fd42:42:42::1/64"],
        )
        self.assertEqual(
            get_server_addresses(IPv4Network("192.168.50.0/24"), IPv6Network("fd42:42:42::/126")),
            ["192.168.50.1/24", "fd42:42:42::1/126"],
        )

        for bad_v4 in ("10.8.0.1/24", "10.8.0.0/31", "10.8.0.0/32", "0.0.0.0/0", "bad"):
            with self.assertRaises(ValidationError) as ctx:
                get_server_addresses(bad_v4)
            self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

        for bad_v6 in ("fd42::1/64", "fd42::/63", "fd42::/127", "fe80::/64%eth0", "not-v6"):
            with self.assertRaises(ValidationError) as ctx:
                get_server_addresses("10.8.0.0/24", bad_v6)
            self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_allocate_sequential_and_reuse_deleted_peer_ip(self) -> None:
        server = ServerConfig(
            addresses=["10.8.0.1/24", "fd42:42:42::1/64"],
            metadata=ServerMetadata(ipv6_subnet="fd42:42:42::/64"),
            peers=[
                PeerConfig(
                    public_key="peer1",
                    name="alice",
                    managed=True,
                    allowed_ips=["10.8.0.2/32", "fd42:42:42::2/128"],
                ),
                PeerConfig(
                    public_key="peer2",
                    name="bob",
                    managed=True,
                    allowed_ips=["10.8.0.3/32", "fd42:42:42::3/128"],
                ),
            ],
        )
        self.assertEqual(allocate_peer_ips(server), ["10.8.0.4/32", "fd42:42:42::4/128"])

        # Removing alice frees .2 / ::2, which must be reused as the lowest unused IP.
        server.peers.pop(0)
        self.assertEqual(allocate_peer_ips(server), ["10.8.0.2/32", "fd42:42:42::2/128"])

    def test_unmanaged_raw_lines_and_rules_a_to_e(self) -> None:
        server = ServerConfig(
            addresses=["10.8.0.1/24", "fd42:42:42::1/64"],
            metadata=ServerMetadata(ipv6_subnet="fd42:42:42::/64"),
            peers=[
                # Rule A (/32, /128)
                PeerConfig(
                    public_key="m1",
                    name="managed1",
                    managed=True,
                    allowed_ips=["10.8.0.2/32", "fd42:42:42::2/128"],
                ),
                # Rule B via unmanaged raw_lines preserving host bits even though allowed_ips was masked
                PeerConfig(
                    public_key="u1",
                    managed=False,
                    allowed_ips=["10.8.0.0/24", "fd42:42:42::/64"],
                    raw_lines=[
                        "[Peer]",
                        "PublicKey = u1",
                        "# comment line",
                        "AllowedIPs = 10.8.0.3/24, fd42:42:42::3/64",
                    ],
                ),
                # Rule C (small <= 4096 sub-subnet inside server subnet)
                PeerConfig(
                    public_key="u2",
                    managed=False,
                    allowed_ips=["10.8.0.4/30"],
                    raw_lines=[
                        "[Peer]",
                        "PublicKey = u2",
                        "AllowedIPs = 10.8.0.4/30",
                    ],
                ),
                # Rule D (0.0.0.0/0, ::/0, equal & supernet) + Rule E (external LAN)
                PeerConfig(
                    public_key="u3",
                    managed=False,
                    allowed_ips=["0.0.0.0/0", "::/0", "10.8.0.0/24", "10.0.0.0/8", "192.168.10.0/24"],
                    raw_lines=[
                        "[Peer]",
                        "PublicKey = u3",
                        "AllowedIPs = 0.0.0.0/0, ::/0, 10.8.0.0/24, 10.0.0.0/8",
                        "AllowedIPs = 192.168.10.0/24, fc00::/64",
                    ],
                ),
            ],
        )

        used_v4, used_v6 = extract_used_ips(server)
        self.assertEqual(
            used_v4,
            {
                IPv4Address("10.8.0.1"),
                IPv4Address("10.8.0.2"),
                IPv4Address("10.8.0.3"),
                IPv4Address("10.8.0.4"),
                IPv4Address("10.8.0.5"),
                IPv4Address("10.8.0.6"),
                IPv4Address("10.8.0.7"),
            },
        )
        self.assertEqual(
            used_v6,
            {
                IPv6Address("fd42:42:42::1"),
                IPv6Address("fd42:42:42::2"),
                IPv6Address("fd42:42:42::3"),
            },
        )
        # .1..7 are all used; lowest available is .8 and ::4.
        self.assertEqual(allocate_peer_ips(server), ["10.8.0.8/32", "fd42:42:42::4/128"])

    def test_large_reserved_sub_subnet_avoids_oom_and_hang(self) -> None:
        # Server /16 with a >4096 sub-subnet (10.8.0.0/17 = 32768 addrs) and IPv6 /80 sub-subnet.
        server = ServerConfig(
            addresses=["10.8.0.1/16", "fd42:42:42::1/64"],
            metadata=ServerMetadata(ipv6_subnet="fd42:42:42::/64"),
            peers=[
                PeerConfig(
                    public_key="site-gw",
                    name="site-gw",
                    managed=True,
                    allowed_ips=["10.8.0.0/17", "fd42:42:42::/80"],
                )
            ],
        )
        used_v4, used_v6 = extract_used_ips(server)
        # Only server's own IP is materialized in sets; >4096 subnets stay in reserved_nets.
        self.assertEqual(used_v4, {IPv4Address("10.8.0.1")})
        self.assertEqual(used_v6, {IPv6Address("fd42:42:42::1")})

        # Must jump past 10.8.0.0/17 -> 10.8.128.0/32 and past fd42:42:42::/80 -> fd42:42:42:0:1::/128
        alloc = allocate_peer_ips(server)
        self.assertEqual(alloc, ["10.8.128.0/32", "fd42:42:42:0:1::/128"])

    def test_subnet_exhaustion_and_missing_or_corrupted_server_address(self) -> None:
        # IPv4 /30 exhaustion (hosts: .1, .2)
        srv_30 = ServerConfig(
            addresses=["10.8.0.1/30"],
            peers=[PeerConfig(public_key="p1", name="p1", managed=True, allowed_ips=["10.8.0.2/32"])],
        )
        with self.assertRaises(ConflictError) as ctx_v4:
            allocate_peer_ips(srv_30)
        self.assertEqual(ctx_v4.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # IPv6 /126 exhaustion (hosts: ::1, ::2, ::3)
        srv_126 = ServerConfig(
            addresses=["10.8.0.1/24", "fd42:42:42::1/126"],
            metadata=ServerMetadata(ipv6_subnet="fd42:42:42::/126"),
            peers=[
                PeerConfig(public_key="p1", name="p1", managed=True, allowed_ips=["10.8.0.2/32", "fd42:42:42::2/128"]),
                PeerConfig(public_key="p2", name="p2", managed=True, allowed_ips=["10.8.0.3/32", "fd42:42:42::3/128"]),
            ],
        )
        with self.assertRaises(ConflictError) as ctx_v6:
            allocate_peer_ips(srv_126)
        self.assertEqual(ctx_v6.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # Missing or corrupted Address
        for bad_addrs in ([], ["fd42:42:42::1/64"], ["10.8.0.1/32"], ["invalid-cidr"]):
            with self.assertRaises(ConflictError) as ctx_bad:
                allocate_peer_ips(ServerConfig(addresses=bad_addrs))
            self.assertEqual(ctx_bad.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_multiple_reserved_nets_exhaustion_4096_boundary_and_empty_unmanaged_allowed_ips(self) -> None:
        # Pool exhaustion across multiple reserved_nets (10.8.0.0/17 + 10.8.128.0/17 in /16)
        srv_exhausted = ServerConfig(
            addresses=["10.8.0.1/16"],
            peers=[
                PeerConfig(public_key="p1", name="p1", managed=True, allowed_ips=["10.8.0.0/17"]),
                PeerConfig(public_key="p2", name="p2", managed=True, allowed_ips=["10.8.128.0/17"]),
            ],
        )
        with self.assertRaises(ConflictError) as ctx_exh:
            allocate_peer_ips(srv_exhausted)
        self.assertEqual(ctx_exh.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # 4096 (/20) boundary: /20 (4096 addrs) is expanded into used_v4, /19 (8192 addrs) stays reserved
        srv_boundary = ServerConfig(
            addresses=["10.8.0.1/16"],
            peers=[
                PeerConfig(public_key="p20", name="p20", managed=True, allowed_ips=["10.8.16.0/20"]),
                PeerConfig(public_key="p19", name="p19", managed=True, allowed_ips=["10.8.32.0/19"]),
            ],
        )
        used_v4, _ = extract_used_ips(srv_boundary)
        self.assertEqual(len(used_v4), 1 + 4096)
        self.assertIn(IPv4Address("10.8.16.0"), used_v4)
        self.assertIn(IPv4Address("10.8.31.255"), used_v4)
        self.assertNotIn(IPv4Address("10.8.32.0"), used_v4)
        self.assertEqual(allocate_peer_ips(srv_boundary), ["10.8.0.2/32"])

        # Empty AllowedIPs = in unmanaged raw_lines raises ConflictError (Exit 4)
        srv_empty_unmanaged = ServerConfig(
            addresses=["10.8.0.1/24"],
            peers=[
                PeerConfig(
                    public_key="u_empty",
                    managed=False,
                    raw_lines=["[Peer]", "PublicKey = u_empty", "AllowedIPs = "],
                )
            ],
        )
        with self.assertRaises(ConflictError) as ctx_empty:
            allocate_peer_ips(srv_empty_unmanaged)
        self.assertEqual(ctx_empty.exception.exit_code, ExitCode.CONFLICT_ERROR)


class TestHostRoutesAndSubnetConflict(unittest.TestCase):
    def test_list_host_routes_and_no_conflict_returns_routes(self) -> None:
        v4_out = (
            "default via 192.168.1.1 dev eth0 proto dhcp\n"
            "0.0.0.0/0 via 192.168.1.1 dev eth0\n"
            "192.168.1.0/24 dev eth0 proto kernel scope link\n"
        )
        v6_out = (
            "default via fe80::1 dev eth0 metric 1024\n"
            "::/0 dev eth0 metric 1024\n"
            "fe80::/64 dev eth0 proto kernel metric 256\n"
        )
        runner = MockRunner(
            responses={
                ("ip", "-4", "route", "show"): CommandResult(("ip", "-4", "route", "show"), 0, v4_out, ""),
                ("ip", "-6", "route", "show"): CommandResult(("ip", "-6", "route", "show"), 0, v6_out, ""),
            }
        )

        routes = check_subnet_route_conflict(runner, "10.8.0.0/24", "fd42:42:42::/64")
        self.assertEqual(
            routes,
            [
                "default via 192.168.1.1 dev eth0 proto dhcp",
                "0.0.0.0/0 via 192.168.1.1 dev eth0",
                "192.168.1.0/24 dev eth0 proto kernel scope link",
                "default via fe80::1 dev eth0 metric 1024",
                "::/0 dev eth0 metric 1024",
                "fe80::/64 dev eth0 proto kernel metric 256",
            ],
        )
        self.assertEqual(runner.calls[0].env, {"LC_ALL": "C"})
        self.assertEqual(runner.calls[1].env, {"LC_ALL": "C"})

    def test_list_host_routes_ignores_missing_binary_and_nonzero(self) -> None:
        runner_missing = MockRunner(
            responses={
                ("ip", "-4", "route", "show"): WgEnvironmentError("ip not found"),
            }
        )
        self.assertEqual(list_host_routes(runner_missing, include_ipv6=True), [])

    def test_route_conflicts_type_keywords_and_ignore_interface(self) -> None:
        # Conflict via blackhole keyword
        runner_bh = MockRunner(
            responses={
                ("ip", "-4", "route", "show"): CommandResult(
                    ("ip", "-4", "route", "show"),
                    0,
                    "blackhole 10.8.0.0/24\n",
                    "",
                )
            }
        )
        with self.assertRaises(ConflictError) as ctx_bh:
            check_subnet_route_conflict(runner_bh, "10.8.0.0/24")
        self.assertEqual(ctx_bh.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # Conflict on IPv6 subnet
        runner_v6 = MockRunner(
            responses={
                ("ip", "-4", "route", "show"): CommandResult(("ip", "-4", "route", "show"), 0, "", ""),
                ("ip", "-6", "route", "show"): CommandResult(
                    ("ip", "-6", "route", "show"),
                    0,
                    "fd42:42:42::/64 dev eth1 proto kernel metric 256\n",
                    "",
                ),
            }
        )
        with self.assertRaises(ConflictError) as ctx_v6:
            check_subnet_route_conflict(runner_v6, "10.8.0.0/24", "fd42:42:42::/64")
        self.assertEqual(ctx_v6.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # Re-init scenario: ignore_interface="wg0" skips dev wg0 routes and returns full routes
        runner_wg0 = MockRunner(
            responses={
                ("ip", "-4", "route", "show"): CommandResult(
                    ("ip", "-4", "route", "show"),
                    0,
                    "10.8.0.0/24 dev wg0 proto kernel scope link src 10.8.0.1\n",
                    "",
                )
            }
        )
        routes = check_subnet_route_conflict(runner_wg0, "10.8.0.0/24", ignore_interface="wg0")
        self.assertEqual(routes, ["10.8.0.0/24 dev wg0 proto kernel scope link src 10.8.0.1"])

        # Invalid interface name raises ValidationError (Exit 2)
        with self.assertRaises(ValidationError):
            check_subnet_route_conflict(runner_wg0, "10.8.0.0/24", ignore_interface="../bad")

        # Supernet (10.0.0.0/8), sub-subnet (10.8.0.128/25), and non-ignored prefix lookalike wg0-extra
        for conflict_route in (
            "10.0.0.0/8 dev eth1 proto static\n",
            "10.8.0.128/25 dev eth1 proto static\n",
            "10.8.0.0/24 dev wg0-extra proto kernel scope link\n",
        ):
            runner_c = MockRunner(
                responses={
                    ("ip", "-4", "route", "show"): CommandResult(
                        ("ip", "-4", "route", "show"),
                        0,
                        conflict_route,
                        "",
                    )
                }
            )
            with self.subTest(conflict_route=conflict_route):
                with self.assertRaises(ConflictError) as ctx_c:
                    check_subnet_route_conflict(runner_c, "10.8.0.0/24", ignore_interface="wg0")
                self.assertEqual(ctx_c.exception.exit_code, ExitCode.CONFLICT_ERROR)


class TestExternalNicAndPublicIpDetection(unittest.TestCase):
    def test_detect_default_interface_v4_v6_ecmp_invalid_and_fallback(self) -> None:
        # IPv4 default route
        runner_v4 = MockRunner(
            responses={
                ("ip", "-4", "route", "show", "default"): CommandResult(
                    ("ip", "-4", "route", "show", "default"),
                    0,
                    "default via 192.168.1.1 dev ens5 proto dhcp src 192.168.1.10 metric 100\n",
                    "",
                )
            }
        )
        nic, warnings = detect_default_interface(runner_v4)
        self.assertEqual(nic, "ens5")
        self.assertEqual(warnings, [])
        self.assertEqual(runner_v4.calls[0].env, {"LC_ALL": "C"})

        # IPv6 fallback + ECMP nexthop
        runner_ecmp_v6 = MockRunner(
            responses={
                ("ip", "-4", "route", "show", "default"): CommandResult(
                    ("ip", "-4", "route", "show", "default"), 0, "", ""
                ),
                ("ip", "-6", "route", "show", "default"): CommandResult(
                    ("ip", "-6", "route", "show", "default"),
                    0,
                    "default\n\tnexthop via fe80::1 dev enp1s0 weight 1\n\tnexthop via fe80::2 dev enp2s0 weight 1\n",
                    "",
                ),
            }
        )
        nic6, warnings6 = detect_default_interface(runner_ecmp_v6)
        self.assertEqual(nic6, "enp1s0")
        self.assertEqual(warnings6, [])

        # Malicious/invalid NIC name must immediately propagate ValidationError (Exit 2)
        runner_bad = MockRunner(
            responses={
                ("ip", "-4", "route", "show", "default"): CommandResult(
                    ("ip", "-4", "route", "show", "default"),
                    0,
                    "default via 1.2.3.4 dev eth0;bad\n",
                    "",
                )
            }
        )
        with self.assertRaises(ValidationError) as ctx_bad:
            detect_default_interface(runner_bad, fallback_eth0=True)
        self.assertEqual(ctx_bad.exception.exit_code, ExitCode.USAGE_ERROR)

        # Undetected -> None vs fallback eth0
        runner_empty = MockRunner(default_returncode=1)
        nic_none, warn_none = detect_default_interface(runner_empty, fallback_eth0=False)
        self.assertIsNone(nic_none)
        self.assertTrue(all(w.isascii() for w in warn_none) and len(warn_none) == 1)

        nic_fb, warn_fb = detect_default_interface(runner_empty, fallback_eth0=True)
        self.assertEqual(nic_fb, "eth0")
        self.assertTrue(all(w.isascii() for w in warn_fb) and len(warn_fb) == 1)

    def test_detect_public_ip_probe_fn_and_local_addr_and_dry_run_delegation(self) -> None:
        runner = MockRunner()

        # probe_fn valid globally routable endpoint (canonicalized IPv6)
        self.assertEqual(
            detect_public_ip(
                runner,
                external_nic="eth0",
                probe_fn=lambda: "2606:4700:4700:0:0:0:0:1111",
            ),
            "2606:4700:4700::1111",
        )
        self.assertEqual(len(runner.calls), 0)

        # probe_fn invalid string, non-IP, zone ID, or non-public IP raises ValidationError (Exit 2)
        for bad_probe in (
            "bad endpoint\n",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "2001:0db8::1",
            "Forbidden",
            "<html>502</html>",
            "fe80::1%eth0",
        ):
            with self.subTest(bad_probe=bad_probe):
                with self.assertRaises(ValidationError) as ctx_probe:
                    detect_public_ip(runner, probe_fn=lambda v=bad_probe: v)
                self.assertEqual(ctx_probe.exception.exit_code, ExitCode.USAGE_ERROR)

        # invalid external_nic raises ValidationError (Exit 2)
        with self.assertRaises(ValidationError):
            detect_public_ip(runner, external_nic="")

        # probe_fn returning None or "" falls back to local ip -4/-6 -o addr show
        v4_addr_out = (
            "2: eth0    inet 10.0.0.15/24 scope global eth0\\       valid_lft forever preferred_lft forever\n"
            "2: eth0    inet 100.64.0.10/10 scope global eth0\\       valid_lft forever preferred_lft forever\n"
            "2: eth0    inet 93.184.216.34/24 brd 93.184.216.255 scope global eth0\\       valid_lft forever\n"
        )
        delegate = MockRunner(
            responses={
                ("ip", "-4", "-o", "addr", "show", "dev", "eth0"): CommandResult(
                    ("ip", "-4", "-o", "addr", "show", "dev", "eth0"), 0, v4_addr_out, ""
                ),
            }
        )
        dry_runner = DryRunCommandRunner(read_delegate=delegate)
        detected_v4 = detect_public_ip(dry_runner, external_nic="eth0", probe_fn=lambda: "")
        self.assertEqual(detected_v4, "93.184.216.34")
        # DryRunCommandRunner must delegate ip -4 -o addr show without recording dry-run mutation.
        self.assertEqual(dry_runner.recorded_commands, [])
        self.assertEqual(len(delegate.calls), 1)
        self.assertEqual(delegate.calls[0].env, {"LC_ALL": "C"})

        # Private IPv4 only -> falls back to IPv6, skipping tentative/dadfailed/ULA/link-local
        v6_addr_out = (
            "2: eth0    inet6 fe80::1/64 scope link\\       valid_lft forever\n"
            "2: eth0    inet6 fd00::1/64 scope global\\       valid_lft forever\n"
            "2: eth0    inet6 2606:4700:4700::1111/64 scope global tentative dynamic\\       valid_lft forever\n"
            "2: eth0    inet6 2606:4700:4700::2222/64 scope global dadfailed\\       valid_lft forever\n"
            "2: eth0    inet6 2606:4700:4700:0:0:0:0:3333/64 scope global dynamic\\       valid_lft forever\n"
        )
        runner_v6 = MockRunner(
            responses={
                ("ip", "-4", "-o", "addr", "show", "scope", "global"): CommandResult(
                    ("ip", "-4", "-o", "addr", "show", "scope", "global"),
                    0,
                    "2: eth0    inet 192.168.1.20/24 scope global eth0\n",
                    "",
                ),
                ("ip", "-6", "-o", "addr", "show", "scope", "global"): CommandResult(
                    ("ip", "-6", "-o", "addr", "show", "scope", "global"),
                    0,
                    v6_addr_out,
                    "",
                ),
            }
        )
        self.assertEqual(
            detect_public_ip(runner_v6, probe_fn=lambda: None),
            "2606:4700:4700::3333",
        )


class TestMultiSourceSshPortDetection(unittest.TestCase):
    def test_sshd_config_include_per_file_match_inline_comments_and_listen_address(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config_d.mkdir(parents=True, exist_ok=True)
            (paths.sshd_config.parent / "conf.d").mkdir(parents=True, exist_ok=True)
            (paths.sshd_config.parent / "conf dir").mkdir(parents=True, exist_ok=True)

            # Main config uses /etc/ssh/... remapping, multi-pattern relative Include,
            # quoted '#' path, Port= syntax, inline comments, and various ListenAddress syntaxes.
            paths.sshd_config.write_text(
                "\n".join(
                    [
                        "Include /etc/ssh/sshd_config.d/*.conf conf.d/01-*.conf",
                        'Include "conf dir/my#extra.conf" # quoted hash in filename',
                        "pOrT=2200 # inline comment",
                        "ListenAddress [2001:db8::1]:2201",
                        "ListenAddress [fe80::1%eth0]:2202",
                        "ListenAddress 0.0.0.0:2203",
                        "ListenAddress *:2204",
                        "ListenAddress 2001:db8::1",
                        "ListenAddress ::22",
                        "ListenAddress [::]",
                        "Port 2205",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (paths.sshd_config.parent / "conf dir" / "my#extra.conf").write_text(
                "Port 2213\n",
                encoding="utf-8",
            )
            # Included file ends with a Match block; must NOT affect caller's subsequent Port 2205!
            (paths.sshd_config_d / "10-match.conf").write_text(
                "\n".join(
                    [
                        "Port 2210",
                        "Match User alice",
                        "Port 2299",
                        "ListenAddress 0.0.0.0:2298",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # Relative Include file with cyclic include back to main config (must not infinite loop).
            (paths.sshd_config.parent / "conf.d" / "01-extra.conf").write_text(
                "Include /etc/ssh/sshd_config\nPort 2211\n",
                encoding="utf-8",
            )
            # Supplemental sshd_config.d file not matching 01-* still scanned safely.
            (paths.sshd_config_d / "20-more.conf").write_text(
                "Port 2212\n",
                encoding="utf-8",
            )

            runner = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, "ActiveState=inactive\nUnitFileState=disabled\n", ""),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res = detect_ssh_ports(runner, paths, environ={})
            self.assertTrue(res.sshd_config_readable)
            self.assertFalse(res.ssh_socket_active)
            self.assertFalse(res.used_default_22)
            self.assertEqual(
                res.config_ports,
                [2200, 2201, 2202, 2203, 2204, 2205, 2210, 2211, 2212, 2213],
            )
            self.assertEqual(res.ports, res.config_ports)

    def test_sshd_config_include_depth_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            inc_dir = paths.sshd_config.parent / "chain"
            inc_dir.mkdir(parents=True, exist_ok=True)

            paths.sshd_config.write_text("Include chain/inc_01.conf\n", encoding="utf-8")
            for idx in range(1, 20):
                next_line = f"Include chain/inc_{idx + 1:02d}.conf\n" if idx < 19 else ""
                (inc_dir / f"inc_{idx:02d}.conf").write_text(
                    f"{next_line}Port {2200 + idx}\n",
                    encoding="utf-8",
                )

            runner = MockRunner(default_returncode=1)
            res = detect_ssh_ports(runner, paths, environ={})
            # Depths 1..16 parsed (2201..2216), depths 17..19 stopped by max depth 16.
            self.assertEqual(res.config_ports, [2200 + i for i in range(1, 17)])
            self.assertTrue(any("depth" in w.lower() for w in res.warnings))

    def test_ubuntu_2404_ssh_socket_override_reset_priority_and_no_default_22(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            # Create both ssh_socket_units[1] and [2]; only first existing non-masked ([1]) may load.
            paths.ssh_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.ssh_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.ssh_socket_units[2].parent.mkdir(parents=True, exist_ok=True)
            paths.ssh_socket_units[2].write_text("[Socket]\nListenStream=2299\n", encoding="utf-8")

            # Drop-in resets ListenStream= then sets 2222
            paths.ssh_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.ssh_socket_d / "listen.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=2222\n",
                encoding="utf-8",
            )

            systemctl_out = "\n".join(
                [
                    "ActiveState=active",
                    "UnitFileState=enabled",
                    "Listen=[::]:2222 (Stream)",
                    "Listen=0.0.0.0:2222 (Stream)",
                    "Listen=/run/ssh-agent.sock (Stream)",
                    "Listen=@ssh_abstract (Stream)",
                ]
            )
            runner = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, systemctl_out, ""),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res = detect_ssh_ports(runner, paths, environ={})
            self.assertTrue(res.sshd_config_readable)
            self.assertTrue(res.ssh_socket_active)
            self.assertFalse(res.used_default_22)
            self.assertEqual(res.socket_ports, [2222])
            # Port 22 MUST NOT be added when ssh.socket provides valid ports!
            self.assertEqual(res.ports, [2222])

            # Confirm unit[2] was never loaded when unit[1] exists (test without drop-in & Listen=)
            (paths.ssh_socket_d / "listen.conf").unlink()
            runner_no_listen = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, "ActiveState=active\nUnitFileState=enabled\n", ""),
                }
            )
            res2 = detect_ssh_ports(runner_no_listen, paths, environ={})
            self.assertEqual(res2.socket_ports, [22])

    def test_ssh_socket_inactive_ignores_leftover_dropin_and_disk_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            # Leftover drop-in exists on disk
            paths.ssh_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.ssh_socket_d / "override.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=2222\n",
                encoding="utf-8",
            )

            for state in ("disabled", "masked", "masked-runtime"):
                runner_inactive = MockRunner(
                    responses={
                        (
                            "systemctl",
                            "show",
                            "ssh.socket",
                            "-p",
                            "ActiveState",
                            "-p",
                            "UnitFileState",
                            "-p",
                            "Listen",
                        ): CommandResult(
                            (),
                            0,
                            f"ActiveState=inactive\nUnitFileState={state}\n",
                            "",
                        ),
                        ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                    }
                )
                res = detect_ssh_ports(runner_inactive, paths, environ={})
                self.assertFalse(res.ssh_socket_active)
                self.assertEqual(res.socket_ports, [])
                # sshd_config readable without Port -> defaults to 22
                self.assertTrue(res.used_default_22)
                self.assertEqual(res.ports, [22])

            # Active via UnitFileState even if ActiveState=inactive
            for active_uf_state in ("enabled-runtime", "static", "indirect", "generated", "transient"):
                runner_uf = MockRunner(
                    responses={
                        (
                            "systemctl",
                            "show",
                            "ssh.socket",
                            "-p",
                            "ActiveState",
                            "-p",
                            "UnitFileState",
                            "-p",
                            "Listen",
                        ): CommandResult(
                            (),
                            0,
                            f"ActiveState=inactive\nUnitFileState={active_uf_state}\n",
                            "",
                        ),
                    }
                )
                res_uf = detect_ssh_ports(runner_uf, paths, environ={})
                self.assertTrue(res_uf.ssh_socket_active)
                self.assertEqual(res_uf.socket_ports, [2222])

            # When systemctl fails, disk fallback activates via drop-in
            runner_fail = MockRunner(default_returncode=1)
            res_fb = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertTrue(res_fb.ssh_socket_active)
            self.assertEqual(res_fb.socket_ports, [2222])
            self.assertFalse(res_fb.used_default_22)
            self.assertEqual(res_fb.ports, [2222])

            # Disk fallback also activates via non-masked sockets.target.wants/ssh.socket
            (paths.ssh_socket_d / "override.conf").unlink()
            paths.ssh_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.ssh_socket_units[1].write_text("[Socket]\nListenStream=2233\n", encoding="utf-8")
            paths.sockets_target_wants_ssh.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(paths.ssh_socket_units[1], paths.sockets_target_wants_ssh)
            res_wants = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertTrue(res_wants.ssh_socket_active)
            self.assertEqual(res_wants.socket_ports, [2233])
            self.assertEqual(res_wants.ports, [2233])

            # If unit is masked on disk (/dev/null symlink), disk fallback stays inactive
            paths.ssh_socket_units[0].parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", paths.ssh_socket_units[0])
            res_masked = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertFalse(res_masked.ssh_socket_active)
            self.assertEqual(res_masked.socket_ports, [])

    def test_ss_tlnp_env_default_22_failure_boundary_and_merge_ssh_ports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            # Do NOT create sshd_config -> sshd_config_readable == False

            ss_out = "\n".join(
                [
                    "State   Recv-Q  Send-Q   Local Address:Port      Peer Address:Port  Process",
                    'LISTEN  0       128      0.0.0.0:22              0.0.0.0:*          users:(("sshd",pid=101,fd=3))',
                    'LISTEN  0       128      [fe80::1%eth0]:2222     [::]:*             users:(("sshd-session",pid=102,fd=4))',
                    'LISTEN  0       128      0.0.0.0:9100            0.0.0.0:*          users:(("sshd-exporter",pid=103,fd=5))',
                    'ESTAB   0       0        10.0.0.1:22             10.0.0.2:55555     users:(("sshd",pid=104,fd=6))',
                ]
            )
            runner_ss = MockRunner(
                responses={
                    ("ss", "-tlnp"): CommandResult(("ss", "-tlnp"), 0, ss_out, ""),
                },
                default_returncode=1,
            )
            res = detect_ssh_ports(
                runner_ss,
                paths,
                environ={"SSH_CONNECTION": "198.51.100.5 51234 192.0.2.10 2223"},
            )
            self.assertFalse(res.sshd_config_readable)
            self.assertFalse(res.used_default_22)
            self.assertEqual(res.ss_ports, [22, 2222])
            self.assertEqual(res.env_ports, [2223])
            self.assertEqual(res.ports, [22, 2222, 2223])
            self.assertNotIn(9100, res.ports)

            # Complete detection failure when all 4 sources unavailable & sshd_config unreadable
            runner_none = MockRunner(default_returncode=1)
            res_empty = detect_ssh_ports(runner_none, paths, environ={})
            self.assertFalse(res_empty.sshd_config_readable)
            self.assertFalse(res_empty.used_default_22)
            self.assertEqual(res_empty.ports, [])

            # merge_ssh_ports union + validation
            self.assertEqual(merge_ssh_ports(res, ["2200,2222", 2244]), [22, 2200, 2222, 2223, 2244])
            for bad_cli in ([True], ["22,"], ["0"], ["65536"], ["22\n"], ["abc"], "2222"):
                with self.assertRaises(ValidationError) as ctx:
                    merge_ssh_ports(res_empty, bad_cli)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_sshd_match_include_match_all_malformed_ssh_connection_and_lc_all_c(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config_d.mkdir(parents=True, exist_ok=True)

            (paths.sshd_config.parent / "ignored_in_match.conf").write_text(
                "Port 2288\n",
                encoding="utf-8",
            )
            paths.sshd_config.write_text(
                "\n".join(
                    [
                        "Port 2201",
                        "Match User alice",
                        "Include ignored_in_match.conf",
                        "Port 2299",
                        "Match all",
                        "Port 2297",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (paths.sshd_config_d / "99-match-all.conf").write_text(
                "Match all\nInclude ../ignored_in_match.conf\nPort 2296\n",
                encoding="utf-8",
            )

            runner = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, "ActiveState=inactive\nUnitFileState=disabled\n", ""),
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
                    ): CommandResult((), 0, "ActiveState=inactive\nUnitFileState=disabled\n", ""),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res = detect_ssh_ports(runner, paths, environ={})
            self.assertEqual(res.config_ports, [2201])
            self.assertEqual(res.ports, [2201])

            systemctl_calls = [c for c in runner.calls if c.args[0] == "systemctl"]
            ss_calls = [c for c in runner.calls if c.args[0] == "ss"]
            self.assertEqual(len(systemctl_calls), 2)
            self.assertEqual(len(ss_calls), 1)
            self.assertEqual(systemctl_calls[0].env, {"LC_ALL": "C"})
            self.assertEqual(systemctl_calls[1].env, {"LC_ALL": "C"})
            self.assertEqual(ss_calls[0].env, {"LC_ALL": "C"})

            # Malformed SSH_CONNECTION values must safely yield empty env_ports
            for bad_conn in (
                "198.51.100.5 51234 192.0.2.10",  # < 4 tokens
                "198.51.100.5 51234 192.0.2.10 0",
                "198.51.100.5 51234 192.0.2.10 65536",
                "198.51.100.5 51234 192.0.2.10 22\n",
                "198.51.100.5 51234 192.0.2.10 abc",
            ):
                with self.subTest(bad_conn=bad_conn):
                    res_bad = detect_ssh_ports(
                        runner,
                        paths,
                        environ={"SSH_CONNECTION": bad_conn},
                    )
                    self.assertEqual(res_bad.env_ports, [])

    def test_rhel_fedora_sshd_socket_active_dropin_reset_inactive_and_disk_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            # Create sshd_socket_units[1] and [2]; only first existing non-masked ([1]) may load.
            paths.sshd_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.sshd_socket_units[2].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[2].write_text("[Socket]\nListenStream=2299\n", encoding="utf-8")

            # Drop-in resets ListenStream= then sets 2222
            paths.sshd_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.sshd_socket_d / "override.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=2222\n",
                encoding="utf-8",
            )

            systemctl_out = "\n".join(
                [
                    "ActiveState=active",
                    "UnitFileState=enabled",
                    "Listen=[::]:2222 (Stream)",
                    "Listen=0.0.0.0:2222 (Stream)",
                    "Listen=/run/sshd.sock (Stream)",
                    "Listen=@sshd_abstract (Stream)",
                ]
            )
            runner = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 1, "", ""),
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
                    ): CommandResult((), 0, systemctl_out, ""),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res = detect_ssh_ports(runner, paths, environ={})
            self.assertTrue(res.sshd_config_readable)
            self.assertTrue(res.ssh_socket_active)
            self.assertFalse(res.used_default_22)
            self.assertEqual(res.socket_ports, [2222])
            self.assertEqual(res.ports, [2222])

            # Without drop-in & Listen=, unit[1] takes precedence over unit[2].
            (paths.sshd_socket_d / "override.conf").unlink()
            runner_no_listen = MockRunner(
                responses={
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
                    ): CommandResult((), 0, "ActiveState=active\nUnitFileState=enabled\n", ""),
                },
                default_returncode=1,
            )
            res2 = detect_ssh_ports(runner_no_listen, paths, environ={})
            self.assertTrue(res2.ssh_socket_active)
            self.assertEqual(res2.socket_ports, [22])
            self.assertEqual(res2.ports, [22])

            # Inactive sshd.socket ignores leftover drop-in on disk.
            (paths.sshd_socket_d / "override.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=2244\n",
                encoding="utf-8",
            )
            for state in ("disabled", "masked", "masked-runtime"):
                runner_inactive = MockRunner(
                    responses={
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
                        ): CommandResult(
                            (),
                            0,
                            f"ActiveState=inactive\nUnitFileState={state}\n",
                            "",
                        ),
                    },
                    default_returncode=1,
                )
                res_inactive = detect_ssh_ports(runner_inactive, paths, environ={})
                self.assertFalse(res_inactive.ssh_socket_active)
                self.assertEqual(res_inactive.socket_ports, [])
                self.assertTrue(res_inactive.used_default_22)
                self.assertEqual(res_inactive.ports, [22])

            # Disk fallback when systemctl fails: drop-in -> wants symlink -> masked /dev/null.
            runner_fail = MockRunner(default_returncode=1)
            res_fb = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertTrue(res_fb.ssh_socket_active)
            self.assertEqual(res_fb.socket_ports, [2244])
            self.assertFalse(res_fb.used_default_22)
            self.assertEqual(res_fb.ports, [2244])

            (paths.sshd_socket_d / "override.conf").unlink()
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=2255\n", encoding="utf-8")
            paths.sockets_target_wants_sshd.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(paths.sshd_socket_units[1], paths.sockets_target_wants_sshd)
            res_wants = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertTrue(res_wants.ssh_socket_active)
            self.assertEqual(res_wants.socket_ports, [2255])
            self.assertEqual(res_wants.ports, [2255])

            paths.sshd_socket_units[0].parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", paths.sshd_socket_units[0])
            res_masked = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertFalse(res_masked.ssh_socket_active)
            self.assertEqual(res_masked.socket_ports, [])

    def test_dual_ssh_socket_and_sshd_socket_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            # ssh.socket on 2201, sshd.socket with reset drop-in on 2202 (reset must stay isolated).
            paths.ssh_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.ssh_socket_units[1].write_text("[Socket]\nListenStream=2201\n", encoding="utf-8")
            paths.sshd_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.sshd_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.sshd_socket_d / "override.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=2202\n",
                encoding="utf-8",
            )

            runner_both = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, "ActiveState=active\nUnitFileState=enabled\n", ""),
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
                    ): CommandResult((), 0, "ActiveState=active\nUnitFileState=enabled\n", ""),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res_both = detect_ssh_ports(runner_both, paths, environ={})
            self.assertTrue(res_both.ssh_socket_active)
            self.assertFalse(res_both.used_default_22)
            self.assertEqual(res_both.socket_ports, [2201, 2202])
            self.assertEqual(res_both.ports, [2201, 2202])

            # Inactive ssh.socket leftover drop-in must not pollute active sshd.socket.
            paths.ssh_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.ssh_socket_d / "stale.conf").write_text(
                "[Socket]\nListenStream=2299\n",
                encoding="utf-8",
            )
            runner_one = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, "ActiveState=inactive\nUnitFileState=disabled\n", ""),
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
                    ): CommandResult(
                        (),
                        0,
                        "ActiveState=active\nUnitFileState=enabled\nListen=0.0.0.0:2202 (Stream)\n",
                        "",
                    ),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res_one = detect_ssh_ports(runner_one, paths, environ={})
            self.assertTrue(res_one.ssh_socket_active)
            self.assertFalse(res_one.used_default_22)
            self.assertEqual(res_one.socket_ports, [2202])
            self.assertEqual(res_one.ports, [2202])

            # Active sshd.socket with only UNIX socket (no TCP ports) allows safe default 22 fallback.
            (paths.sshd_socket_d / "override.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=/run/sshd.sock\n",
                encoding="utf-8",
            )
            runner_unix_only = MockRunner(
                responses={
                    (
                        "systemctl",
                        "show",
                        "ssh.socket",
                        "-p",
                        "ActiveState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "Listen",
                    ): CommandResult((), 0, "ActiveState=inactive\nUnitFileState=disabled\n", ""),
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
                    ): CommandResult(
                        (),
                        0,
                        "ActiveState=active\nUnitFileState=enabled\nListen=/run/sshd.sock (Stream)\n",
                        "",
                    ),
                    ("ss", "-tlnp"): CommandResult((), 0, "", ""),
                }
            )
            res_unix = detect_ssh_ports(runner_unix_only, paths, environ={})
            self.assertTrue(res_unix.ssh_socket_active)
            self.assertEqual(res_unix.socket_ports, [])
            self.assertTrue(res_unix.used_default_22)
            self.assertEqual(res_unix.ports, [22])

    def test_sshd_include_redundant_slashes_isolated_under_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config_d.mkdir(parents=True, exist_ok=True)
            custom_dir = paths.sshd_config.parent / "custom"
            custom_dir.mkdir(parents=True, exist_ok=True)
            nested_d = paths.sshd_config_d / "nested"
            nested_d.mkdir(parents=True, exist_ok=True)

            # Direct pattern resolution checks for leading redundant slashes
            direct_cases = (
                ("/etc/ssh//", paths.sshd_config.parent),
                ("/etc/ssh/sshd_config.d//", paths.sshd_config_d),
                ("/etc/ssh//custom/extra.conf", custom_dir / "extra.conf"),
                ("/etc/ssh/sshd_config.d//10-extra.conf", paths.sshd_config_d / "10-extra.conf"),
                ("/etc/ssh///sshd_config.d//nested/*.conf", nested_d / "*.conf"),
            )
            for pattern, expected_path in direct_cases:
                with self.subTest(pattern=pattern):
                    resolved = _resolve_sshd_include_pattern(pattern, paths)
                    self.assertEqual(resolved, str(expected_path))
                    self.assertTrue(Path(resolved).is_relative_to(root))

            (custom_dir / "extra.conf").write_text("Port 2201\n", encoding="utf-8")
            (paths.sshd_config_d / "10-extra.conf").write_text("Port 2202\n", encoding="utf-8")
            (nested_d / "20-nested.conf").write_text("Port 2203\n", encoding="utf-8")
            paths.sshd_config.write_text(
                "\n".join(
                    [
                        "Include /etc/ssh//custom/extra.conf",
                        "Include /etc/ssh/sshd_config.d//10-extra.conf",
                        "Include /etc/ssh/sshd_config.d//nested/20-nested.conf",
                        "Port 2200",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            res = detect_ssh_ports(MockRunner(default_returncode=1), paths, environ={})
            self.assertTrue(res.sshd_config_readable)
            self.assertEqual(res.config_ports, [2200, 2201, 2202, 2203])
            self.assertEqual(res.ports, [2200, 2201, 2202, 2203])

    def test_masked_sshd_socket_with_leftover_dropin_and_wants_stays_inactive_on_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            paths.sshd_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.sshd_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.sshd_socket_d / "override.conf").write_text(
                "[Socket]\nListenStream=2244\n",
                encoding="utf-8",
            )
            paths.sockets_target_wants_sshd.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(paths.sshd_socket_units[1], paths.sockets_target_wants_sshd)
            paths.sshd_socket_units[0].parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", paths.sshd_socket_units[0])

            res = detect_ssh_ports(MockRunner(default_returncode=1), paths, environ={})
            self.assertFalse(res.ssh_socket_active)
            self.assertEqual(res.socket_ports, [])
            self.assertTrue(res.used_default_22)
            self.assertEqual(res.ports, [22])

    def test_sshd_socket_units_0_precedence_over_units_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            paths.sshd_socket_units[0].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[0].write_text("[Socket]\nListenStream=2210\n", encoding="utf-8")
            paths.sshd_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=2299\n", encoding="utf-8")

            runner_active = MockRunner(
                responses={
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
                    ): CommandResult((), 0, "ActiveState=active\nUnitFileState=enabled\n", ""),
                },
                default_returncode=1,
            )
            res = detect_ssh_ports(runner_active, paths, environ={})
            self.assertTrue(res.ssh_socket_active)
            self.assertEqual(res.socket_ports, [2210])
            self.assertEqual(res.ports, [2210])
            self.assertNotIn(2299, res.ports)

            # Same units[0] > units[1] precedence applies under disk fallback
            paths.sockets_target_wants_sshd.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(paths.sshd_socket_units[0], paths.sockets_target_wants_sshd)
            res_fb = detect_ssh_ports(MockRunner(default_returncode=1), paths, environ={})
            self.assertTrue(res_fb.ssh_socket_active)
            self.assertEqual(res_fb.socket_ports, [2210])
            self.assertEqual(res_fb.ports, [2210])

    def test_socket_multi_dropin_lexicographical_reset_section_scoping_and_addr_formats(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            paths.sshd_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.sshd_socket_d.mkdir(parents=True, exist_ok=True)

            # Drop-in merge with non-[Socket] sections ignored (including empty reset under [Unit])
            (paths.sshd_socket_d / "10-a.conf").write_text(
                "\n".join(
                    [
                        "[Unit]",
                        "ListenStream=2288",
                        "Description=Ignore ListenStream outside [Socket]",
                        "[Socket]",
                        "ListenStream=0.0.0.0:2221",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (paths.sshd_socket_d / "20-b.conf").write_text(
                "\n".join(
                    [
                        "[Unit]",
                        "ListenStream=",
                        "[Socket]",
                        "ListenStream=[::]:2222",
                        "[Install]",
                        "ListenStream=2299",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            runner_active = MockRunner(
                responses={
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
                    ): CommandResult((), 0, "ActiveState=active\nUnitFileState=enabled\n", ""),
                },
                default_returncode=1,
            )
            res_merged = detect_ssh_ports(runner_active, paths, environ={})
            self.assertTrue(res_merged.ssh_socket_active)
            self.assertEqual(res_merged.socket_ports, [22, 2221, 2222])
            self.assertEqual(res_merged.ports, [22, 2221, 2222])

            # Lexicographically later 20-b.conf resetting ListenStream= clears base + 10-a.conf
            (paths.sshd_socket_d / "20-b.conf").write_text(
                "\n".join(
                    [
                        "[Socket]",
                        "ListenStream=",
                        "ListenStream=0.0.0.0:2231",
                        "ListenStream=[::]:2232",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res_reset = detect_ssh_ports(MockRunner(default_returncode=1), paths, environ={})
            self.assertTrue(res_reset.ssh_socket_active)
            self.assertEqual(res_reset.socket_ports, [2231, 2232])
            self.assertEqual(res_reset.ports, [2231, 2232])
            self.assertFalse(res_reset.used_default_22)

    def test_dual_ssh_socket_and_sshd_socket_disk_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_config.write_text("# Port 22\n", encoding="utf-8")

            paths.ssh_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.ssh_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.ssh_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.ssh_socket_d / "10-port.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=2201\n",
                encoding="utf-8",
            )

            paths.sshd_socket_units[1].parent.mkdir(parents=True, exist_ok=True)
            paths.sshd_socket_units[1].write_text("[Socket]\nListenStream=22\n", encoding="utf-8")
            paths.sshd_socket_d.mkdir(parents=True, exist_ok=True)
            (paths.sshd_socket_d / "10-port.conf").write_text(
                "[Socket]\nListenStream=\nListenStream=0.0.0.0:2202\n",
                encoding="utf-8",
            )

            runner_fail = MockRunner(default_returncode=1)
            res_both = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertTrue(res_both.ssh_socket_active)
            self.assertFalse(res_both.used_default_22)
            self.assertEqual(res_both.socket_ports, [2201, 2202])
            self.assertEqual(res_both.ports, [2201, 2202])
            self.assertTrue(any("ssh.socket" in w for w in res_both.warnings))
            self.assertTrue(any("sshd.socket" in w for w in res_both.warnings))

            # Masking ssh.socket keeps sshd.socket active in disk fallback without stale ssh.socket ports
            paths.sockets_target_wants_ssh.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(paths.ssh_socket_units[1], paths.sockets_target_wants_ssh)
            paths.ssh_socket_units[0].parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", paths.ssh_socket_units[0])
            res_one_masked = detect_ssh_ports(runner_fail, paths, environ={})
            self.assertTrue(res_one_masked.ssh_socket_active)
            self.assertEqual(res_one_masked.socket_ports, [2202])
            self.assertEqual(res_one_masked.ports, [2202])


if __name__ == "__main__":
    unittest.main()
