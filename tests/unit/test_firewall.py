"""Unit tests for wg_setup.firewall detection, NAT rules, planning, apply, and rollback."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import io
import json
import os
from pathlib import Path
import shlex
import stat
import tempfile
import unittest

from wg_setup.firewall import (
    FirewallManager,
    FirewallPlan,
    FirewallState,
    _build_firewalld_ssh_rich_rule,
    _derive_firewalld_names,
    _derive_nft_nat_table_name,
    _parse_firewalld_policy_info,
    build_nat_rules,
    detect_firewall_state,
    select_nat_tool,
)
from wg_setup.models import (
    ConflictError,
    ExecutionError,
    ExitCode,
    FirewallBackend,
    UndoAction,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.system import CommandResult, DryRunCommandRunner, SystemAdapter, SystemPaths


@dataclass(frozen=True)
class RecordedCall:
    """Captured invocation metadata recorded by MockRunner."""

    args: tuple[str, ...]
    input_text: str | None
    check: bool
    env: dict[str, str] | None
    redact_input: bool


class MockRunner:
    """Isolated in-memory CommandRunner test double supporting queues and callbacks."""

    def __init__(
        self,
        *,
        responses: Mapping[
            tuple[str, ...],
            CommandResult | Exception | Callable[..., CommandResult],
        ]
        | None = None,
        which_map: Mapping[str, str | None] | None = None,
        default_returncode: int = 0,
    ) -> None:
        self._sticky: dict[
            tuple[str, ...],
            CommandResult | Exception | Callable[..., CommandResult],
        ] = {}
        self._queues: dict[
            tuple[str, ...],
            deque[CommandResult | Exception | Callable[..., CommandResult]],
        ] = {}
        if responses:
            for key, value in responses.items():
                self._sticky[tuple(key)] = value
        self.which_map: dict[str, str | None] = dict(which_map) if which_map else {}
        self.default_returncode = default_returncode
        self.calls: list[RecordedCall] = []

    def set_response(
        self,
        args: Sequence[str],
        outcome: CommandResult | Exception | Callable[..., CommandResult],
    ) -> None:
        self._sticky[tuple(args)] = outcome

    def queue_responses(
        self,
        args: Sequence[str],
        outcomes: Sequence[CommandResult | Exception | Callable[..., CommandResult]],
    ) -> None:
        self._queues[tuple(args)] = deque(outcomes)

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
        del stream_to_stderr
        args_tuple = tuple(args)
        self.calls.append(
            RecordedCall(
                args=args_tuple,
                input_text=input_text,
                check=check,
                env=dict(env) if env is not None else None,
                redact_input=redact_input,
            )
        )

        queue = self._queues.get(args_tuple)
        if queue:
            outcome = queue.popleft()
        elif args_tuple in self._sticky:
            outcome = self._sticky[args_tuple]
        else:
            outcome = CommandResult(
                args=args_tuple,
                returncode=self.default_returncode,
                stdout="",
                stderr="",
            )

        if isinstance(outcome, Exception):
            raise outcome
        if callable(outcome):
            result = outcome(
                args_tuple,
                input_text=input_text,
                check=check,
                env=env,
                redact_input=redact_input,
            )
        else:
            result = outcome

        if check and result.returncode != 0:
            raise ExecutionError(
                f"Command '{' '.join(args_tuple)}' failed with exit code {result.returncode}: "
                f"{result.stderr}"
            )
        return result

    def which(self, binary: str) -> str | None:
        return self.which_map.get(binary)


def _make_system(
    root: Path,
    runner: MockRunner,
    *,
    ipv6_available: bool = True,
    os_id: str | None = None,
    os_version: str = "9",
) -> SystemAdapter:
    """Create an isolated SystemAdapter rooted under root with optional kernel IPv6 and OS."""
    paths = SystemPaths.under_root(root)
    if os_id is not None:
        paths.os_release.parent.mkdir(parents=True, exist_ok=True)
        paths.os_release.write_text(
            f'ID={os_id}\nVERSION_ID="{os_version}"\n',
            encoding="utf-8",
        )
    proc_disable = paths.ipv6_disable_proc
    proc_disable.parent.mkdir(parents=True, exist_ok=True)
    proc_disable.write_text("0\n" if ipv6_available else "1\n", encoding="utf-8")
    if ipv6_available:
        paths.proc_if_inet6.parent.mkdir(parents=True, exist_ok=True)
        paths.proc_if_inet6.write_text(
            "00000000000000000000000000000001 01 80 10 80       lo\n",
            encoding="utf-8",
        )
    return SystemAdapter(runner=runner, paths=paths, geteuid=lambda: 0)


class TestDetectFirewallState(unittest.TestCase):
    def test_priority_ufw_over_nftables_and_iptables_and_lc_all_c(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                },
                responses={
                    ("ufw", "status"): CommandResult(
                        ("ufw", "status"),
                        0,
                        "Status: active\n\nTo                         Action      From\n",
                        "",
                    ),
                    ("ufw", "--version"): CommandResult(
                        ("ufw", "--version"),
                        0,
                        "ufw 0.36.2\nCopyright 2008-2023 Canonical Ltd.\n",
                        "",
                    ),
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult(
                        ("systemctl", "is-active", "--quiet", "nftables"),
                        0,
                        "",
                        "",
                    ),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult(
                        ("systemctl", "is-enabled", "--quiet", "nftables"),
                        0,
                        "enabled\n",
                        "",
                    ),
                    ("iptables", "-S"): CommandResult(
                        ("iptables", "-S"),
                        0,
                        "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
                        "",
                    ),
                },
            )
            system = _make_system(Path(tmp), runner, ipv6_available=True)
            state = detect_firewall_state(system)

            self.assertEqual(state.active_backend, FirewallBackend.UFW)
            self.assertTrue(state.ufw_active)
            self.assertEqual(state.ufw_version, (0, 36, 2))
            self.assertTrue(state.nft_service_active)
            self.assertTrue(state.nft_service_enabled)
            self.assertTrue(state.ipv6_kernel_available)
            self.assertEqual(state.warnings, [])
            for call in runner.calls:
                self.assertEqual(call.env, {"LC_ALL": "C"})
                self.assertFalse(call.check)

    def test_ufw_inactive_falls_through_to_nftables_via_service_or_ruleset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = MockRunner(
                which_map={"ufw": "/usr/sbin/ufw", "nft": "/usr/sbin/nft"},
                responses={
                    ("ufw", "status"): CommandResult(
                        ("ufw", "status"),
                        0,
                        "Status: inactive\n",
                        "",
                    ),
                    ("ufw", "--version"): CommandResult(
                        ("ufw", "--version"),
                        0,
                        "ufw 0.36.2\n",
                        "",
                    ),
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult(
                        ("systemctl", "is-active", "--quiet", "nftables"),
                        3,
                        "",
                        "",
                    ),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult(
                        ("systemctl", "is-enabled", "--quiet", "nftables"),
                        1,
                        "disabled\n",
                        "",
                    ),
                    ("nft", "list", "ruleset"): CommandResult(
                        ("nft", "list", "ruleset"),
                        0,
                        "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n  }\n}\n",
                        "",
                    ),
                },
            )
            system = _make_system(Path(tmp), runner)
            state = detect_firewall_state(system)

            self.assertEqual(state.active_backend, FirewallBackend.NFTABLES)
            self.assertFalse(state.ufw_active)
            self.assertFalse(state.nft_service_active)
            self.assertFalse(state.nft_service_enabled)

            # Service active alone also selects NFTABLES even with empty ruleset.
            runner.set_response(
                ("systemctl", "is-active", "--quiet", "nftables"),
                CommandResult(("systemctl", "is-active", "--quiet", "nftables"), 0, "", ""),
            )
            runner.set_response(
                ("nft", "list", "ruleset"),
                CommandResult(("nft", "list", "ruleset"), 0, "", ""),
            )
            state2 = detect_firewall_state(system)
            self.assertEqual(state2.active_backend, FirewallBackend.NFTABLES)
            self.assertTrue(state2.nft_service_active)

    def test_iptables_and_ip6tables_detection_and_none_on_default_accept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = MockRunner(
                which_map={
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                },
                responses={
                    ("iptables", "-S"): CommandResult(
                        ("iptables", "-S"),
                        0,
                        "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
                        "",
                    ),
                    ("ip6tables", "-S"): CommandResult(
                        ("ip6tables", "-S"),
                        0,
                        "-P INPUT DROP\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
                        "",
                    ),
                },
            )
            # With IPv6 unavailable on kernel, ip6tables is ignored -> NONE.
            sys_v4_only = _make_system(Path(tmp) / "v4", runner, ipv6_available=False)
            state_v4 = detect_firewall_state(sys_v4_only)
            self.assertEqual(state_v4.active_backend, FirewallBackend.NONE)

            # With IPv6 available on kernel, ip6tables DROP policy triggers IPTABLES.
            sys_v6 = _make_system(Path(tmp) / "v6", runner, ipv6_available=True)
            state_v6 = detect_firewall_state(sys_v6)
            self.assertEqual(state_v6.active_backend, FirewallBackend.IPTABLES)

            # Plain ACCEPT on both stacks -> NONE.
            runner.set_response(
                ("ip6tables", "-S"),
                CommandResult(
                    ("ip6tables", "-S"),
                    0,
                    "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
                    "",
                ),
            )
            self.assertEqual(detect_firewall_state(sys_v6).active_backend, FirewallBackend.NONE)

    def test_probe_environment_error_records_warning_and_dry_run_readonly_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                },
                responses={
                    ("ufw", "status"): WgEnvironmentError("ufw missing"),
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult((), 3, "", ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 1, "", ""),
                    ("nft", "list", "ruleset"): CommandResult((), 0, "", ""),
                    ("iptables", "-S"): CommandResult((), 0, "-P INPUT ACCEPT\n", ""),
                },
            )
            system = _make_system(Path(tmp), runner, ipv6_available=False)
            state = detect_firewall_state(system)

            self.assertEqual(state.active_backend, FirewallBackend.NONE)
            self.assertTrue(any("ufw status" in w for w in state.warnings))

            # Verify DryRunCommandRunner delegates readonly probes including iptables -S
            # while recording mutating iptables/ip6tables flags without delegating them.
            delegate = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"},
                responses={
                    ("iptables", "-S"): CommandResult(("iptables", "-S"), 0, "-P INPUT ACCEPT\n", ""),
                    ("ip6tables", "-S"): CommandResult(("ip6tables", "-S"), 0, "-P INPUT ACCEPT\n", ""),
                },
            )
            dry = DryRunCommandRunner(read_delegate=delegate)
            dry.run(["iptables", "-S"])
            dry.run(["ip6tables", "-S", "INPUT"])
            self.assertEqual(dry.recorded_commands, [])
            self.assertEqual(len(delegate.calls), 2)

            for mut_cmd in (
                ["iptables", "-A", "INPUT", "-j", "ACCEPT"],
                ["iptables", "-I", "INPUT", "1", "-j", "ACCEPT"],
                ["iptables", "-D", "INPUT", "1"],
                ["iptables", "-F"],
                ["iptables", "-P", "INPUT", "DROP"],
                ["iptables", "-X", "CHAIN"],
                ["iptables", "-Z"],
                ["iptables", "-R", "INPUT", "1", "-j", "ACCEPT"],
                ["ip6tables", "--append", "INPUT", "-j", "ACCEPT"],
                ["ip6tables", "-S", "-F"],
            ):
                dry.run(mut_cmd)
            self.assertEqual(len(dry.recorded_commands), 10)
            self.assertEqual(len(delegate.calls), 2)

    def test_nftables_over_iptables_priority_and_iptables_rule_reject_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # NFTABLES > IPTABLES when ufw absent
            runner_nft_pri = MockRunner(
                which_map={"nft": "/usr/sbin/nft", "iptables": "/usr/sbin/iptables"},
                responses={
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult((), 3, "", ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 1, "disabled\n", ""),
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table inet f {\n  chain in {\n  }\n}\n", ""),
                    ("iptables", "-S"): CommandResult((), 0, "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n", ""),
                },
            )
            state_pri = detect_firewall_state(_make_system(Path(tmp) / "pri", runner_nft_pri, ipv6_available=False))
            self.assertEqual(state_pri.active_backend, FirewallBackend.NFTABLES)

            # IPTABLES detected from -A rule line even with ACCEPT policies
            runner_rule = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables"},
                responses={
                    ("iptables", "-S"): CommandResult(
                        (),
                        0,
                        "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
                        "",
                    ),
                },
            )
            self.assertEqual(
                detect_firewall_state(_make_system(Path(tmp) / "rule", runner_rule, ipv6_available=False)).active_backend,
                FirewallBackend.IPTABLES,
            )

            # IPTABLES detected from REJECT policy
            runner_reject = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables"},
                responses={
                    ("iptables", "-S"): CommandResult(
                        (),
                        0,
                        "-P INPUT REJECT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
                        "",
                    ),
                },
            )
            self.assertEqual(
                detect_firewall_state(_make_system(Path(tmp) / "rej", runner_reject, ipv6_available=False)).active_backend,
                FirewallBackend.IPTABLES,
            )

    def test_nonzero_probe_returncodes_populate_warnings_while_systemctl_stays_silent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                },
                responses={
                    ("ufw", "status"): CommandResult(("ufw", "status"), 1, "", "permission denied"),
                    ("ufw", "--version"): CommandResult(("ufw", "--version"), 1, "", "permission denied"),
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult((), 3, "", ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 1, "", ""),
                    ("nft", "list", "ruleset"): CommandResult(("nft", "list", "ruleset"), 1, "", "permission denied"),
                    ("iptables", "-S"): CommandResult(("iptables", "-S"), 1, "", "permission denied"),
                    ("ip6tables", "-S"): CommandResult(("ip6tables", "-S"), 1, "", "permission denied"),
                },
            )
            state = detect_firewall_state(_make_system(Path(tmp), runner, ipv6_available=True))
            self.assertEqual(state.active_backend, FirewallBackend.NONE)
            self.assertTrue(all(w.isascii() for w in state.warnings))
            joined = "\n".join(state.warnings)
            self.assertIn("ufw status", joined)
            self.assertIn("ufw --version", joined)
            self.assertIn("nft list ruleset", joined)
            self.assertIn("iptables -S", joined)
            self.assertIn("ip6tables -S", joined)
            self.assertNotIn("systemctl", joined)

    def test_probe_execution_error_records_sanitized_warning_and_nft_enabled_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "firewall-cmd": "/usr/bin/firewall-cmd",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                },
                responses={
                    ("ufw", "status"): ExecutionError("ufw crashed:\nbad\x1b[31m \xe9rror"),
                    ("ufw", "--version"): ExecutionError("ufw ver\t\x00bad"),
                    ("firewall-cmd", "--state"): ExecutionError("dbus\x07timeout"),
                    ("systemctl", "is-active", "--quiet", "nftables"): ExecutionError("systemd\nbusy"),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): ExecutionError(
                        "is-enabled\x1b[0m \xe9rror"
                    ),
                    ("nft", "list", "ruleset"): ExecutionError("nft\r\nfailed"),
                    ("iptables", "-S"): ExecutionError("iptables\x00missing"),
                    ("ip6tables", "-S"): ExecutionError("ip6tables\x1bfailed"),
                },
            )
            state = detect_firewall_state(_make_system(root / "all_exec_err", runner, ipv6_available=True))
            self.assertEqual(state.active_backend, FirewallBackend.NONE)
            self.assertFalse(state.nft_service_enabled)
            self.assertTrue(state.warnings)
            self.assertTrue(
                all(w.isascii() and not any(ord(ch) < 32 or ord(ch) == 127 for ch in w) for w in state.warnings)
            )
            joined = "\n".join(state.warnings)
            self.assertIn("ufw status", joined)
            self.assertIn("firewall-cmd --state", joined)
            self.assertIn("systemctl is-enabled --quiet nftables", joined)
            self.assertIn("nft list ruleset", joined)
            self.assertIn("iptables -S", joined)
            self.assertIn("ip6tables -S", joined)
            self.assertIn("?rror", joined)

            # Degrades from ExecutionError on higher-priority tools to active iptables.
            runner_fb = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                },
                responses={
                    ("ufw", "status"): ExecutionError("ufw exec fail"),
                    ("ufw", "--version"): CommandResult((), 0, "ufw 0.36.2\n", ""),
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult((), 3, "", ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): ExecutionError("systemd exec fail"),
                    ("nft", "list", "ruleset"): ExecutionError("nft exec fail"),
                    ("iptables", "-S"): CommandResult((), 0, "-P INPUT DROP\n", ""),
                },
            )
            state_fb = detect_firewall_state(_make_system(root / "fb", runner_fb, ipv6_available=False))
            self.assertEqual(state_fb.active_backend, FirewallBackend.IPTABLES)
            self.assertFalse(state_fb.nft_service_enabled)
            self.assertTrue(any("systemctl is-enabled --quiet nftables" in w for w in state_fb.warnings))


class TestNatToolAndRules(unittest.TestCase):
    def test_select_nat_tool_all_branches(self) -> None:
        self.assertEqual(
            select_nat_tool(
                FirewallBackend.NFTABLES,
                has_nft=True,
                has_iptables=True,
                has_ip6tables=True,
                ipv6_enabled=True,
            ),
            ("nft", []),
        )
        self.assertEqual(
            select_nat_tool(
                FirewallBackend.UFW,
                has_nft=True,
                has_iptables=True,
                has_ip6tables=True,
                ipv6_enabled=True,
            ),
            ("iptables", []),
        )
        # Missing iptables or missing ip6tables for IPv6 falls back to nft when available.
        self.assertEqual(
            select_nat_tool(
                FirewallBackend.NONE,
                has_nft=True,
                has_iptables=False,
                has_ip6tables=False,
                ipv6_enabled=False,
            ),
            ("nft", []),
        )
        self.assertEqual(
            select_nat_tool(
                FirewallBackend.IPTABLES,
                has_nft=True,
                has_iptables=True,
                has_ip6tables=False,
                ipv6_enabled=True,
            ),
            ("nft", []),
        )

        # Neither available: non-strict warns, strict raises Exit 3.
        tool, warns = select_nat_tool(
            FirewallBackend.NONE,
            has_nft=False,
            has_iptables=False,
            has_ip6tables=False,
            ipv6_enabled=False,
            strict=False,
        )
        self.assertEqual(tool, "iptables")
        self.assertEqual(len(warns), 1)

        with self.assertRaises(WgEnvironmentError) as ctx:
            select_nat_tool(
                FirewallBackend.NONE,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=False,
                ipv6_enabled=True,
                strict=True,
            )
        self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)

        # NFTABLES falls back to iptables with warning when has_nft=False
        nft_fb_tool, nft_fb_warns = select_nat_tool(
            FirewallBackend.NFTABLES,
            has_nft=False,
            has_iptables=True,
            has_ip6tables=True,
            ipv6_enabled=True,
        )
        self.assertEqual(nft_fb_tool, "iptables")
        self.assertEqual(len(nft_fb_warns), 1)
        self.assertTrue(nft_fb_warns[0].isascii())

    def test_build_nat_rules_nft_and_iptables_and_validation(self) -> None:
        # IPv4-only nft NAT omits ip6 saddr rule
        nft_v4_up, nft_v4_down = build_nat_rules(
            "nft",
            "wg0",
            "eth0",
            "10.8.0.0/24",
            None,
            target_backend=FirewallBackend.NFTABLES,
        )
        self.assertEqual(len(nft_v4_up), 3)
        self.assertFalse(any("ip6 saddr" in line for line in nft_v4_up))
        self.assertEqual(nft_v4_down, ["nft delete table inet wg_setup_wg0 2>/dev/null || true"])

        # NONE target with iptables includes FORWARD -I 1 rules
        none_ipt_up, none_ipt_down = build_nat_rules(
            "iptables",
            "wg0",
            "eth0",
            "10.8.0.0/24",
            None,
            target_backend=FirewallBackend.NONE,
        )
        self.assertEqual(len(none_ipt_up), 3)
        self.assertIn("iptables -I FORWARD 1 -i wg0 -o eth0 -j ACCEPT", none_ipt_up)
        self.assertIn(
            "iptables -I FORWARD 1 -i eth0 -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            none_ipt_up,
        )
        self.assertEqual(len(none_ipt_down), 3)
        self.assertTrue(all(line.endswith("2>/dev/null || true") for line in none_ipt_down))
        nft_up, nft_down = build_nat_rules(
            "nft",
            "wg0",
            "eth0",
            "10.8.0.0/24",
            "fd42:42:42::/64",
            target_backend=FirewallBackend.NFTABLES,
        )
        self.assertEqual(
            nft_up,
            [
                "nft add table inet wg_setup_wg0",
                "nft add chain inet wg_setup_wg0 postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'",
                'nft add rule inet wg_setup_wg0 postrouting oifname \'"eth0"\' ip saddr 10.8.0.0/24 masquerade',
                'nft add rule inet wg_setup_wg0 postrouting oifname \'"eth0"\' ip6 saddr fd42:42:42::/64 masquerade',
            ],
        )
        self.assertEqual(nft_down, ["nft delete table inet wg_setup_wg0 2>/dev/null || true"])

        # UFW target omits FORWARD -I 1 rules; every PostDown ends with 2>/dev/null || true.
        ufw_up, ufw_down = build_nat_rules(
            "iptables",
            "wg0",
            "ens3",
            "10.8.0.0/24",
            "fd42:42:42::/64",
            target_backend=FirewallBackend.UFW,
        )
        self.assertEqual(
            ufw_up,
            [
                "iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o ens3 -j MASQUERADE",
                "ip6tables -t nat -A POSTROUTING -s fd42:42:42::/64 -o ens3 -j MASQUERADE",
            ],
        )
        self.assertEqual(len(ufw_down), 2)
        for line in ufw_down:
            self.assertTrue(line.endswith("2>/dev/null || true"))

        # Non-UFW target adds 2 FORWARD -I 1 lines per IP family.
        ipt_up, ipt_down = build_nat_rules(
            "iptables",
            "wg0",
            "eth0",
            "10.8.0.0/24",
            "fd42:42:42::/64",
            target_backend=FirewallBackend.IPTABLES,
        )
        self.assertEqual(len(ipt_up), 6)
        self.assertEqual(len(ipt_down), 6)
        self.assertIn("iptables -I FORWARD 1 -i wg0 -o eth0 -j ACCEPT", ipt_up)
        self.assertIn(
            "iptables -I FORWARD 1 -i eth0 -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            ipt_up,
        )
        self.assertIn("ip6tables -I FORWARD 1 -i wg0 -o eth0 -j ACCEPT", ipt_up)
        for line in ipt_down:
            self.assertTrue(line.endswith("2>/dev/null || true"))

        # Strict validation rejects bad iface/NIC/subnets/tool with Exit 2.
        for args in (
            ("pf", "wg0", "eth0", "10.8.0.0/24", None),
            ("nft", "../wg0", "eth0", "10.8.0.0/24", None),
            ("nft", "wg0", "eth0;rm", "10.8.0.0/24", None),
            ("nft", "wg0", "eth0", "10.8.0.1/24", None),
            ("nft", "wg0", "eth0", "10.8.0.0/31", None),
            ("nft", "wg0", "eth0", "10.8.0.0/24", "fe80::/64%eth0"),
        ):
            with self.assertRaises(ValidationError) as ctx:
                build_nat_rules(*args)
            self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_nft_nat_table_name_sanitization_and_collision_freedom(self) -> None:
        interfaces = (
            "wg0",
            "wg-0",
            "wg_0",
            "wg.0",
            "wg+0",
            "a.b+c",
            "wg0123456789012",
            "a..............",
            "nat_wg0_1234567",
        )
        seen_tables: dict[str, str] = {}
        for iface in interfaces:
            expected_table = _derive_nft_nat_table_name(iface)
            nft_up, nft_down = build_nat_rules(
                "nft",
                iface,
                "eth0",
                "10.8.0.0/24",
                "fd42:42:42::/64",
                target_backend=FirewallBackend.NFTABLES,
            )
            self.assertEqual(nft_up[0], f"nft add table inet {expected_table}")
            self.assertTrue(all(expected_table in line for line in nft_up))
            self.assertEqual(
                nft_down,
                [f"nft delete table inet {expected_table} 2>/dev/null || true"],
            )
            self.assertRegex(expected_table, r"^wg_setup_[a-zA-Z0-9_-]+$")
            self.assertNotIn(".", expected_table)
            self.assertNotIn("+", expected_table)
            seen_tables[iface] = expected_table

        self.assertEqual(seen_tables["wg0"], "wg_setup_wg0")
        self.assertEqual(seen_tables["wg-0"], "wg_setup_wg-0")
        self.assertEqual(seen_tables["wg_0"], "wg_setup_wg_0")
        self.assertEqual(seen_tables["wg0123456789012"], "wg_setup_wg0123456789012")
        self.assertEqual(len(set(seen_tables.values())), len(interfaces))


class TestFirewallPlanRules(unittest.TestCase):
    def test_none_without_enable_allows_empty_ssh_in_non_interference_mode(self) -> None:
        state = FirewallState(
            active_backend=FirewallBackend.NONE,
            has_ufw=True,
            has_nft=True,
            has_iptables=True,
            has_ip6tables=True,
        )
        plan = FirewallManager.plan_rules(
            state,
            ssh_ports=[],
            wg_port=51820,
            iface="wg0",
            ext_nic="eth0",
            ipv6_enabled=False,
            enable_firewall=False,
        )
        self.assertFalse(plan.modify_firewall)
        self.assertFalse(plan.enabling_from_inactive)
        self.assertEqual(plan.target_backend, FirewallBackend.NONE)
        self.assertEqual(plan.commands_preview, [])
        self.assertTrue(plan.warnings)

    def test_none_with_enable_selects_backend_by_priority_or_fails_env(self) -> None:
        base_kwargs = dict(
            ssh_ports=[2222, 22],
            wg_port=51820,
            iface="wg0",
            ext_nic="eth0",
            ipv6_enabled=True,
            enable_firewall=True,
        )
        ufw_state = FirewallState(FirewallBackend.NONE, True, True, True, True, True)
        self.assertEqual(
            FirewallManager.plan_rules(ufw_state, **base_kwargs).target_backend,
            FirewallBackend.UFW,
        )

        nft_state = FirewallState(FirewallBackend.NONE, False, True, True, True, True)
        plan_nft = FirewallManager.plan_rules(nft_state, **base_kwargs)
        self.assertEqual(plan_nft.target_backend, FirewallBackend.NFTABLES)
        self.assertTrue(plan_nft.enabling_from_inactive)
        self.assertEqual(plan_nft.ssh_ports, [22, 2222])

        ipt_state = FirewallState(FirewallBackend.NONE, False, False, True, True, True)
        self.assertEqual(
            FirewallManager.plan_rules(ipt_state, **base_kwargs).target_backend,
            FirewallBackend.IPTABLES,
        )

        no_tools = FirewallState(FirewallBackend.NONE, False, False, False, False)
        with self.assertRaises(WgEnvironmentError) as ctx:
            FirewallManager.plan_rules(no_tools, **base_kwargs)
        self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)

    def test_modify_firewall_with_empty_ssh_ports_raises_conflict_exit_4(self) -> None:
        for state in (
            FirewallState(FirewallBackend.UFW, True, False, False, False, ufw_active=True),
            FirewallState(FirewallBackend.NONE, True, False, False, False),
            FirewallState(FirewallBackend.NFTABLES, False, True, False, False),
            FirewallState(FirewallBackend.IPTABLES, False, False, True, False),
            FirewallState(FirewallBackend.NONE, False, True, False, False),
            FirewallState(FirewallBackend.NONE, False, False, True, False),
        ):
            with self.assertRaises(ConflictError) as ctx:
                FirewallManager.plan_rules(
                    state,
                    ssh_ports=[],
                    wg_port=51820,
                    iface="wg0",
                    ext_nic="eth0",
                    enable_firewall=(state.active_backend == FirewallBackend.NONE),
                )
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_plan_rules_validation_errors_ufw_version_gate_and_commands_preview(self) -> None:
        valid_state = FirewallState(FirewallBackend.NFTABLES, False, True, True, True)
        for kwargs in (
            dict(ssh_ports=[22], wg_port=51820, iface="../wg0", ext_nic="eth0"),
            dict(ssh_ports=[22], wg_port=51820, iface="wg0", ext_nic="eth0;bad"),
            dict(ssh_ports=[22], wg_port=0, iface="wg0", ext_nic="eth0"),
            dict(ssh_ports=[22], wg_port=True, iface="wg0", ext_nic="eth0"),
            dict(ssh_ports="22", wg_port=51820, iface="wg0", ext_nic="eth0"),
            dict(ssh_ports=[0], wg_port=51820, iface="wg0", ext_nic="eth0"),
            dict(ssh_ports=[True], wg_port=51820, iface="wg0", ext_nic="eth0"),
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValidationError) as ctx_v:
                    FirewallManager.plan_rules(valid_state, **kwargs)  # type: ignore[arg-type]
                self.assertEqual(ctx_v.exception.exit_code, ExitCode.USAGE_ERROR)

        # UFW version gating (< 0.36 fails with Exit 3; >= 0.36 passes; non-UFW target ignores old UFW)
        with tempfile.TemporaryDirectory() as tmp:
            for ver_str, should_pass in (("ufw 0.35\nCopyright ...", False), ("ufw 0.36\n", True), ("ufw 0.36.2\n", True)):
                runner = MockRunner(
                    which_map={"ufw": "/usr/sbin/ufw"},
                    responses={
                        ("ufw", "status"): CommandResult(("ufw", "status"), 0, "Status: active\n", ""),
                        ("ufw", "--version"): CommandResult(("ufw", "--version"), 0, ver_str, ""),
                    },
                )
                state = detect_firewall_state(_make_system(Path(tmp) / ver_str.split()[1], runner))
                if not should_pass:
                    with self.assertRaises(WgEnvironmentError) as ctx_env:
                        FirewallManager.plan_rules(state, [22], 51820, "wg0", "eth0")
                    self.assertEqual(ctx_env.exception.exit_code, ExitCode.ENV_ERROR)
                    # NONE -> UFW with ufw 0.35 also fails
                    runner.set_response(("ufw", "status"), CommandResult(("ufw", "status"), 0, "Status: inactive\n", ""))
                    state_inactive = detect_firewall_state(_make_system(Path(tmp) / "inactive_old", runner))
                    with self.assertRaises(WgEnvironmentError) as ctx_env2:
                        FirewallManager.plan_rules(state_inactive, [22], 51820, "wg0", "eth0", enable_firewall=True)
                    self.assertEqual(ctx_env2.exception.exit_code, ExitCode.ENV_ERROR)
                    # Non-UFW target (enable_firewall=False) succeeds even with ufw 0.35
                    self.assertFalse(FirewallManager.plan_rules(state_inactive, [22], 51820, "wg0", "eth0", enable_firewall=False).modify_firewall)
                else:
                    plan = FirewallManager.plan_rules(state, [22, 2222], 51820, "wg0", "eth0")
                    self.assertEqual(plan.target_backend, FirewallBackend.UFW)

        # commands_preview checks across backends
        ufw_plan = FirewallManager.plan_rules(
            FirewallState(FirewallBackend.NONE, True, False, False, False, ipv6_kernel_available=True, ufw_version=(0, 36, 2)),
            [22, 2222],
            51820,
            "wg0",
            "eth0",
            enable_firewall=True,
        )
        self.assertEqual(
            ufw_plan.commands_preview,
            [
                "Update /etc/default/ufw (IPV6=yes) if needed",
                "ufw prepend allow 2222/tcp comment wg-setup-ssh",
                "ufw prepend allow 22/tcp comment wg-setup-ssh",
                "ufw allow 51820/udp comment wg-setup-wg0",
                "ufw route allow in on wg0 out on eth0 comment wg-setup-wg0-fwd",
                "ufw --force enable",
            ],
        )

        nft_plan = FirewallManager.plan_rules(
            FirewallState(FirewallBackend.NFTABLES, False, True, False, False, nft_service_enabled=True),
            [22],
            51820,
            "wg0",
            "eth0",
        )
        self.assertIn("nft -j list ruleset", nft_plan.commands_preview)
        self.assertIn("nft -c -f <temp_nftables_conf> && update /etc/nftables.conf", nft_plan.commands_preview)

        ipt_plan = FirewallManager.plan_rules(
            FirewallState(FirewallBackend.NONE, False, False, True, True, ipv6_kernel_available=True),
            [22],
            51820,
            "wg0",
            "eth0",
            ipv6_enabled=True,
            enable_firewall=True,
        )
        self.assertIn("iptables -P INPUT DROP", ipt_plan.commands_preview)
        self.assertIn("ip6tables -P FORWARD DROP", ipt_plan.commands_preview)
        self.assertEqual(ipt_plan.commands_preview[-1], "netfilter-persistent save")
        self.assertTrue(all(line.isascii() for line in ufw_plan.commands_preview + nft_plan.commands_preview + ipt_plan.commands_preview))


class TestUfwApplyAndRollback(unittest.TestCase):
    def test_ufw_none_to_active_snapshots_updates_ipv6_prepends_descending_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner()
            system = _make_system(root, runner, ipv6_available=True)

            # user.rules and default/ufw exist; user6.rules intentionally absent to verify unlink.
            system.paths.ufw_user_rules.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(system.paths.ufw_user_rules.parent, 0o755)
            system.paths.ufw_user_rules.write_text("# orig user rules\n", encoding="utf-8")
            os.chmod(system.paths.ufw_user_rules, 0o640)

            system.paths.ufw_default_conf.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(system.paths.ufw_default_conf.parent, 0o755)
            system.paths.ufw_default_conf.write_text(
                'DEFAULT_INPUT_POLICY="DROP"\nIPV6=no\n',
                encoding="utf-8",
            )
            os.chmod(system.paths.ufw_default_conf, 0o644)

            plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22, 2222],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )
            snap_dir = root / "snap"
            undo = FirewallManager.apply_with_rollback(system, plan, snap_dir)

            self.assertTrue(undo.reversible)
            self.assertEqual(stat.S_IMODE(snap_dir.stat().st_mode), 0o700)
            for item in snap_dir.iterdir():
                self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)

            # Parent directories under /etc must NOT be forced to 0700.
            self.assertEqual(stat.S_IMODE(system.paths.ufw_user_rules.parent.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(system.paths.ufw_default_conf.parent.stat().st_mode), 0o755)

            self.assertIn("IPV6=yes", system.paths.ufw_default_conf.read_text(encoding="utf-8"))
            self.assertEqual(
                [c.args for c in runner.calls],
                [
                    ("ufw", "--version"),
                    ("ufw", "prepend", "allow", "2222/tcp", "comment", "wg-setup-ssh"),
                    ("ufw", "prepend", "allow", "22/tcp", "comment", "wg-setup-ssh"),
                    ("ufw", "allow", "51820/udp", "comment", "wg-setup-wg0"),
                    ("ufw", "route", "allow", "in", "on", "wg0", "out", "on", "eth0", "comment", "wg-setup-wg0-fwd"),
                    ("ufw", "--force", "enable"),
                ],
            )
            for c in runner.calls:
                self.assertEqual(c.env, {"LC_ALL": "C"})

            # Simulate user6.rules created by UFW while enabled, then verify rollback unlinks it.
            system.paths.ufw_user6_rules.write_text("# generated by ufw\n", encoding="utf-8")
            system.paths.ufw_user_rules.write_text("# modified\n", encoding="utf-8")
            runner.calls.clear()

            assert undo.undo_fn is not None
            undo.undo_fn()

            self.assertFalse(system.paths.ufw_user6_rules.exists())
            self.assertEqual(system.paths.ufw_user_rules.read_text(encoding="utf-8"), "# orig user rules\n")
            self.assertEqual(stat.S_IMODE(system.paths.ufw_user_rules.stat().st_mode), 0o640)
            self.assertEqual(
                system.paths.ufw_default_conf.read_text(encoding="utf-8"),
                'DEFAULT_INPUT_POLICY="DROP"\nIPV6=no\n',
            )
            self.assertEqual([c.args for c in runner.calls], [("ufw", "--force", "disable")])

    def test_active_ufw_reloads_when_ipv6_changed_and_skips_ipv6_when_kernel_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner()
            system = _make_system(root / "v6on", runner, ipv6_available=True)
            system.paths.ufw_user_rules.parent.mkdir(parents=True, exist_ok=True)
            system.paths.ufw_user_rules.write_text("# rules\n", encoding="utf-8")
            system.paths.ufw_user6_rules.write_text("# rules6\n", encoding="utf-8")
            system.paths.ufw_default_conf.parent.mkdir(parents=True, exist_ok=True)
            system.paths.ufw_default_conf.write_text("IPV6=no\n", encoding="utf-8")

            plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )
            undo = FirewallManager.apply_with_rollback(system, plan, root / "snap1")
            self.assertEqual(
                [c.args for c in runner.calls],
                [
                    ("ufw", "--version"),
                    ("ufw", "reload"),
                    ("ufw", "prepend", "allow", "22/tcp", "comment", "wg-setup-ssh"),
                    ("ufw", "allow", "51820/udp", "comment", "wg-setup-wg0"),
                    ("ufw", "route", "allow", "in", "on", "wg0", "out", "on", "eth0", "comment", "wg-setup-wg0-fwd"),
                ],
            )
            runner.calls.clear()
            assert undo.undo_fn is not None
            undo.undo_fn()
            self.assertEqual(system.paths.ufw_default_conf.read_text(encoding="utf-8"), "IPV6=no\n")
            self.assertEqual([c.args for c in runner.calls], [("ufw", "reload")])

            # Kernel IPv6 disabled -> /etc/default/ufw untouched, no pre-rule reload.
            runner2 = MockRunner()
            sys_no_v6 = _make_system(root / "v6off", runner2, ipv6_available=False)
            sys_no_v6.paths.ufw_default_conf.parent.mkdir(parents=True, exist_ok=True)
            sys_no_v6.paths.ufw_default_conf.write_text("IPV6=no\n", encoding="utf-8")
            FirewallManager.apply_with_rollback(sys_no_v6, plan, root / "snap2")
            self.assertEqual(sys_no_v6.paths.ufw_default_conf.read_text(encoding="utf-8"), "IPV6=no\n")
            self.assertNotIn(("ufw", "reload"), [c.args for c in runner2.calls])

    def test_apply_ufw_rejects_old_ufw_version_before_mutation_and_allows_036(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_old = MockRunner(
                responses={
                    ("ufw", "--version"): CommandResult(("ufw", "--version"), 0, "ufw 0.35\n", ""),
                }
            )
            system_old = _make_system(root / "old", runner_old, ipv6_available=True)
            system_old.paths.ufw_default_conf.parent.mkdir(parents=True, exist_ok=True)
            system_old.paths.ufw_default_conf.write_text("IPV6=no\n", encoding="utf-8")

            plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )
            registered: list[UndoAction] = []
            with self.assertRaises(WgEnvironmentError) as ctx_old:
                FirewallManager.apply_with_rollback(
                    system_old,
                    plan,
                    root / "snap_old",
                    register_undo=registered.append,
                )
            self.assertEqual(ctx_old.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertEqual(registered, [])
            self.assertEqual(system_old.paths.ufw_default_conf.read_text(encoding="utf-8"), "IPV6=no\n")
            self.assertEqual([c.args for c in runner_old.calls], [("ufw", "--version")])

            # ufw 0.36 passes cleanly
            runner_36 = MockRunner(
                responses={
                    ("ufw", "--version"): CommandResult(("ufw", "--version"), 0, "ufw 0.36\n", ""),
                }
            )
            system_36 = _make_system(root / "v36", runner_36, ipv6_available=False)
            undo_36 = FirewallManager.apply_with_rollback(system_36, plan, root / "snap_36")
            self.assertTrue(undo_36.reversible)
            self.assertIn(("ufw", "prepend", "allow", "22/tcp", "comment", "wg-setup-ssh"), [c.args for c in runner_36.calls])


class TestNftablesApplyAndRollback(unittest.TestCase):
    def test_nftables_none_to_active_creates_conf_validates_and_rollback_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checked_files: list[tuple[str, str]] = []

            def _handle_nft_check(args: tuple[str, ...], **kwargs: object) -> CommandResult:
                del kwargs
                conf_path = Path(args[3])
                checked_files.append((str(conf_path), conf_path.read_text(encoding="utf-8")))
                self.assertEqual(stat.S_IMODE(conf_path.stat().st_mode), 0o600)
                return CommandResult(args, 0, "", "")

            runner = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult(
                        ("nft", "list", "ruleset"),
                        0,
                        "table ip old_nat {\n  chain post {\n  }\n}\n",
                        "",
                    ),
                }
            )
            # Intercept any ('nft', '-c', '-f', ...) call via sticky/callable wrapper:
            orig_run = runner.run

            def _wrapped_run(args: Sequence[str], **kwargs: object) -> CommandResult:
                if len(args) == 4 and tuple(args[:3]) == ("nft", "-c", "-f"):
                    runner.calls.append(
                        RecordedCall(
                            tuple(args),
                            kwargs.get("input_text"),  # type: ignore[arg-type]
                            bool(kwargs.get("check", True)),
                            dict(kwargs["env"]) if kwargs.get("env") else None,  # type: ignore[arg-type]
                            bool(kwargs.get("redact_input", False)),
                        )
                    )
                    return _handle_nft_check(tuple(args))
                return orig_run(args, **kwargs)  # type: ignore[arg-type]

            runner.run = _wrapped_run  # type: ignore[method-assign]
            system = _make_system(root, runner)
            # Ensure /etc/nftables.conf does NOT exist originally -> rollback must unlink it.
            self.assertFalse(system.paths.nftables_conf.exists())

            plan = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22, 2222],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )
            undo = FirewallManager.apply_with_rollback(system, plan, root / "snap")

            self.assertEqual(len(checked_files), 1)
            temp_check_path, validated_text = checked_files[0]
            self.assertFalse(Path(temp_check_path).exists())  # unlinked by temp_secure_file
            self.assertTrue(validated_text.startswith("#!/usr/sbin/nft -f\nflush ruleset\n\n"))
            self.assertIn("table inet wg_setup_filter", validated_text)
            self.assertIn("type filter hook input priority filter; policy drop;", validated_text)
            self.assertIn("tcp dport { 22, 2222 } accept", validated_text)
            self.assertIn("udp dport 51820 accept", validated_text)
            self.assertIn('iifname "lo" accept', validated_text)
            self.assertIn("ct state established,related accept", validated_text)
            self.assertIn("ip protocol icmp accept", validated_text)
            self.assertIn("meta l4proto ipv6-icmp accept", validated_text)
            self.assertIn("type filter hook forward priority filter; policy drop;", validated_text)
            self.assertIn('iifname "wg0" oifname "eth0" accept', validated_text)
            self.assertIn("type filter hook output priority filter; policy accept;", validated_text)
            self.assertLess(
                validated_text.index("tcp dport { 22, 2222 } accept"),
                validated_text.index("udp dport 51820 accept"),
            )

            self.assertEqual(system.paths.nftables_conf.read_text(encoding="utf-8"), validated_text)
            self.assertEqual(
                runner.calls[-1].args,
                ("systemctl", "enable", "--now", "nftables"),
            )

            # Verify exact rollback hook order:
            # 1) systemctl disable --now nftables
            # 2) unlink /etc/nftables.conf (checked via side effect)
            # 3) nft -f - with flush ruleset + runtime snapshot
            runner.calls.clear()
            events: list[str] = []
            orig_run2 = runner.run

            def _track_rb(args: Sequence[str], **kwargs: object) -> CommandResult:
                if tuple(args) == ("systemctl", "disable", "--now", "nftables"):
                    events.append("disable")
                    self.assertTrue(system.paths.nftables_conf.exists())
                elif tuple(args) == ("nft", "-f", "-"):
                    events.append("nft-restore")
                    self.assertFalse(system.paths.nftables_conf.exists())
                return orig_run2(args, **kwargs)  # type: ignore[arg-type]

            runner.run = _track_rb  # type: ignore[method-assign]
            assert undo.undo_fn is not None
            undo.undo_fn()

            self.assertEqual(events, ["disable", "nft-restore"])
            self.assertFalse(system.paths.nftables_conf.exists())
            restore_call = [c for c in runner.calls if c.args == ("nft", "-f", "-")][0]
            self.assertEqual(
                restore_call.input_text,
                "flush ruleset\ntable ip old_nat {\n  chain post {\n  }\n}\n",
            )

    def test_active_nftables_multi_table_reverse_insert_and_service_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ruleset_json = json.dumps(
                {
                    "nftables": [
                        {"metainfo": {"version": "1.0.6", "json_schema_version": 1}},
                        {
                            "chain": {
                                "family": "inet",
                                "table": "filter",
                                "name": "in_inet",
                                "type": "filter",
                                "hook": "input",
                                "prio": 0,
                                "policy": "drop",
                            }
                        },
                        {
                            "chain": {
                                "family": "ip6",
                                "table": "v6tbl",
                                "name": "in6",
                                "type": "filter",
                                "hook": "input",
                                "prio": 0,
                                "policy": "drop",
                            }
                        },
                        {
                            "chain": {
                                "family": "arp",
                                "table": "arp_tbl",
                                "name": "arp_in",
                                "type": "filter",
                                "hook": "input",
                            }
                        },
                        {
                            "chain": {
                                "family": "ip",
                                "table": "v4tbl",
                                "name": "fwd4",
                                "type": "filter",
                                "hook": "forward",
                                "prio": 0,
                                "policy": "drop",
                            }
                        },
                    ]
                }
            )
            runner = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult(
                        ("nft", "list", "ruleset"),
                        0,
                        "table inet filter {\n  chain in_inet {\n  }\n}\n",
                        "",
                    ),
                    ("nft", "-j", "list", "ruleset"): CommandResult(
                        ("nft", "-j", "list", "ruleset"),
                        0,
                        ruleset_json,
                        "",
                    ),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult(
                        ("systemctl", "is-enabled", "--quiet", "nftables"),
                        0,
                        "enabled\n",
                        "",
                    ),
                }
            )
            system = _make_system(root, runner)
            system.paths.nftables_conf.parent.mkdir(parents=True, exist_ok=True)
            system.paths.nftables_conf.write_text("# old conf\n", encoding="utf-8")

            plan = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22, 2222],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            stderr_buf = io.StringIO()
            undo = FirewallManager.apply_with_rollback(system, plan, root / "snap", stderr=stderr_buf)

            cmds = [c.args for c in runner.calls]
            # Verify reverse insertion order per chain (UDP before TCP SSH, iif/oif before ct state)
            # and arp family excluded.
            self.assertFalse(any("arp" in c for c in cmds))
            inet_in_idx_udp = cmds.index(
                ("nft", "insert", "rule", "inet", "filter", "in_inet", "udp", "dport", "51820", "accept")
            )
            inet_in_idx_ssh = cmds.index(
                ("nft", "insert", "rule", "inet", "filter", "in_inet", "tcp", "dport", "{ 22, 2222 }", "accept")
            )
            self.assertLess(inet_in_idx_udp, inet_in_idx_ssh)

            ip6_in_idx_udp = cmds.index(
                ("nft", "insert", "rule", "ip6", "v6tbl", "in6", "udp", "dport", "51820", "accept")
            )
            ip6_in_idx_ssh = cmds.index(
                ("nft", "insert", "rule", "ip6", "v6tbl", "in6", "tcp", "dport", "{ 22, 2222 }", "accept")
            )
            self.assertLess(ip6_in_idx_udp, ip6_in_idx_ssh)

            fwd_idx_iif = cmds.index(
                ("nft", "insert", "rule", "ip", "v4tbl", "fwd4", "iifname", '"wg0"', "oifname", '"eth0"', "accept")
            )
            fwd_idx_est = cmds.index(
                ("nft", "insert", "rule", "ip", "v4tbl", "fwd4", "ct", "state", "established,related", "accept")
            )
            self.assertLess(fwd_idx_iif, fwd_idx_est)

            # Enabled nftables.service validated with nft -c -f and updated /etc/nftables.conf.
            self.assertTrue(any(c[:3] == ("nft", "-c", "-f") for c in cmds))
            self.assertIn("flush ruleset", system.paths.nftables_conf.read_text(encoding="utf-8"))
            self.assertEqual(stderr_buf.getvalue(), "")

            # Rollback must NOT disable nftables service when starting from active, and restores conf.
            runner.calls.clear()
            assert undo.undo_fn is not None
            undo.undo_fn()
            rb_cmds = [c.args for c in runner.calls]
            self.assertNotIn(("systemctl", "disable", "--now", "nftables"), rb_cmds)
            self.assertEqual(system.paths.nftables_conf.read_text(encoding="utf-8"), "# old conf\n")

    def test_active_nftables_zero_chains_adds_policy_accept_auxiliary_and_warns_if_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ruleset_json = json.dumps(
                {
                    "nftables": [
                        {
                            "chain": {
                                "family": "ip",
                                "table": "nat",
                                "name": "postrouting",
                                "type": "nat",
                                "hook": "postrouting",
                            }
                        }
                    ]
                }
            )
            runner = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table ip nat {}\n", ""),
                    ("nft", "-j", "list", "ruleset"): CommandResult((), 0, ruleset_json, ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 1, "disabled\n", ""),
                }
            )
            system = _make_system(root, runner)
            plan = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            stderr_buf = io.StringIO()
            undo = FirewallManager.apply_with_rollback(system, plan, root / "snap", stderr=stderr_buf)

            cmds = [c.args for c in runner.calls]
            self.assertIn(("nft", "add", "table", "inet", "wg_setup_filter"), cmds)
            self.assertIn(
                (
                    "nft",
                    "add",
                    "chain",
                    "inet",
                    "wg_setup_filter",
                    "input",
                    "{ type filter hook input priority filter; policy accept; }",
                ),
                cmds,
            )
            self.assertIn(
                (
                    "nft",
                    "add",
                    "chain",
                    "inet",
                    "wg_setup_filter",
                    "forward",
                    "{ type filter hook forward priority filter; policy accept; }",
                ),
                cmds,
            )
            self.assertIn("[WARN]", stderr_buf.getvalue())
            self.assertFalse(system.paths.nftables_conf.exists())

            runner.calls.clear()
            assert undo.undo_fn is not None
            undo.undo_fn()
            rb_cmds = [c.args for c in runner.calls]
            self.assertNotIn(("systemctl", "disable", "--now", "nftables"), rb_cmds)
            self.assertEqual(
                [(c.args, c.input_text) for c in runner.calls],
                [(("nft", "-f", "-"), "flush ruleset\ntable ip nat {}\n")],
            )
            self.assertFalse(system.paths.nftables_conf.exists())

    def test_nftables_preexisting_conf_restore_and_invalid_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "", ""),
                }
            )
            system = _make_system(root / "preexisting", runner)
            system.paths.nftables_conf.parent.mkdir(parents=True, exist_ok=True)
            system.paths.nftables_conf.write_text("# preexisting nft conf\n", encoding="utf-8")
            os.chmod(system.paths.nftables_conf, 0o640)

            plan_none = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            undo = FirewallManager.apply_with_rollback(system, plan_none, root / "snap_pre")
            self.assertIn("table inet wg_setup_filter", system.paths.nftables_conf.read_text(encoding="utf-8"))
            assert undo.undo_fn is not None
            undo.undo_fn()
            self.assertEqual(system.paths.nftables_conf.read_text(encoding="utf-8"), "# preexisting nft conf\n")
            self.assertEqual(stat.S_IMODE(system.paths.nftables_conf.stat().st_mode), 0o640)

            # Invalid JSON or invalid JSON schema from nft -j list ruleset raises ExecutionError
            for bad_json in ("not-json", "{}"):
                runner_bad = MockRunner(
                    responses={
                        ("nft", "list", "ruleset"): CommandResult((), 0, "table inet f {}\n", ""),
                        ("nft", "-j", "list", "ruleset"): CommandResult((), 0, bad_json, ""),
                    }
                )
                sys_bad = _make_system(root / f"bad_{hash(bad_json)}", runner_bad)
                plan_active = FirewallPlan(
                    target_backend=FirewallBackend.NFTABLES,
                    enabling_from_inactive=False,
                    modify_firewall=True,
                    ssh_ports=[22],
                    wg_port=51820,
                    iface="wg0",
                    ext_nic="eth0",
                    ipv6_enabled=False,
                )
                with self.assertRaises(ExecutionError) as ctx_json:
                    FirewallManager.apply_with_rollback(sys_bad, plan_active, root / f"snap_bad_{hash(bad_json)}")
                self.assertEqual(ctx_json.exception.exit_code, ExitCode.RUNTIME_ERROR)

    def test_nftables_mid_apply_failures_register_undo_and_rollback_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan_none = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            plan_active = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )

            # (a) NONE -> NFTABLES failure on nft -c -f skips systemctl disable --now nftables.
            runner_a = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table ip old {}\n", ""),
                }
            )
            orig_a = runner_a.run

            def _run_a(args: Sequence[str], **kwargs: object) -> CommandResult:
                if len(args) == 4 and tuple(args[:3]) == ("nft", "-c", "-f"):
                    runner_a.calls.append(
                        RecordedCall(
                            tuple(args),
                            kwargs.get("input_text"),  # type: ignore[arg-type]
                            bool(kwargs.get("check", True)),
                            dict(kwargs["env"]) if kwargs.get("env") else None,  # type: ignore[arg-type]
                            bool(kwargs.get("redact_input", False)),
                        )
                    )
                    raise ExecutionError("nft check failed")
                return orig_a(args, **kwargs)  # type: ignore[arg-type]

            runner_a.run = _run_a  # type: ignore[method-assign]
            sys_a = _make_system(root / "case_a", runner_a)
            with self.assertRaises(ExecutionError) as ctx_a:
                FirewallManager.apply_with_rollback(sys_a, plan_none, root / "snap_a")
            self.assertEqual(ctx_a.exception.exit_code, ExitCode.RUNTIME_ERROR)
            cmds_a = [c.args for c in runner_a.calls]
            self.assertNotIn(("systemctl", "disable", "--now", "nftables"), cmds_a)
            self.assertIn(("nft", "-f", "-"), cmds_a)
            self.assertFalse(sys_a.paths.nftables_conf.exists())

            # (b) NONE -> NFTABLES failure on systemctl enable --now nftables runs
            #     disable --now -> unlink conf -> nft -f - in exact order.
            runner_b = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table ip old {}\n", ""),
                }
            )
            sys_b = _make_system(root / "case_b", runner_b)
            events_b: list[str] = []
            orig_b = runner_b.run

            def _run_b(args: Sequence[str], **kwargs: object) -> CommandResult:
                t_args = tuple(args)
                if t_args == ("systemctl", "enable", "--now", "nftables"):
                    events_b.append("enable_fail")
                    runner_b.calls.append(
                        RecordedCall(t_args, None, bool(kwargs.get("check", True)), dict(kwargs["env"]) if kwargs.get("env") else None, False)  # type: ignore[arg-type]
                    )
                    raise ExecutionError("enable failed")
                if t_args == ("systemctl", "disable", "--now", "nftables"):
                    events_b.append("disable")
                    self.assertTrue(sys_b.paths.nftables_conf.exists())
                elif t_args == ("nft", "-f", "-"):
                    events_b.append("nft_restore")
                    self.assertFalse(sys_b.paths.nftables_conf.exists())
                return orig_b(args, **kwargs)  # type: ignore[arg-type]

            runner_b.run = _run_b  # type: ignore[method-assign]
            with self.assertRaises(ExecutionError) as ctx_b:
                FirewallManager.apply_with_rollback(sys_b, plan_none, root / "snap_b")
            self.assertEqual(ctx_b.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertEqual(events_b, ["enable_fail", "disable", "nft_restore"])
            self.assertFalse(sys_b.paths.nftables_conf.exists())

            # (c1) Active NFTABLES mid-apply failure on nft insert rolls back runtime + conf without disable --now.
            ruleset_one_in = json.dumps(
                {
                    "nftables": [
                        {
                            "chain": {
                                "family": "inet",
                                "table": "f",
                                "name": "in",
                                "type": "filter",
                                "hook": "input",
                            }
                        }
                    ]
                }
            )
            runner_c1 = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table inet f {}\n", ""),
                    ("nft", "-j", "list", "ruleset"): CommandResult((), 0, ruleset_one_in, ""),
                    (
                        "nft",
                        "insert",
                        "rule",
                        "inet",
                        "f",
                        "in",
                        "tcp",
                        "dport",
                        "{ 22 }",
                        "accept",
                    ): ExecutionError("insert tcp failed"),
                }
            )
            sys_c1 = _make_system(root / "case_c1", runner_c1)
            sys_c1.paths.nftables_conf.parent.mkdir(parents=True, exist_ok=True)
            sys_c1.paths.nftables_conf.write_text("# old conf\n", encoding="utf-8")
            with self.assertRaises(ExecutionError) as ctx_c1:
                FirewallManager.apply_with_rollback(sys_c1, plan_active, root / "snap_c1")
            self.assertEqual(ctx_c1.exception.exit_code, ExitCode.RUNTIME_ERROR)
            cmds_c1 = [c.args for c in runner_c1.calls]
            self.assertNotIn(("systemctl", "disable", "--now", "nftables"), cmds_c1)
            self.assertIn(("nft", "-f", "-"), cmds_c1)
            self.assertEqual(sys_c1.paths.nftables_conf.read_text(encoding="utf-8"), "# old conf\n")

            # (c2) Active NFTABLES mid-apply failure on nft -c -f during service persistence + register_undo timing.
            runner_c2 = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table inet f {}\n", ""),
                    ("nft", "-j", "list", "ruleset"): CommandResult((), 0, ruleset_one_in, ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 0, "enabled\n", ""),
                }
            )
            orig_c2 = runner_c2.run
            events_c2: list[str] = []

            def _run_c2(args: Sequence[str], **kwargs: object) -> CommandResult:
                t_args = tuple(args)
                if len(t_args) == 4 and t_args[:3] == ("nft", "-c", "-f"):
                    events_c2.append("fail_nft_check")
                    runner_c2.calls.append(
                        RecordedCall(t_args, None, bool(kwargs.get("check", True)), dict(kwargs["env"]) if kwargs.get("env") else None, False)  # type: ignore[arg-type]
                    )
                    raise ExecutionError("persist check failed")
                events_c2.append(f"cmd:{' '.join(t_args)}")
                return orig_c2(args, **kwargs)  # type: ignore[arg-type]

            runner_c2.run = _run_c2  # type: ignore[method-assign]
            sys_c2 = _make_system(root / "case_c2", runner_c2)
            sys_c2.paths.nftables_conf.parent.mkdir(parents=True, exist_ok=True)
            sys_c2.paths.nftables_conf.write_text("# old conf\n", encoding="utf-8")
            reg_c2: list[UndoAction] = []

            def _register_c2(action: UndoAction) -> None:
                events_c2.append("register_undo")
                reg_c2.append(action)

            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(
                    sys_c2,
                    plan_active,
                    root / "snap_c2",
                    register_undo=_register_c2,
                )
            self.assertEqual(len(reg_c2), 1)
            reg_idx = events_c2.index("register_undo")
            self.assertEqual(events_c2[:reg_idx], ["cmd:nft list ruleset"])
            self.assertNotIn("cmd:nft -f -", events_c2)
            assert reg_c2[0].undo_fn is not None
            reg_c2[0].undo_fn()
            self.assertIn("cmd:nft -f -", events_c2)
            self.assertNotIn("cmd:systemctl disable --now nftables", events_c2)
            self.assertEqual(sys_c2.paths.nftables_conf.read_text(encoding="utf-8"), "# old conf\n")

            # (d1) Rollback failure on disable --now still unlinks conf & runs nft -f - -> Exit 6.
            runner_d1 = MockRunner(
                responses={("nft", "list", "ruleset"): CommandResult((), 0, "table ip old {}\n", "")}
            )
            sys_d1 = _make_system(root / "case_d1", runner_d1)
            undo_d1 = FirewallManager.apply_with_rollback(sys_d1, plan_none, root / "snap_d1")
            self.assertTrue(sys_d1.paths.nftables_conf.exists())
            runner_d1.calls.clear()
            runner_d1.set_response(
                ("systemctl", "disable", "--now", "nftables"),
                CommandResult(("systemctl", "disable", "--now", "nftables"), 1, "", "disable failed"),
            )
            with self.assertRaises(ExecutionError) as ctx_d1:
                assert undo_d1.undo_fn is not None
                undo_d1.undo_fn()
            self.assertEqual(ctx_d1.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertFalse(sys_d1.paths.nftables_conf.exists())
            self.assertIn(("nft", "-f", "-"), [c.args for c in runner_d1.calls])

            # (d2) Rollback failure on nft -f - -> Exit 6.
            runner_d2 = MockRunner(
                responses={("nft", "list", "ruleset"): CommandResult((), 0, "table ip old {}\n", "")}
            )
            sys_d2 = _make_system(root / "case_d2", runner_d2)
            undo_d2 = FirewallManager.apply_with_rollback(sys_d2, plan_none, root / "snap_d2")
            runner_d2.set_response(
                ("nft", "-f", "-"),
                CommandResult(("nft", "-f", "-"), 1, "", "restore failed"),
            )
            with self.assertRaises(ExecutionError) as ctx_d2:
                assert undo_d2.undo_fn is not None
                undo_d2.undo_fn()
            self.assertEqual(ctx_d2.exception.exit_code, ExitCode.ROLLBACK_FAILED)

            # (d3) Self-rollback double failure preserves snap_root with Exit 6.
            runner_d3 = MockRunner(
                responses={
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table ip old {}\n", ""),
                    ("systemctl", "enable", "--now", "nftables"): ExecutionError("enable boom"),
                    ("nft", "-f", "-"): CommandResult(("nft", "-f", "-"), 1, "", "restore boom"),
                }
            )
            sys_d3 = _make_system(root / "case_d3", runner_d3)
            snap_d3 = root / "snap_d3"
            with self.assertRaises(ExecutionError) as ctx_d3:
                FirewallManager.apply_with_rollback(sys_d3, plan_none, snap_d3, register_undo=None)
            self.assertEqual(ctx_d3.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIn(str(snap_d3), str(ctx_d3.exception))


class TestIptablesApplyAndRollback(unittest.TestCase):
    def test_iptables_none_to_active_dual_stack_order_policies_last_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner(
                which_map={
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                    "netfilter-persistent": "/usr/sbin/netfilter-persistent",
                },
                responses={
                    ("iptables-save",): CommandResult(("iptables-save",), 0, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult(("ip6tables-save",), 0, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", ""),
                },
            )
            system = _make_system(root, runner, ipv6_available=True)
            plan = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22, 2222],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )
            undo = FirewallManager.apply_with_rollback(system, plan, root / "snap")
            cmds = [c.args for c in runner.calls]

            for binary, icmp_proto in (("iptables", "icmp"), ("ip6tables", "ipv6-icmp")):
                base_idx = cmds.index((binary, "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"))
                est_idx = cmds.index((binary, "-A", "INPUT", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"))
                icmp_idx = cmds.index((binary, "-A", "INPUT", "-p", icmp_proto, "-j", "ACCEPT"))
                wg_idx = cmds.index((binary, "-I", "INPUT", "1", "-p", "udp", "--dport", "51820", "-j", "ACCEPT"))
                ssh_2222_idx = cmds.index((binary, "-I", "INPUT", "1", "-p", "tcp", "--dport", "2222", "-j", "ACCEPT"))
                ssh_22_idx = cmds.index((binary, "-I", "INPUT", "1", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"))
                fwd1_idx = cmds.index((binary, "-I", "FORWARD", "1", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"))
                fwd2_idx = cmds.index(
                    (binary, "-I", "FORWARD", "1", "-i", "eth0", "-o", "wg0", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
                )
                drop_in_idx = cmds.index((binary, "-P", "INPUT", "DROP"))
                drop_fwd_idx = cmds.index((binary, "-P", "FORWARD", "DROP"))

                self.assertLess(base_idx, est_idx)
                self.assertLess(est_idx, icmp_idx)
                self.assertLess(icmp_idx, wg_idx)
                self.assertLess(wg_idx, ssh_2222_idx)
                self.assertLess(ssh_2222_idx, ssh_22_idx)
                self.assertLess(ssh_22_idx, fwd1_idx)
                self.assertLess(fwd1_idx, fwd2_idx)
                self.assertLess(fwd2_idx, drop_in_idx)
                self.assertLess(drop_in_idx, drop_fwd_idx)

            self.assertEqual(cmds[-1], ("netfilter-persistent", "save"))

            runner.calls.clear()
            assert undo.undo_fn is not None
            undo.undo_fn()
            self.assertEqual(
                [(c.args, c.input_text) for c in runner.calls],
                [
                    (("iptables-restore",), "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"),
                    (("ip6tables-restore",), "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"),
                    (("netfilter-persistent", "save"), None),
                ],
            )

    def test_active_iptables_uses_index_1_and_warns_without_netfilter_persistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables"},
                responses={
                    ("iptables-save",): CommandResult(("iptables-save",), 0, "*filter\nCOMMIT\n", ""),
                },
            )
            system = _make_system(root, runner, ipv6_available=False)
            plan = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22, 2222],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            stderr_buf = io.StringIO()
            undo = FirewallManager.apply_with_rollback(system, plan, root / "snap", stderr=stderr_buf)
            cmds = [c.args for c in runner.calls]
            self.assertEqual(
                cmds,
                [
                    ("iptables-save",),
                    ("iptables", "-I", "INPUT", "1", "-p", "udp", "--dport", "51820", "-j", "ACCEPT"),
                    ("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "2222", "-j", "ACCEPT"),
                    ("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"),
                    ("iptables", "-I", "FORWARD", "1", "-i", "wg0", "-o", "eth0", "-j", "ACCEPT"),
                    (
                        "iptables",
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        "eth0",
                        "-o",
                        "wg0",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "RELATED,ESTABLISHED",
                        "-j",
                        "ACCEPT",
                    ),
                ],
            )
            self.assertIn("[WARN]", stderr_buf.getvalue())

            runner.calls.clear()
            assert undo.undo_fn is not None
            undo.undo_fn()
            self.assertEqual(
                [(c.args, c.input_text) for c in runner.calls],
                [(("iptables-restore",), "*filter\nCOMMIT\n")],
            )

    def test_netfilter_persistent_failures_and_empty_iptables_save_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case 1: netfilter-persistent save fails (rc=1) in _mutate -> [WARN], no abort, and rollback skips save
            runner1 = MockRunner(
                which_map={
                    "iptables": "/usr/sbin/iptables",
                    "netfilter-persistent": "/usr/sbin/netfilter-persistent",
                },
                responses={
                    ("iptables-save",): CommandResult(("iptables-save",), 0, "", ""),
                    ("netfilter-persistent", "save"): CommandResult(
                        ("netfilter-persistent", "save"), 1, "", "save error"
                    ),
                },
            )
            system1 = _make_system(root / "c1", runner1, ipv6_available=False)
            plan1 = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            err1 = io.StringIO()
            undo1 = FirewallManager.apply_with_rollback(system1, plan1, root / "snap1", stderr=err1)
            self.assertIn("[WARN]", err1.getvalue())
            self.assertTrue(err1.getvalue().isascii())

            runner1.calls.clear()
            assert undo1.undo_fn is not None
            undo1.undo_fn()
            # Empty iptables-save triggered default_empty_filter fallback; rollback skipped netfilter-persistent save
            self.assertEqual(
                [(c.args, c.input_text) for c in runner1.calls],
                [
                    (
                        ("iptables-restore",),
                        "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n",
                    )
                ],
            )

            # Case 2: netfilter-persistent save succeeds in _mutate, then fails in _rollback -> live tables restore without Exit 6
            runner2 = MockRunner(
                which_map={
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                    "netfilter-persistent": "/usr/sbin/netfilter-persistent",
                },
                responses={
                    ("iptables-save",): CommandResult(("iptables-save",), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult(("ip6tables-save",), 0, "   \n", ""),
                },
            )
            runner2.queue_responses(
                ("netfilter-persistent", "save"),
                [
                    CommandResult(("netfilter-persistent", "save"), 0, "", ""),
                    CommandResult(("netfilter-persistent", "save"), 1, "", "rollback save failed"),
                ],
            )
            system2 = _make_system(root / "c2", runner2, ipv6_available=True)
            plan2 = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )
            err2 = io.StringIO()
            undo2 = FirewallManager.apply_with_rollback(system2, plan2, root / "snap2", stderr=err2)
            runner2.calls.clear()
            assert undo2.undo_fn is not None
            undo2.undo_fn()
            self.assertEqual(
                [(c.args, c.input_text) for c in runner2.calls],
                [
                    (("iptables-restore",), "*filter\nCOMMIT\n"),
                    (
                        ("ip6tables-restore",),
                        "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n",
                    ),
                    (("netfilter-persistent", "save"), None),
                ],
            )
            self.assertIn("[WARN]", err2.getvalue())

    def test_iptables_mid_apply_failure_register_undo_and_exit_6_rollback_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan_dual = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )

            # (a) Mid-apply failure on ip6tables -I INPUT 1 runs both iptables-restore and ip6tables-restore.
            runner_a = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"},
                responses={
                    ("iptables-save",): CommandResult((), 0, "*filter\n:INPUT DROP [0:0]\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult((), 0, "*filter\n:INPUT DROP [0:0]\nCOMMIT\n", ""),
                    ("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"): ExecutionError(
                        "ip6tables insert failed"
                    ),
                },
            )
            sys_a = _make_system(root / "case_a", runner_a, ipv6_available=True)
            with self.assertRaises(ExecutionError) as ctx_a:
                FirewallManager.apply_with_rollback(sys_a, plan_dual, root / "snap_a")
            self.assertEqual(ctx_a.exception.exit_code, ExitCode.RUNTIME_ERROR)
            restore_calls = [
                (c.args, c.input_text)
                for c in runner_a.calls
                if c.args in (("iptables-restore",), ("ip6tables-restore",))
            ]
            self.assertEqual(
                restore_calls,
                [
                    (("iptables-restore",), "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"),
                    (("ip6tables-restore",), "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"),
                ],
            )

            # (b) register_undo fires after snapshot saves and strictly before first mutating iptables call.
            runner_b = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"},
                responses={
                    ("iptables-save",): CommandResult((), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult((), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"): ExecutionError(
                        "ip6tables mid fail"
                    ),
                },
            )
            events_b: list[str] = []
            orig_b = runner_b.run

            def _run_b(args: Sequence[str], **kwargs: object) -> CommandResult:
                events_b.append(f"cmd:{' '.join(args)}")
                return orig_b(args, **kwargs)  # type: ignore[arg-type]

            runner_b.run = _run_b  # type: ignore[method-assign]
            sys_b = _make_system(root / "case_b", runner_b, ipv6_available=True)
            reg_b: list[UndoAction] = []

            def _register_b(action: UndoAction) -> None:
                events_b.append("register_undo")
                reg_b.append(action)

            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(
                    sys_b,
                    plan_dual,
                    root / "snap_b",
                    register_undo=_register_b,
                )
            self.assertEqual(len(reg_b), 1)
            reg_idx = events_b.index("register_undo")
            self.assertEqual(events_b[:reg_idx], ["cmd:iptables-save", "cmd:ip6tables-save"])
            self.assertNotIn("cmd:iptables-restore", events_b)
            self.assertNotIn("cmd:ip6tables-restore", events_b)
            assert reg_b[0].undo_fn is not None
            reg_b[0].undo_fn()
            self.assertIn("cmd:iptables-restore", events_b)
            self.assertIn("cmd:ip6tables-restore", events_b)

            # (c) Exit 6 rollback failure: iptables-restore fails -> ip6tables-restore & netfilter-persistent save still run.
            runner_c = MockRunner(
                which_map={
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                    "netfilter-persistent": "/usr/sbin/netfilter-persistent",
                },
                responses={
                    ("iptables-save",): CommandResult((), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult((), 0, "*filter\nCOMMIT\n", ""),
                },
            )
            sys_c = _make_system(root / "case_c", runner_c, ipv6_available=True)
            undo_c = FirewallManager.apply_with_rollback(sys_c, plan_dual, root / "snap_c")
            runner_c.calls.clear()
            runner_c.set_response(
                ("iptables-restore",),
                CommandResult(("iptables-restore",), 1, "", "v4 restore failed"),
            )
            with self.assertRaises(ExecutionError) as ctx_c:
                assert undo_c.undo_fn is not None
                undo_c.undo_fn()
            self.assertEqual(ctx_c.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            rb_cmds_c = [c.args for c in runner_c.calls]
            self.assertIn(("ip6tables-restore",), rb_cmds_c)
            self.assertIn(("netfilter-persistent", "save"), rb_cmds_c)

            # (d) Self-rollback double failure preserves snap_root with Exit 6.
            runner_d = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"},
                responses={
                    ("iptables-save",): CommandResult((), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult((), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"): ExecutionError(
                        "mid fail"
                    ),
                    ("iptables-restore",): CommandResult(("iptables-restore",), 1, "", "restore fail"),
                },
            )
            sys_d = _make_system(root / "case_d", runner_d, ipv6_available=True)
            snap_d = root / "snap_d"
            with self.assertRaises(ExecutionError) as ctx_d:
                FirewallManager.apply_with_rollback(sys_d, plan_dual, snap_d, register_undo=None)
            self.assertEqual(ctx_d.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIn(str(snap_d), str(ctx_d.exception))


class TestSafetyBoundariesAndPartialRollback(unittest.TestCase):
    def test_noop_and_defensive_empty_ssh_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner()
            system = _make_system(root, runner)
            registered: list[UndoAction] = []

            noop_plan = FirewallPlan(
                target_backend=FirewallBackend.NONE,
                enabling_from_inactive=False,
                modify_firewall=False,
                ssh_ports=[],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            undo = FirewallManager.apply_with_rollback(
                system,
                noop_plan,
                root / "snap_unused",
                register_undo=registered.append,
            )
            self.assertFalse(undo.reversible)
            self.assertEqual(registered, [])
            self.assertFalse((root / "snap_unused").exists())

            bad_plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            with self.assertRaises(ConflictError) as ctx:
                FirewallManager.apply_with_rollback(system, bad_plan, root / "snap_bad")
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_standalone_self_rollback_on_mid_failure_and_rollback_failed_exit_6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner(
                responses={
                    ("ufw", "--force", "enable"): ExecutionError("ufw enable failed"),
                }
            )
            system = _make_system(root, runner, ipv6_available=True)
            system.paths.ufw_default_conf.parent.mkdir(parents=True, exist_ok=True)
            system.paths.ufw_default_conf.write_text("IPV6=no\n", encoding="utf-8")

            plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
            )

            # Case 1: register_undo=None self-rolls back and re-raises ExecutionError.
            with self.assertRaises(ExecutionError) as ctx1:
                FirewallManager.apply_with_rollback(system, plan, root / "snap1")
            self.assertEqual(ctx1.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertEqual(system.paths.ufw_default_conf.read_text(encoding="utf-8"), "IPV6=no\n")
            self.assertIn(("ufw", "--force", "disable"), [c.args for c in runner.calls])

            # Case 2: self-rollback ALSO fails -> ExitCode.ROLLBACK_FAILED (6).
            runner.set_response(("ufw", "--force", "disable"), ExecutionError("disable boom"))
            with self.assertRaises(ExecutionError) as ctx2:
                FirewallManager.apply_with_rollback(system, plan, root / "snap2")
            self.assertEqual(ctx2.exception.exit_code, ExitCode.ROLLBACK_FAILED)

    def test_register_undo_runs_before_first_mutation_and_delegates_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events: list[str] = []

            runner = MockRunner()
            orig_run = runner.run

            def _track_run(args: Sequence[str], **kwargs: object) -> CommandResult:
                if tuple(args) == ("ufw", "allow", "51820/udp", "comment", "wg-setup-wg0"):
                    events.append("fail_at_wg_allow")
                    raise ExecutionError("wg allow failed")
                events.append(f"cmd:{' '.join(args)}")
                return orig_run(args, **kwargs)  # type: ignore[arg-type]

            runner.run = _track_run  # type: ignore[method-assign]
            system = _make_system(root, runner, ipv6_available=False)
            system.paths.ufw_default_conf.parent.mkdir(parents=True, exist_ok=True)
            system.paths.ufw_default_conf.write_text("IPV6=no\n", encoding="utf-8")

            plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            undo_stack: list[UndoAction] = []

            def _register(action: UndoAction) -> None:
                events.append("register_undo")
                undo_stack.append(action)

            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(
                    system,
                    plan,
                    root / "snap",
                    register_undo=_register,
                )

            # register_undo MUST happen strictly before first mutating command, and no
            # automatic ufw reload rollback should run inside apply_with_rollback.
            self.assertEqual(
                events,
                [
                    "cmd:ufw --version",
                    "register_undo",
                    "cmd:ufw prepend allow 22/tcp comment wg-setup-ssh",
                    "fail_at_wg_allow",
                ],
            )
            self.assertEqual(len(undo_stack), 1)
            assert undo_stack[0].undo_fn is not None
            undo_stack[0].undo_fn()
            self.assertEqual(events[-1], "cmd:ufw reload")

    def test_symlinks_and_special_files_are_blocked_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner()
            system = _make_system(root, runner, ipv6_available=False)
            system.paths.ufw_user_rules.parent.mkdir(parents=True, exist_ok=True)
            secret = root / "secret.txt"
            secret.write_text("secret", encoding="utf-8")
            os.symlink(secret, system.paths.ufw_user_rules)

            plan = FirewallPlan(
                target_backend=FirewallBackend.UFW,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(system, plan, root / "snap")
            self.assertEqual(runner.calls, [])

            # Also verify FIFO target for nftables.conf is blocked without blocking/hanging.
            system2 = _make_system(root / "fifo_case", runner)
            system2.paths.nftables_conf.parent.mkdir(parents=True, exist_ok=True)
            os.mkfifo(system2.paths.nftables_conf)
            nft_plan = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(system2, nft_plan, root / "snap_fifo")

            # Symlinked parent directory is blocked safely
            system3 = _make_system(root / "sym_parent", runner)
            real_etc_dir = root / "real_etc_dir"
            real_etc_dir.mkdir(parents=True, exist_ok=True)
            system3.paths.nftables_conf.parent.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(real_etc_dir, system3.paths.nftables_conf.parent)
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(system3, nft_plan, root / "snap_sym_parent")

            # Symlink placed at absent target before _safe_unlink_system_file rollback is blocked with Exit 6
            secret_target = root / "do_not_unlink.txt"
            secret_target.write_text("keep", encoding="utf-8")
            system4 = _make_system(root / "sym_unlink_absent", runner, ipv6_available=False)
            undo4 = FirewallManager.apply_with_rollback(system4, plan, root / "snap_sym_unlink4")
            system4.paths.ufw_user6_rules.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(secret_target, system4.paths.ufw_user6_rules)
            assert undo4.undo_fn is not None
            with self.assertRaises(ExecutionError) as ctx_rb:
                undo4.undo_fn()
            self.assertEqual(ctx_rb.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertTrue(secret_target.exists())
            self.assertTrue(system4.paths.ufw_user6_rules.is_symlink())


class TestFirewalldDetectionNatAndPlanning(unittest.TestCase):
    def test_firewalld_priority_zone_metadata_and_nft_iptables_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) UFW active + firewalld running -> UFW wins, nft/iptables probes suppressed.
            runner_both = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "firewall-cmd": "/usr/bin/firewall-cmd",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                },
                responses={
                    ("ufw", "status"): CommandResult(("ufw", "status"), 0, "Status: active\n", ""),
                    ("ufw", "--version"): CommandResult(("ufw", "--version"), 0, "ufw 0.36.2\n", ""),
                    ("firewall-cmd", "--state"): CommandResult(("firewall-cmd", "--state"), 0, "running\n", ""),
                    ("firewall-cmd", "--get-default-zone"): CommandResult(
                        ("firewall-cmd", "--get-default-zone"), 0, "public\n", ""
                    ),
                    ("firewall-cmd", "--get-active-zones"): CommandResult(
                        ("firewall-cmd", "--get-active-zones"),
                        0,
                        "public (default)\n  interfaces: eth0 eth0 bad;nic\ntrusted\n  sources: 10.0.0.0/8\n",
                        "",
                    ),
                },
            )
            state_both = detect_firewall_state(_make_system(root / "both", runner_both))
            self.assertEqual(state_both.active_backend, FirewallBackend.UFW)
            self.assertTrue(state_both.has_firewalld)
            self.assertTrue(state_both.firewalld_active)
            self.assertEqual(state_both.firewalld_default_zone, "public")
            self.assertEqual(state_both.firewalld_active_zones, {"public": ["eth0"], "trusted": []})
            self.assertFalse(
                any(
                    c.args[0] in ("nft", "iptables", "ip6tables") or c.args[:2] == ("systemctl", "is-active")
                    for c in runner_both.calls
                )
            )

            # 2) UFW inactive + firewalld running -> FIREWALLD wins over nft/iptables, probes suppressed.
            runner_fwd = MockRunner(
                which_map={
                    "ufw": "/usr/sbin/ufw",
                    "firewall-cmd": "/usr/bin/firewall-cmd",
                    "nft": "/usr/sbin/nft",
                    "iptables": "/usr/sbin/iptables",
                    "ip6tables": "/usr/sbin/ip6tables",
                },
                responses={
                    ("ufw", "status"): CommandResult(("ufw", "status"), 0, "Status: inactive\n", ""),
                    ("ufw", "--version"): CommandResult(("ufw", "--version"), 0, "ufw 0.36.2\n", ""),
                    ("firewall-cmd", "--state"): CommandResult(("firewall-cmd", "--state"), 0, "running\n", ""),
                    ("firewall-cmd", "--get-default-zone"): CommandResult(
                        ("firewall-cmd", "--get-default-zone"), 0, "\n  FedoraServer \n", ""
                    ),
                    ("firewall-cmd", "--get-active-zones"): CommandResult(
                        ("firewall-cmd", "--get-active-zones"),
                        0,
                        "FedoraServer (default)\n  interfaces: ens3 eth0.10\ndmz\n  interfaces: eth1\n  sources: 192.168.10.0/24\n",
                        "",
                    ),
                },
            )
            state_fwd = detect_firewall_state(_make_system(root / "fwd", runner_fwd, os_id="fedora", os_version="40"))
            self.assertEqual(state_fwd.active_backend, FirewallBackend.FIREWALLD)
            self.assertTrue(state_fwd.has_firewalld)
            self.assertTrue(state_fwd.firewalld_active)
            self.assertFalse(state_fwd.nft_service_active)
            self.assertFalse(state_fwd.nft_service_enabled)
            self.assertEqual(state_fwd.firewalld_default_zone, "FedoraServer")
            self.assertEqual(
                state_fwd.firewalld_active_zones,
                {"FedoraServer": ["ens3", "eth0.10"], "dmz": ["eth1"]},
            )
            self.assertEqual(state_fwd.warnings, [])
            for call in runner_fwd.calls:
                self.assertEqual(call.env, {"LC_ALL": "C"})
                self.assertFalse(call.check)
            self.assertFalse(
                any(
                    c.args[0] in ("nft", "iptables", "ip6tables", "systemctl")
                    for c in runner_fwd.calls
                )
            )

            # 3) Empty --get-active-zones stdout is valid and produces {} without warning.
            runner_fwd.set_response(
                ("firewall-cmd", "--get-active-zones"),
                CommandResult(("firewall-cmd", "--get-active-zones"), 0, "\n", ""),
            )
            state_empty_zones = detect_firewall_state(_make_system(root / "fwd_empty", runner_fwd))
            self.assertEqual(state_empty_zones.active_backend, FirewallBackend.FIREWALLD)
            self.assertEqual(state_empty_zones.firewalld_active_zones, {})
            self.assertEqual(state_empty_zones.warnings, [])

            # 4) Control-char zone header resets current_zone so subsequent interfaces do not leak.
            runner_fwd.set_response(
                ("firewall-cmd", "--get-active-zones"),
                CommandResult(
                    ("firewall-cmd", "--get-active-zones"),
                    0,
                    "public\n  interfaces: eth0\nbad\x07zone\n  interfaces: eth1\ndmz\n  interfaces: eth2\n",
                    "",
                ),
            )
            state_ctrl_zone = detect_firewall_state(_make_system(root / "fwd_ctrl", runner_fwd))
            self.assertEqual(state_ctrl_zone.firewalld_active_zones, {"public": ["eth0"], "dmz": ["eth2"]})
            self.assertNotIn("eth1", state_ctrl_zone.firewalld_active_zones["public"])

            # 5) rc=0 with malformed non-empty --get-active-zones stdout emits warning.
            runner_fwd.set_response(
                ("firewall-cmd", "--get-active-zones"),
                CommandResult(("firewall-cmd", "--get-active-zones"), 0, "No active zones.\n", ""),
            )
            state_malformed_zones = detect_firewall_state(_make_system(root / "fwd_malformed", runner_fwd))
            self.assertEqual(state_malformed_zones.active_backend, FirewallBackend.FIREWALLD)
            self.assertEqual(state_malformed_zones.firewalld_active_zones, {})
            self.assertTrue(any("--get-active-zones" in w for w in state_malformed_zones.warnings))
            self.assertTrue(all(w.isascii() for w in state_malformed_zones.warnings))

    def test_firewalld_inactive_rc252_probe_errors_and_dry_run_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) rc=252 ("not running") -> silent fallthrough to NFTABLES.
            runner_252 = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd", "nft": "/usr/sbin/nft"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult(("firewall-cmd", "--state"), 252, "", "not running\n"),
                    ("systemctl", "is-active", "--quiet", "nftables"): CommandResult((), 0, "", ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 0, "enabled\n", ""),
                },
            )
            state_252 = detect_firewall_state(_make_system(root / "rc252", runner_252))
            self.assertEqual(state_252.active_backend, FirewallBackend.NFTABLES)
            self.assertTrue(state_252.has_firewalld)
            self.assertFalse(state_252.firewalld_active)
            self.assertEqual(state_252.warnings, [])

            # 2) rc=1 with "FirewallD is not running" -> silent fallthrough to IPTABLES.
            runner_not_run = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd", "iptables": "/usr/sbin/iptables"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult(
                        ("firewall-cmd", "--state"), 1, "", "FirewallD is not running\n"
                    ),
                    ("iptables", "-S"): CommandResult(("iptables", "-S"), 0, "-P INPUT DROP\n", ""),
                },
            )
            state_not_run = detect_firewall_state(_make_system(root / "notrun", runner_not_run, ipv6_available=False))
            self.assertEqual(state_not_run.active_backend, FirewallBackend.IPTABLES)
            self.assertEqual(state_not_run.warnings, [])

            # 3) rc=1 with unexpected error -> warning emitted and falls through to NONE.
            runner_err = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult(
                        ("firewall-cmd", "--state"), 1, "", "Authorization failed\n"
                    ),
                },
            )
            state_err = detect_firewall_state(_make_system(root / "err", runner_err))
            self.assertEqual(state_err.active_backend, FirewallBackend.NONE)
            self.assertTrue(any("firewall-cmd --state" in w for w in state_err.warnings))
            self.assertTrue(all(w.isascii() for w in state_err.warnings))

            # 3b) rc=1 with empty stdout and stderr -> warning emitted and falls through to NONE.
            runner_empty_err = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult(("firewall-cmd", "--state"), 1, "", ""),
                },
            )
            state_empty_err = detect_firewall_state(_make_system(root / "err_empty", runner_empty_err))
            self.assertEqual(state_empty_err.active_backend, FirewallBackend.NONE)
            self.assertFalse(state_empty_err.firewalld_active)
            self.assertTrue(any("firewall-cmd --state" in w for w in state_empty_err.warnings))
            self.assertTrue(all(w.isascii() for w in state_empty_err.warnings))

            # 4) WgEnvironmentError on --state -> warning emitted and falls through.
            runner_env = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd"},
                responses={("firewall-cmd", "--state"): WgEnvironmentError("missing dbus")},
            )
            state_env = detect_firewall_state(_make_system(root / "env", runner_env))
            self.assertEqual(state_env.active_backend, FirewallBackend.NONE)
            self.assertTrue(any("firewall-cmd --state" in w for w in state_env.warnings))

            # 5) Active firewalld with failing/invalid/multi-line zone probes records warnings cleanly.
            runner_zone_err = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult((), 0, "running\n", ""),
                    ("firewall-cmd", "--get-default-zone"): CommandResult((), 0, "bad zone!\n", ""),
                    ("firewall-cmd", "--get-active-zones"): CommandResult((), 1, "", "dbus error"),
                },
            )
            state_zone_err = detect_firewall_state(_make_system(root / "zerr", runner_zone_err))
            self.assertEqual(state_zone_err.active_backend, FirewallBackend.FIREWALLD)
            self.assertIsNone(state_zone_err.firewalld_default_zone)
            self.assertEqual(state_zone_err.firewalld_active_zones, {})
            self.assertTrue(any("--get-default-zone" in w for w in state_zone_err.warnings))
            self.assertTrue(any("--get-active-zones" in w for w in state_zone_err.warnings))
            self.assertTrue(all(w.isascii() for w in state_zone_err.warnings))

            runner_zone_multiline = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult((), 0, "running\n", ""),
                    ("firewall-cmd", "--get-default-zone"): CommandResult((), 0, "public\ninternal\n", ""),
                    ("firewall-cmd", "--get-active-zones"): CommandResult((), 0, "", ""),
                },
            )
            state_zone_multiline = detect_firewall_state(_make_system(root / "zmulti", runner_zone_multiline))
            self.assertEqual(state_zone_multiline.active_backend, FirewallBackend.FIREWALLD)
            self.assertIsNone(state_zone_multiline.firewalld_default_zone)
            self.assertTrue(any("--get-default-zone" in w for w in state_zone_multiline.warnings))
            self.assertTrue(all(w.isascii() for w in state_zone_multiline.warnings))

            # 6) DryRunCommandRunner delegates readonly firewall-cmd probes.
            delegate = MockRunner(
                which_map={"firewall-cmd": "/usr/bin/firewall-cmd"},
                responses={
                    ("firewall-cmd", "--state"): CommandResult((), 0, "running\n", ""),
                    ("firewall-cmd", "--get-default-zone"): CommandResult((), 0, "public\n", ""),
                    ("firewall-cmd", "--get-active-zones"): CommandResult(
                        (), 0, "public (default)\n  interfaces: eth0\n", ""
                    ),
                },
            )
            dry_runner = DryRunCommandRunner(read_delegate=delegate)
            state_dry = detect_firewall_state(_make_system(root / "dry", dry_runner))  # type: ignore[arg-type]
            self.assertEqual(state_dry.active_backend, FirewallBackend.FIREWALLD)
            self.assertEqual(state_dry.firewalld_default_zone, "public")
            self.assertEqual(state_dry.firewalld_active_zones, {"public": ["eth0"]})
            self.assertEqual(dry_runner.recorded_commands, [])
            self.assertEqual(len(delegate.calls), 3)

    def test_firewalld_select_nat_tool_and_build_nat_rules(self) -> None:
        self.assertEqual(
            select_nat_tool(
                FirewallBackend.FIREWALLD,
                has_nft=True,
                has_iptables=True,
                has_ip6tables=True,
                ipv6_enabled=True,
            ),
            ("nft", []),
        )
        fb_tool, fb_warns = select_nat_tool(
            FirewallBackend.FIREWALLD,
            has_nft=False,
            has_iptables=True,
            has_ip6tables=True,
            ipv6_enabled=True,
        )
        self.assertEqual(fb_tool, "iptables")
        self.assertEqual(len(fb_warns), 1)
        self.assertTrue(fb_warns[0].isascii())
        self.assertIn("firewalld", fb_warns[0])

        with self.assertRaises(WgEnvironmentError) as ctx_strict:
            select_nat_tool(
                FirewallBackend.FIREWALLD,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=False,
                ipv6_enabled=True,
                strict=True,
            )
        self.assertEqual(ctx_strict.exception.exit_code, ExitCode.ENV_ERROR)

        with self.assertRaises(WgEnvironmentError) as ctx_none:
            select_nat_tool(
                FirewallBackend.FIREWALLD,
                has_nft=False,
                has_iptables=False,
                has_ip6tables=False,
                ipv6_enabled=False,
                strict=True,
            )
        self.assertEqual(ctx_none.exception.exit_code, ExitCode.ENV_ERROR)

        # FIREWALLD + nft generates subnet-scoped table inet wg_setup_<iface>.
        nft_up, nft_down = build_nat_rules(
            "nft",
            "wg0",
            "ens3",
            "10.8.0.0/24",
            "fd42:42:42::/64",
            target_backend=FirewallBackend.FIREWALLD,
        )
        self.assertEqual(len(nft_up), 4)
        self.assertIn("nft add table inet wg_setup_wg0", nft_up)
        self.assertIn('nft add rule inet wg_setup_wg0 postrouting oifname \'"ens3"\' ip saddr 10.8.0.0/24 masquerade', nft_up)
        self.assertIn('nft add rule inet wg_setup_wg0 postrouting oifname \'"ens3"\' ip6 saddr fd42:42:42::/64 masquerade', nft_up)
        self.assertEqual(nft_down, ["nft delete table inet wg_setup_wg0 2>/dev/null || true"])

        # FIREWALLD + iptables fallback omits redundant FORWARD rules.
        ipt_up, ipt_down = build_nat_rules(
            "iptables",
            "wg0",
            "ens3",
            "10.8.0.0/24",
            "fd42:42:42::/64",
            target_backend=FirewallBackend.FIREWALLD,
        )
        self.assertEqual(
            ipt_up,
            [
                "iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o ens3 -j MASQUERADE",
                "ip6tables -t nat -A POSTROUTING -s fd42:42:42::/64 -o ens3 -j MASQUERADE",
            ],
        )
        self.assertFalse(any("FORWARD" in line for line in ipt_up + ipt_down))
        self.assertTrue(all(line.endswith("2>/dev/null || true") for line in ipt_down))

    def test_os_family_enable_firewall_selection_validation_and_firewalld_plan(self) -> None:
        # Both ufw and firewalld installed: debian -> UFW, unknown -> UFW, rhel -> FIREWALLD.
        both_state = FirewallState(
            FirewallBackend.NONE,
            has_ufw=True,
            has_nft=True,
            has_iptables=True,
            has_ip6tables=True,
            has_firewalld=True,
        )
        plan_deb = FirewallManager.plan_rules(
            both_state, [22], 51820, "wg0", "eth0", enable_firewall=True, os_family="debian"
        )
        self.assertEqual(plan_deb.target_backend, FirewallBackend.UFW)
        self.assertEqual(plan_deb.os_family, "debian")

        plan_unk = FirewallManager.plan_rules(
            both_state, [22], 51820, "wg0", "eth0", enable_firewall=True, os_family="unknown"
        )
        self.assertEqual(plan_unk.target_backend, FirewallBackend.UFW)
        self.assertEqual(plan_unk.os_family, "unknown")

        plan_rhel = FirewallManager.plan_rules(
            both_state, [22, 2222], 51820, "wg0", "eth0", enable_firewall=True, os_family=" RHEL "
        )
        self.assertEqual(plan_rhel.target_backend, FirewallBackend.FIREWALLD)
        self.assertEqual(plan_rhel.os_family, "rhel")
        self.assertTrue(plan_rhel.enabling_from_inactive)
        # NONE -> FIREWALLD preview uses firewall-offline-cmd (NEVER --permanent) + systemctl enable --now firewalld.
        self.assertTrue(any(line.startswith("firewall-offline-cmd") for line in plan_rhel.commands_preview))
        self.assertFalse(any("--permanent" in line for line in plan_rhel.commands_preview))
        self.assertTrue(any('priority="-32768"' in line and 'port="22"' in line for line in plan_rhel.commands_preview))
        self.assertTrue(any('priority="-32768"' in line and 'port="2222"' in line for line in plan_rhel.commands_preview))
        self.assertTrue(any("--add-port=51820/udp" in line for line in plan_rhel.commands_preview))
        self.assertTrue(any("--new-zone=" in line for line in plan_rhel.commands_preview))
        self.assertTrue(any("--new-policy=" in line for line in plan_rhel.commands_preview))
        self.assertTrue(any("--set-target=ACCEPT" in line for line in plan_rhel.commands_preview))
        self.assertEqual(plan_rhel.commands_preview[-1], "systemctl enable --now firewalld")
        self.assertTrue(all(line.isascii() for line in plan_rhel.commands_preview))

        # On debian without ufw, firewalld precedes nftables/iptables.
        fwd_only = FirewallState(
            FirewallBackend.NONE,
            has_ufw=False,
            has_nft=True,
            has_iptables=True,
            has_ip6tables=True,
            has_firewalld=True,
        )
        self.assertEqual(
            FirewallManager.plan_rules(
                fwd_only, [22], 51820, "wg0", "eth0", enable_firewall=True, os_family="debian"
            ).target_backend,
            FirewallBackend.FIREWALLD,
        )

        # On rhel without firewalld, falls through ufw -> nftables -> iptables.
        nft_only = FirewallState(
            FirewallBackend.NONE,
            has_ufw=False,
            has_nft=True,
            has_iptables=True,
            has_ip6tables=True,
            has_firewalld=False,
        )
        self.assertEqual(
            FirewallManager.plan_rules(
                nft_only, [22], 51820, "wg0", "eth0", enable_firewall=True, os_family="rhel"
            ).target_backend,
            FirewallBackend.NFTABLES,
        )

        # Active FIREWALLD preview uses firewall-cmd --permanent + firewall-cmd --reload.
        active_fwd_state = FirewallState(
            FirewallBackend.FIREWALLD,
            has_ufw=False,
            has_nft=True,
            has_iptables=False,
            has_ip6tables=False,
            has_firewalld=True,
            firewalld_active=True,
            firewalld_default_zone="public",
            firewalld_active_zones={"public": ["eth0"], "trusted": []},
        )
        plan_active_fwd = FirewallManager.plan_rules(
            active_fwd_state, [22], 51820, "wg0", "eth0", os_family="rhel"
        )
        self.assertFalse(plan_active_fwd.enabling_from_inactive)
        self.assertTrue(any(line.startswith("firewall-cmd --permanent") for line in plan_active_fwd.commands_preview))
        self.assertFalse(any("firewall-offline-cmd" in line for line in plan_active_fwd.commands_preview))
        self.assertTrue(any('priority="-32768"' in line and "--zone=public" in line for line in plan_active_fwd.commands_preview))
        self.assertTrue(any("--zone=trusted" in line and "--add-port=51820/udp" in line for line in plan_active_fwd.commands_preview))
        self.assertTrue(any("--add-egress-zone=public" in line for line in plan_active_fwd.commands_preview))
        self.assertEqual(plan_active_fwd.commands_preview[-1], "firewall-cmd --reload")
        self.assertTrue(all(line.isascii() for line in plan_active_fwd.commands_preview))

        # Empty SSH ports on active FIREWALLD and NONE -> FIREWALLD raise ConflictError (Exit 4).
        with self.assertRaises(ConflictError) as ctx_ssh1:
            FirewallManager.plan_rules(active_fwd_state, [], 51820, "wg0", "eth0", os_family="rhel")
        self.assertEqual(ctx_ssh1.exception.exit_code, ExitCode.CONFLICT_ERROR)

        with self.assertRaises(ConflictError) as ctx_ssh2:
            FirewallManager.plan_rules(both_state, [], 51820, "wg0", "eth0", enable_firewall=True, os_family="rhel")
        self.assertEqual(ctx_ssh2.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # Invalid os_family and invalid paths raise ValidationError (Exit 2) without reflecting input.
        secret_os = "ubuntu_secret_token"
        for bad_os in (secret_os, "", "   ", "rhel\n", 123, None):
            with self.assertRaises(ValidationError) as ctx_os:
                FirewallManager.plan_rules(
                    both_state, [22], 51820, "wg0", "eth0", os_family=bad_os  # type: ignore[arg-type]
                )
            self.assertEqual(ctx_os.exception.exit_code, ExitCode.USAGE_ERROR)
            self.assertNotIn(secret_os, str(ctx_os.exception))
            self.assertTrue(str(ctx_os.exception).isascii())

        with self.assertRaises(ValidationError) as ctx_paths:
            FirewallManager.plan_rules(
                both_state, [22], 51820, "wg0", "eth0", paths="/etc"  # type: ignore[arg-type]
            )
        self.assertEqual(ctx_paths.exception.exit_code, ExitCode.USAGE_ERROR)

        # All 4 backends absent -> Exit 3 naming firewalld as well.
        none_tools = FirewallState(FirewallBackend.NONE, False, False, False, False, has_firewalld=False)
        with self.assertRaises(WgEnvironmentError) as ctx_env:
            FirewallManager.plan_rules(none_tools, [22], 51820, "wg0", "eth0", enable_firewall=True, os_family="rhel")
        self.assertEqual(ctx_env.exception.exit_code, ExitCode.ENV_ERROR)
        self.assertIn("firewalld", str(ctx_env.exception))

        # Verified derived concrete zone/policy names in _build_commands_preview() (M16b).
        iface_zone, fwd_policy = _derive_firewalld_names("wg0")
        self.assertIn(f"firewall-offline-cmd --new-zone={iface_zone}", plan_rhel.commands_preview)
        self.assertIn(f"firewall-offline-cmd --zone={iface_zone} --add-interface=wg0", plan_rhel.commands_preview)
        self.assertIn(f"firewall-offline-cmd --new-policy={fwd_policy}", plan_rhel.commands_preview)
        self.assertIn(
            f"firewall-offline-cmd --policy={fwd_policy} --add-ingress-zone={iface_zone}",
            plan_rhel.commands_preview,
        )
        self.assertIn(f"firewall-cmd --permanent --new-zone={iface_zone}", plan_active_fwd.commands_preview)
        self.assertIn(f"firewall-cmd --permanent --new-policy={fwd_policy}", plan_active_fwd.commands_preview)
        self.assertIn(
            f"firewall-cmd --permanent --policy={fwd_policy} --add-egress-zone=public",
            plan_active_fwd.commands_preview,
        )

        # Validation guards reject invalid arguments before creating snapshot_dir.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            system = _make_system(root, MockRunner(), os_id="rhel", os_version="9")
            snap_dir = root / "fwd_snap_unused"

            with self.assertRaises(ValidationError):
                FirewallManager.apply_with_rollback(
                    system, plan_rhel, snap_dir, system_mode="true"  # type: ignore[arg-type]
                )
            self.assertFalse(snap_dir.exists())
            bad_ssh_fwd_plan = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            with self.assertRaises(ConflictError):
                FirewallManager.apply_with_rollback(system, bad_ssh_fwd_plan, snap_dir)

            for backend in (FirewallBackend.NFTABLES, FirewallBackend.FIREWALLD):
                invalid_os_plan = FirewallPlan(
                    target_backend=backend,
                    enabling_from_inactive=True,
                    modify_firewall=True,
                    ssh_ports=[22],
                    wg_port=51820,
                    iface="wg0",
                    ext_nic="eth0",
                    ipv6_enabled=False,
                    os_family="archlinux",
                )
                with self.assertRaises(ValidationError) as ctx_bad_os:
                    FirewallManager.apply_with_rollback(system, invalid_os_plan, snap_dir)
                self.assertEqual(ctx_bad_os.exception.exit_code, ExitCode.USAGE_ERROR)
                self.assertFalse(snap_dir.exists())


class TestRhelNftablesPersistenceAndSelinux(unittest.TestCase):
    def test_rhel_nftables_previews_apply_rollback_and_restorecon(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custom_paths = SystemPaths.under_root(root / "preview_paths")

            # 1) Preview on RHEL uses /etc/sysconfig/nftables.conf (or custom SystemPaths.nftables_sysconfig_conf).
            nft_inactive = FirewallState(FirewallBackend.NONE, False, True, False, False)
            plan_prev_inact = FirewallManager.plan_rules(
                nft_inactive, [22], 51820, "wg0", "eth0", enable_firewall=True, os_family="rhel"
            )
            self.assertIn("Write /etc/sysconfig/nftables.conf (table inet wg_setup_filter)", plan_prev_inact.commands_preview)
            self.assertFalse(any("/etc/nftables.conf" in line for line in plan_prev_inact.commands_preview))

            nft_active = FirewallState(FirewallBackend.NFTABLES, False, True, False, False, nft_service_enabled=True)
            plan_prev_act = FirewallManager.plan_rules(
                nft_active, [22], 51820, "wg0", "eth0", os_family="rhel", paths=custom_paths
            )
            self.assertIn(
                f"nft -c -f <temp_nftables_conf> && update {custom_paths.nftables_sysconfig_conf}",
                plan_prev_act.commands_preview,
            )

            # 2) NONE -> NFTABLES with SELinux Enforcing + restorecon:
            #    auto-resolves os_family='rhel' from /etc/os-release when plan.os_family is None.
            runner1 = MockRunner(
                which_map={"nft": "/usr/sbin/nft", "getenforce": "/usr/sbin/getenforce", "restorecon": "/usr/sbin/restorecon"},
                responses={
                    ("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", ""),
                    ("nft", "list", "ruleset"): CommandResult(("nft", "list", "ruleset"), 0, "table ip old {}\n", ""),
                },
            )
            sys1 = _make_system(root / "rhel_none", runner1, os_id="rocky", os_version="9.4")
            plan_none = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
                os_family=None,
            )
            undo1 = FirewallManager.apply_with_rollback(sys1, plan_none, root / "snap1")
            self.assertTrue(sys1.paths.nftables_sysconfig_conf.exists())
            self.assertFalse(sys1.paths.nftables_conf.exists())

            cmds1 = [c.args for c in runner1.calls]
            restorecon_cmd = ("restorecon", str(sys1.paths.nftables_sysconfig_conf))
            enable_cmd = ("systemctl", "enable", "--now", "nftables")
            self.assertIn(restorecon_cmd, cmds1)
            self.assertLess(cmds1.index(restorecon_cmd), cmds1.index(enable_cmd))

            # Absent originally -> rollback unlinks nftables_sysconfig_conf and NEVER runs restorecon on unlinked path.
            runner1.calls.clear()
            assert undo1.undo_fn is not None
            undo1.undo_fn()
            rb_cmds1 = [c.args for c in runner1.calls]
            self.assertLess(
                rb_cmds1.index(("systemctl", "disable", "--now", "nftables")),
                rb_cmds1.index(("nft", "-f", "-")),
            )
            self.assertFalse(sys1.paths.nftables_sysconfig_conf.exists())
            self.assertFalse(any(c.args[0] == "restorecon" for c in runner1.calls))

            # 3) Active NFTABLES with preexisting sysconfig file + SELinux restorecon on apply & rollback:
            runner2 = MockRunner(
                which_map={"nft": "/usr/sbin/nft", "getenforce": "/usr/sbin/getenforce", "restorecon": "/usr/sbin/restorecon"},
                responses={
                    ("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", ""),
                    ("nft", "list", "ruleset"): CommandResult(("nft", "list", "ruleset"), 0, "table inet f {}\n", ""),
                    ("nft", "-j", "list", "ruleset"): CommandResult(
                        ("nft", "-j", "list", "ruleset"),
                        0,
                        json.dumps({"nftables": [{"chain": {"family": "inet", "table": "f", "name": "in", "type": "filter", "hook": "input"}}]}),
                        "",
                    ),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 0, "enabled\n", ""),
                },
            )
            sys2 = _make_system(root / "rhel_act", runner2, os_id="rhel", os_version="9")
            sys2.paths.nftables_sysconfig_conf.parent.mkdir(parents=True, exist_ok=True)
            sys2.paths.nftables_sysconfig_conf.write_text("# orig sysconfig nft\n", encoding="utf-8")
            os.chmod(sys2.paths.nftables_sysconfig_conf, 0o640)
            plan_act = FirewallPlan(
                target_backend=FirewallBackend.NFTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
                os_family="rhel",
            )
            undo2 = FirewallManager.apply_with_rollback(sys2, plan_act, root / "snap2")
            self.assertIn(("restorecon", str(sys2.paths.nftables_sysconfig_conf)), [c.args for c in runner2.calls])

            runner2.calls.clear()
            assert undo2.undo_fn is not None
            undo2.undo_fn()
            rb_cmds2 = [c.args for c in runner2.calls]
            self.assertEqual(sys2.paths.nftables_sysconfig_conf.read_text(encoding="utf-8"), "# orig sysconfig nft\n")
            self.assertEqual(stat.S_IMODE(sys2.paths.nftables_sysconfig_conf.stat().st_mode), 0o640)
            self.assertIn(("restorecon", str(sys2.paths.nftables_sysconfig_conf)), rb_cmds2)
            self.assertLess(
                rb_cmds2.index(("restorecon", str(sys2.paths.nftables_sysconfig_conf))),
                rb_cmds2.index(("nft", "-f", "-")),
            )

            # 4) Active NFTABLES with disabled service warns using sysconfig path and skips restorecon.
            runner2_dis = MockRunner(
                which_map={"nft": "/usr/sbin/nft", "getenforce": "/usr/sbin/getenforce", "restorecon": "/usr/sbin/restorecon"},
                responses={
                    ("getenforce",): CommandResult((), 0, "Enforcing\n", ""),
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table inet f {}\n", ""),
                    ("nft", "-j", "list", "ruleset"): CommandResult((), 0, json.dumps({"nftables": []}), ""),
                    ("systemctl", "is-enabled", "--quiet", "nftables"): CommandResult((), 1, "disabled\n", ""),
                },
            )
            sys2_dis = _make_system(root / "rhel_dis", runner2_dis, os_id="rhel", os_version="9")
            err_dis = io.StringIO()
            FirewallManager.apply_with_rollback(sys2_dis, plan_act, root / "snap2_dis", stderr=err_dis)
            self.assertIn(str(sys2_dis.paths.nftables_sysconfig_conf), err_dis.getvalue())
            self.assertFalse(any(c.args[0] == "restorecon" for c in runner2_dis.calls))

            # 5) Failing restorecon emits [WARN] without aborting apply or rollback,
            #    and system_mode=False / DryRunCommandRunner skips restorecon completely.
            runner_warn = MockRunner(
                which_map={"nft": "/usr/sbin/nft", "getenforce": "/usr/sbin/getenforce", "restorecon": "/usr/sbin/restorecon"},
                responses={
                    ("getenforce",): CommandResult((), 0, "Enforcing\n", ""),
                    ("nft", "list", "ruleset"): CommandResult((), 0, "table ip old {}\n", ""),
                },
            )
            runner_warn.queue_responses(
                ("restorecon", str((SystemPaths.under_root(root / "rhel_warn")).nftables_sysconfig_conf)),
                [
                    CommandResult(("restorecon",), 1, "", "selinux error"),
                    ExecutionError("restorecon crashed"),
                ],
            )
            sys_warn = _make_system(root / "rhel_warn", runner_warn, os_id="rhel", os_version="9")
            sys_warn.paths.nftables_sysconfig_conf.parent.mkdir(parents=True, exist_ok=True)
            sys_warn.paths.nftables_sysconfig_conf.write_text("# pre\n", encoding="utf-8")
            err_warn = io.StringIO()
            undo_warn = FirewallManager.apply_with_rollback(sys_warn, plan_none, root / "snap_warn", stderr=err_warn)
            self.assertIn("[WARN]", err_warn.getvalue())
            self.assertTrue(err_warn.getvalue().isascii())
            assert undo_warn.undo_fn is not None
            undo_warn.undo_fn()
            warn_lines = [line for line in err_warn.getvalue().splitlines() if line.startswith("[WARN]")]
            self.assertEqual(len(warn_lines), 2)
            self.assertTrue(err_warn.getvalue().isascii())
            self.assertEqual(sys_warn.paths.nftables_sysconfig_conf.read_text(encoding="utf-8"), "# pre\n")

            runner_nomode = MockRunner(
                which_map={"nft": "/usr/sbin/nft", "getenforce": "/usr/sbin/getenforce", "restorecon": "/usr/sbin/restorecon"},
                responses={("getenforce",): CommandResult((), 0, "Enforcing\n", "")},
            )
            sys_nomode = _make_system(root / "rhel_nomode", runner_nomode, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys_nomode, plan_none, root / "snap_nomode", system_mode=False)
            self.assertFalse(any(c.args[0] == "restorecon" for c in runner_nomode.calls))

            dry_runner = DryRunCommandRunner(read_delegate=runner_nomode)
            sys_dry = _make_system(root / "rhel_dry", dry_runner, os_id="rhel", os_version="9")  # type: ignore[arg-type]
            FirewallManager.apply_with_rollback(sys_dry, plan_none, root / "snap_dry", system_mode=True)
            self.assertFalse(any("restorecon" in cmd for cmd in dry_runner.recorded_commands))


class TestRhelIptablesPersistence(unittest.TestCase):
    def test_rhel_iptables_previews_present_partial_and_absent_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = FirewallState(
                FirewallBackend.IPTABLES,
                has_ufw=False,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=True,
                ipv6_kernel_available=True,
            )
            # 1) paths=None previews default SystemPaths init scripts without touching host FS.
            plan_default_v6 = FirewallManager.plan_rules(
                state, [22], 51820, "wg0", "eth0", ipv6_enabled=True, os_family="rhel"
            )
            self.assertEqual(
                plan_default_v6.commands_preview[-2:],
                ["/usr/libexec/iptables/iptables.init save", "/usr/libexec/iptables/ip6tables.init save"],
            )
            plan_default_v4 = FirewallManager.plan_rules(
                state, [22], 51820, "wg0", "eth0", ipv6_enabled=False, os_family="rhel"
            )
            self.assertEqual(plan_default_v4.commands_preview[-1], "/usr/libexec/iptables/iptables.init save")
            self.assertFalse(any("ip6tables.init" in line for line in plan_default_v4.commands_preview))

            # 2) Isolated paths with both scripts present -> previews both, no warnings.
            paths_both = SystemPaths.under_root(root / "both")
            paths_both.iptables_init.parent.mkdir(parents=True, exist_ok=True)
            paths_both.iptables_init.write_text("#!/bin/sh\n", encoding="utf-8")
            paths_both.ip6tables_init.write_text("#!/bin/sh\n", encoding="utf-8")
            plan_both = FirewallManager.plan_rules(
                state, [22], 51820, "wg0", "eth0", ipv6_enabled=True, os_family="rhel", paths=paths_both
            )
            self.assertEqual(
                plan_both.commands_preview[-2:],
                [f"{paths_both.iptables_init} save", f"{paths_both.ip6tables_init} save"],
            )
            self.assertEqual(plan_both.warnings, [])

            # 3) Isolated paths with iptables.init present and ip6tables.init absent -> warns for ip6tables.init.
            paths_v4_only = SystemPaths.under_root(root / "v4only")
            paths_v4_only.iptables_init.parent.mkdir(parents=True, exist_ok=True)
            paths_v4_only.iptables_init.write_text("#!/bin/sh\n", encoding="utf-8")
            plan_v4_only = FirewallManager.plan_rules(
                state, [22], 51820, "wg0", "eth0", ipv6_enabled=True, os_family="rhel", paths=paths_v4_only
            )
            self.assertEqual(plan_v4_only.commands_preview[-1], f"{paths_v4_only.iptables_init} save")
            self.assertFalse(any("ip6tables.init" in line for line in plan_v4_only.commands_preview))
            self.assertTrue(any("ip6tables.init" in w for w in plan_v4_only.warnings))

            # 4) Isolated paths with neither script (RHEL 10) -> warns for both, omits save commands.
            paths_none = SystemPaths.under_root(root / "rhel10")
            plan_rhel10 = FirewallManager.plan_rules(
                state, [22], 51820, "wg0", "eth0", ipv6_enabled=True, os_family="rhel", paths=paths_none
            )
            self.assertFalse(any("save" in line for line in plan_rhel10.commands_preview))
            self.assertTrue(
                any("RHEL/Fedora persistence script" in w and "iptables.init" in w for w in plan_rhel10.warnings)
            )
            self.assertTrue(
                any("RHEL/Fedora persistence script" in w and "ip6tables.init" in w for w in plan_rhel10.warnings)
            )
            self.assertTrue(all(w.isascii() for w in plan_rhel10.warnings))

    def test_rhel_iptables_apply_and_rollback_dual_stack_v4_only_absent_and_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Both scripts present + ipv6_enabled=True -> saves & rollback re-saves both with LC_ALL=C.
            runner1 = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables", "ip6tables": "/usr/sbin/ip6tables"},
                responses={
                    ("iptables-save",): CommandResult(("iptables-save",), 0, "*filter\nCOMMIT\n", ""),
                    ("ip6tables-save",): CommandResult(("ip6tables-save",), 0, "*filter\nCOMMIT\n", ""),
                },
            )
            sys1 = _make_system(root / "dual", runner1, ipv6_available=True, os_id="rhel", os_version="9")
            sys1.paths.iptables_init.parent.mkdir(parents=True, exist_ok=True)
            sys1.paths.iptables_init.write_text("#!/bin/sh\n", encoding="utf-8")
            sys1.paths.ip6tables_init.write_text("#!/bin/sh\n", encoding="utf-8")
            plan_v6 = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=True,
                os_family="rhel",
            )
            err1 = io.StringIO()
            undo1 = FirewallManager.apply_with_rollback(sys1, plan_v6, root / "snap1", stderr=err1)
            self.assertEqual(err1.getvalue(), "")
            self.assertEqual(
                runner1.calls[-2:],
                [
                    RecordedCall((str(sys1.paths.iptables_init), "save"), None, True, {"LC_ALL": "C"}, False),
                    RecordedCall((str(sys1.paths.ip6tables_init), "save"), None, True, {"LC_ALL": "C"}, False),
                ],
            )
            runner1.calls.clear()
            assert undo1.undo_fn is not None
            undo1.undo_fn()
            self.assertEqual(
                [(c.args, c.input_text) for c in runner1.calls],
                [
                    (("iptables-restore",), "*filter\nCOMMIT\n"),
                    (("ip6tables-restore",), "*filter\nCOMMIT\n"),
                    ((str(sys1.paths.iptables_init), "save"), None),
                    ((str(sys1.paths.ip6tables_init), "save"), None),
                ],
            )

            # 2) ipv6_enabled=False -> saves & rollback re-saves ONLY iptables_init.
            runner1.calls.clear()
            plan_v4 = FirewallPlan(
                target_backend=FirewallBackend.IPTABLES,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
                os_family="rhel",
            )
            undo_v4 = FirewallManager.apply_with_rollback(sys1, plan_v4, root / "snap_v4", stderr=err1)
            self.assertEqual(runner1.calls[-1].args, (str(sys1.paths.iptables_init), "save"))
            self.assertFalse(any(c.args == (str(sys1.paths.ip6tables_init), "save") for c in runner1.calls))
            runner1.calls.clear()
            assert undo_v4.undo_fn is not None
            undo_v4.undo_fn()
            self.assertIn((str(sys1.paths.iptables_init), "save"), [c.args for c in runner1.calls])
            self.assertNotIn((str(sys1.paths.ip6tables_init), "save"), [c.args for c in runner1.calls])

            # 3) Absent scripts (RHEL 10) and symlinked iptables_init -> [WARN], no save call, clean rollback.
            runner_abs = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables"},
                responses={("iptables-save",): CommandResult(("iptables-save",), 0, "*filter\nCOMMIT\n", "")},
            )
            sys_abs = _make_system(root / "rhel10", runner_abs, ipv6_available=False, os_id="rhel", os_version="10")
            sys_abs.paths.iptables_init.parent.mkdir(parents=True, exist_ok=True)
            real_script = root / "real.init"
            real_script.write_text("#!/bin/sh\n", encoding="utf-8")
            os.symlink(real_script, sys_abs.paths.iptables_init)
            err_abs = io.StringIO()
            undo_abs = FirewallManager.apply_with_rollback(sys_abs, plan_v4, root / "snap_abs", stderr=err_abs)
            self.assertIn("[WARN]", err_abs.getvalue())
            self.assertTrue(err_abs.getvalue().isascii())
            self.assertFalse(any(c.args[-1:] == ("save",) for c in runner_abs.calls))
            runner_abs.calls.clear()
            assert undo_abs.undo_fn is not None
            undo_abs.undo_fn()
            self.assertEqual([c.args for c in runner_abs.calls], [("iptables-restore",)])

            # 4) Failing init save during apply -> [WARN], no abort, rollback skips;
            #    failing init save during rollback -> [WARN] without Exit 6.
            runner_fail = MockRunner(
                which_map={"iptables": "/usr/sbin/iptables"},
                responses={("iptables-save",): CommandResult(("iptables-save",), 0, "*filter\nCOMMIT\n", "")},
            )
            sys_fail = _make_system(root / "fail", runner_fail, ipv6_available=False, os_id="rhel", os_version="9")
            sys_fail.paths.iptables_init.parent.mkdir(parents=True, exist_ok=True)
            sys_fail.paths.iptables_init.write_text("#!/bin/sh\n", encoding="utf-8")
            runner_fail.queue_responses(
                (str(sys_fail.paths.iptables_init), "save"),
                [
                    CommandResult((str(sys_fail.paths.iptables_init), "save"), 1, "", "save failed"),
                    CommandResult((str(sys_fail.paths.iptables_init), "save"), 0, "", ""),
                    CommandResult((str(sys_fail.paths.iptables_init), "save"), 1, "", "rb save failed"),
                ],
            )
            err_fail1 = io.StringIO()
            undo_fail1 = FirewallManager.apply_with_rollback(sys_fail, plan_v4, root / "snap_f1", stderr=err_fail1)
            self.assertIn("[WARN]", err_fail1.getvalue())
            self.assertTrue(err_fail1.getvalue().isascii())
            runner_fail.calls.clear()
            assert undo_fail1.undo_fn is not None
            undo_fail1.undo_fn()
            self.assertEqual([c.args for c in runner_fail.calls], [("iptables-restore",)])

            err_fail2 = io.StringIO()
            undo_fail2 = FirewallManager.apply_with_rollback(sys_fail, plan_v4, root / "snap_f2", stderr=err_fail2)
            self.assertEqual(err_fail2.getvalue(), "")
            runner_fail.calls.clear()
            assert undo_fail2.undo_fn is not None
            undo_fail2.undo_fn()
            self.assertIn("[WARN]", err_fail2.getvalue())
            self.assertTrue(err_fail2.getvalue().isascii())
            self.assertEqual(
                [c.args for c in runner_fail.calls],
                [("iptables-restore",), (str(sys_fail.paths.iptables_init), "save")],
            )


class TestFirewalldApplyAndRollback(unittest.TestCase):
    @staticmethod
    def _is_mutating_firewalld_call(args: tuple[str, ...]) -> bool:
        if not args:
            return False
        if args[0] == "systemctl":
            return True
        if args == ("firewall-cmd", "--reload"):
            return True
        if args[0] in ("firewall-cmd", "firewall-offline-cmd"):
            return any(
                tok.startswith(("--add-", "--new-", "--set-", "--change-", "--remove-"))
                for tok in args[1:]
            )
        return False

    @staticmethod
    def _make_firewalld_runner(
        *,
        mode: str,
        default_zone: str = "public",
        active_zones_stdout: str = "public (default)\n  interfaces: eth0\ndmz\n  interfaces: eth1\n",
        runtime_nic_zone: str | None = "public",
        perm_nic_zone: str | None = "public",
        existing_zones: str = "public dmz trusted",
        existing_policies: str = "allow-host-ipv6",
        policy_states: Mapping[str, Mapping[str, object]] | None = None,
        zone_interfaces: Mapping[str, Sequence[str]] | None = None,
        zone_rich_rules: Mapping[str, Sequence[str]] | None = None,
        zone_ports: Mapping[str, Sequence[str]] | None = None,
        with_selinux: bool = True,
        target_fwd_dir: Path | None = None,
        simulate_xml: bool = False,
        fail_cmd: tuple[str, ...] | None = None,
        on_mutate: Callable[[tuple[str, ...]], CommandResult | None] | None = None,
    ) -> MockRunner:
        if mode not in ("active", "offline"):
            raise ValueError(f"Unsupported firewalld mock mode: {mode}")

        which_map: dict[str, str | None] = {"firewall-cmd": "/usr/bin/firewall-cmd"}
        if mode == "offline":
            which_map["firewall-offline-cmd"] = "/usr/bin/firewall-offline-cmd"
        if with_selinux:
            which_map["getenforce"] = "/usr/bin/getenforce"
            which_map["restorecon"] = "/usr/sbin/restorecon"

        zones_set: set[str] = {tok for tok in existing_zones.split() if tok}
        rich_rules_map: dict[str, set[str]] = {z: set() for z in zones_set}
        if zone_rich_rules is not None:
            for z, rules in zone_rich_rules.items():
                rich_rules_map.setdefault(z, set()).update(rules)

        ports_map: dict[str, set[str]] = {z: set() for z in zones_set}
        if zone_ports is not None:
            for z, ports in zone_ports.items():
                ports_map.setdefault(z, set()).update(ports)

        ifaces_map: dict[str, set[str]] = {z: set() for z in zones_set}
        if zone_interfaces is not None:
            for z, ifaces in zone_interfaces.items():
                ifaces_map.setdefault(z, set()).update(ifaces)
        elif perm_nic_zone is not None:
            ifaces_map.setdefault(perm_nic_zone, set()).add("eth0")

        policies_map: dict[str, dict[str, object]] = {}
        for pol in existing_policies.split():
            if pol:
                policies_map[pol] = {
                    "target": "CONTINUE",
                    "ingress_zones": [],
                    "egress_zones": [],
                }
        if policy_states is not None:
            for pol, spec in policy_states.items():
                policies_map[pol] = {
                    "target": str(spec.get("target", "CONTINUE")),
                    "ingress_zones": list(spec.get("ingress_zones", [])),  # type: ignore[arg-type]
                    "egress_zones": list(spec.get("egress_zones", [])),  # type: ignore[arg-type]
                }

        def _invoke_mutate_hooks(args: tuple[str, ...]) -> CommandResult | None:
            if fail_cmd is not None and args == fail_cmd:
                return CommandResult(args, 1, "", "simulated failure")
            if on_mutate is not None:
                res = on_mutate(args)
                if res is not None and res.returncode != 0:
                    return res
            if simulate_xml and target_fwd_dir is not None and args[0] == "firewall-offline-cmd":
                target_zones_dir = target_fwd_dir / "zones"
                if args == ("firewall-offline-cmd", "--new-zone=wg-setup-wg0"):
                    target_zones_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
                    (target_zones_dir / "wg-setup-wg0.xml").write_text(
                        "<zone>wg0</zone>\n", encoding="utf-8"
                    )
                elif args == ("firewall-offline-cmd", "--new-policy=wg-fwd-wg0"):
                    (target_fwd_dir / "policies").mkdir(mode=0o755, parents=True, exist_ok=True)
                    (target_fwd_dir / "policies" / "wg-fwd-wg0.xml").write_text(
                        "<policy/>\n", encoding="utf-8"
                    )
                elif args == ("firewall-offline-cmd", "--zone=public", "--add-port=51820/udp"):
                    if (target_zones_dir / "public.xml").exists():
                        (target_zones_dir / "public.xml").write_text(
                            "<zone>mutated</zone>\n", encoding="utf-8"
                        )
            return None

        def _find_iface_zone(iface_name: str) -> str | None:
            for z_name in sorted(ifaces_map):
                if iface_name in ifaces_map[z_name]:
                    return z_name
            return None

        def _mutate_policy_zones(
            args: tuple[str, ...],
            pol_name: str,
            key: str,
            zone_val: str,
            *,
            add: bool,
        ) -> CommandResult:
            if not zone_val:
                return CommandResult(args, 2, "", "ERROR: missing zone argument\n")
            if zone_val not in zones_set and zone_val not in ("ANY", "HOST"):
                return CommandResult(args, 101, "", f"INVALID_ZONE: {zone_val}\n")
            pinfo = policies_map[pol_name]
            current = pinfo[key]
            assert isinstance(current, list)
            if add:
                if zone_val in ("ANY", "HOST"):
                    if any(item != zone_val for item in current):
                        return CommandResult(
                            args,
                            18,
                            "",
                            f"ZONE_CONFLICT: {zone_val} cannot coexist with other zones\n",
                        )
                elif "ANY" in current or "HOST" in current:
                    return CommandResult(
                        args,
                        18,
                        "",
                        "ZONE_CONFLICT: cannot add zone while ANY/HOST is present\n",
                    )
                if zone_val not in current:
                    current.append(zone_val)
                return CommandResult(args, 0, "success\n", "")
            if zone_val not in current:
                return CommandResult(args, 101, "", f"NOT_ENABLED: {zone_val}\n")
            current.remove(zone_val)
            return CommandResult(args, 0, "success\n", "")

        def _dispatch_firewalld(args: tuple[str, ...]) -> CommandResult:
            if args[0] == "systemctl":
                hook_res = _invoke_mutate_hooks(args)
                if hook_res is not None:
                    return hook_res
                return CommandResult(args, 0, "", "")

            if mode == "active" and args[0] == "firewall-offline-cmd":
                return CommandResult(
                    args, 2, "", "ERROR: firewall-offline-cmd disallowed in active mode\n"
                )
            if mode == "offline" and args[0] == "firewall-cmd":
                return CommandResult(
                    args, 2, "", "ERROR: firewall-cmd disallowed in offline mode\n"
                )
            if args[0] not in ("firewall-cmd", "firewall-offline-cmd"):
                return CommandResult(args, 2, "", f"ERROR: unsupported command {args[0]}\n")

            raw_args = args[1:]
            perm_count = sum(1 for tok in raw_args if tok == "--permanent")
            if perm_count > 1:
                return CommandResult(args, 2, "", "ERROR: duplicate --permanent flag\n")
            has_perm = perm_count == 1
            if mode == "offline" and has_perm:
                return CommandResult(
                    args, 2, "", "ERROR: --permanent is invalid for firewall-offline-cmd\n"
                )
            rest = tuple(tok for tok in raw_args if tok != "--permanent")
            if not rest:
                return CommandResult(args, 2, "", "ERROR: missing firewalld subcommand\n")

            if rest in (("--state",), ("--get-active-zones",), ("--reload",)):
                if mode == "offline":
                    return CommandResult(
                        args, 2, "", f"ERROR: {rest[0]} invalid for firewall-offline-cmd\n"
                    )
                if has_perm:
                    return CommandResult(
                        args, 2, "", f"ERROR: --permanent invalid with {rest[0]}\n"
                    )
                if rest == ("--state",):
                    return CommandResult(args, 0, "running\n", "")
                if rest == ("--get-active-zones",):
                    return CommandResult(args, 0, active_zones_stdout, "")
                hook_res = _invoke_mutate_hooks(args)
                return hook_res if hook_res is not None else CommandResult(args, 0, "success\n", "")

            if rest == ("--get-default-zone",):
                if mode == "active" and has_perm:
                    return CommandResult(
                        args, 2, "", "ERROR: --permanent invalid with --get-default-zone\n"
                    )
                return CommandResult(args, 0, f"{default_zone}\n", "")

            if len(rest) == 1 and rest[0].startswith("--get-zone-of-interface="):
                nic_name = rest[0].split("=", 1)[1]
                if not nic_name:
                    return CommandResult(args, 2, "", "ERROR: empty interface name\n")
                if mode == "active" and not has_perm:
                    if nic_name == "eth0" and runtime_nic_zone is not None:
                        return CommandResult(args, 0, f"{runtime_nic_zone}\n", "")
                    return CommandResult(args, 2, "", "no zone\n")
                bound = _find_iface_zone(nic_name)
                if bound is not None:
                    return CommandResult(args, 0, f"{bound}\n", "")
                return CommandResult(args, 2, "", "no zone\n")

            # All remaining subcommands require --permanent in active mode.
            if mode == "active" and not has_perm:
                return CommandResult(
                    args, 2, "", f"ERROR: --permanent required for {' '.join(args)}\n"
                )

            if rest == ("--get-zones",):
                return CommandResult(args, 0, " ".join(sorted(zones_set)) + "\n", "")

            if rest == ("--get-policies",):
                return CommandResult(args, 0, " ".join(sorted(policies_map)) + "\n", "")

            if len(rest) == 1 and rest[0].startswith("--new-zone="):
                zone_name = rest[0].split("=", 1)[1]
                if not zone_name:
                    return CommandResult(args, 2, "", "ERROR: empty zone name\n")
                hook_res = _invoke_mutate_hooks(args)
                if hook_res is not None:
                    return hook_res
                if zone_name in zones_set:
                    return CommandResult(args, 26, "", f"NAME_CONFLICT: {zone_name}\n")
                zones_set.add(zone_name)
                rich_rules_map.setdefault(zone_name, set())
                ports_map.setdefault(zone_name, set())
                ifaces_map.setdefault(zone_name, set())
                return CommandResult(args, 0, "success\n", "")

            if len(rest) == 1 and rest[0].startswith("--new-policy="):
                pol_name = rest[0].split("=", 1)[1]
                if not pol_name:
                    return CommandResult(args, 2, "", "ERROR: empty policy name\n")
                hook_res = _invoke_mutate_hooks(args)
                if hook_res is not None:
                    return hook_res
                if pol_name in policies_map:
                    return CommandResult(args, 26, "", f"NAME_CONFLICT: {pol_name}\n")
                policies_map[pol_name] = {
                    "target": "CONTINUE",
                    "ingress_zones": [],
                    "egress_zones": [],
                }
                return CommandResult(args, 0, "success\n", "")

            if len(rest) == 1 and rest[0].startswith("--info-policy="):
                pol_name = rest[0].split("=", 1)[1]
                if pol_name not in policies_map:
                    return CommandResult(args, 123, "", f"INVALID_POLICY: {pol_name}\n")
                pinfo = policies_map[pol_name]
                in_list = pinfo["ingress_zones"]
                eg_list = pinfo["egress_zones"]
                assert isinstance(in_list, list) and isinstance(eg_list, list)
                in_line = f"  ingress-zones: {' '.join(in_list)}".rstrip()
                eg_line = f"  egress-zones: {' '.join(eg_list)}".rstrip()
                stdout = (
                    f"{pol_name}\n"
                    f"  priority: -1\n"
                    f"  target: {pinfo['target']}\n"
                    f"{in_line}\n"
                    f"{eg_line}\n"
                )
                return CommandResult(args, 0, stdout, "")

            if len(rest) == 2 and rest[0].startswith("--zone="):
                zone_name = rest[0].split("=", 1)[1]
                if zone_name not in zones_set:
                    return CommandResult(args, 101, "", f"INVALID_ZONE: {zone_name}\n")
                op = rest[1]
                if op.startswith("--query-rich-rule="):
                    val = op.split("=", 1)[1]
                    present = val in rich_rules_map.get(zone_name, set())
                    return CommandResult(args, 0 if present else 1, "yes\n" if present else "no\n", "")
                if op.startswith("--add-rich-rule="):
                    val = op.split("=", 1)[1]
                    if not val:
                        return CommandResult(args, 2, "", "ERROR: empty rich rule\n")
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    rich_rules_map.setdefault(zone_name, set()).add(val)
                    return CommandResult(args, 0, "success\n", "")
                if op.startswith("--query-port="):
                    val = op.split("=", 1)[1]
                    present = val in ports_map.get(zone_name, set())
                    return CommandResult(args, 0 if present else 1, "yes\n" if present else "no\n", "")
                if op.startswith("--add-port="):
                    val = op.split("=", 1)[1]
                    if not val:
                        return CommandResult(args, 2, "", "ERROR: empty port\n")
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    ports_map.setdefault(zone_name, set()).add(val)
                    return CommandResult(args, 0, "success\n", "")
                if op.startswith("--query-interface="):
                    val = op.split("=", 1)[1]
                    present = val in ifaces_map.get(zone_name, set())
                    return CommandResult(args, 0 if present else 1, "yes\n" if present else "no\n", "")
                if op.startswith("--add-interface="):
                    val = op.split("=", 1)[1]
                    if not val:
                        return CommandResult(args, 2, "", "ERROR: empty interface\n")
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    existing_bound = _find_iface_zone(val)
                    if existing_bound is not None and existing_bound != zone_name:
                        return CommandResult(
                            args,
                            18,
                            "",
                            f"ZONE_CONFLICT: '{val}' already bound to '{existing_bound}'\n",
                        )
                    ifaces_map.setdefault(zone_name, set()).add(val)
                    return CommandResult(args, 0, "success\n", "")
                if op.startswith("--change-interface="):
                    val = op.split("=", 1)[1]
                    if not val:
                        return CommandResult(args, 2, "", "ERROR: empty interface\n")
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    for members in ifaces_map.values():
                        members.discard(val)
                    ifaces_map.setdefault(zone_name, set()).add(val)
                    return CommandResult(args, 0, "success\n", "")
                return CommandResult(args, 2, "", f"ERROR: unsupported zone option '{op}'\n")

            if len(rest) == 2 and rest[0].startswith("--policy="):
                pol_name = rest[0].split("=", 1)[1]
                if pol_name not in policies_map:
                    return CommandResult(args, 123, "", f"INVALID_POLICY: {pol_name}\n")
                pinfo = policies_map[pol_name]
                op = rest[1]
                if op.startswith("--query-ingress-zone="):
                    val = op.split("=", 1)[1]
                    in_list = pinfo["ingress_zones"]
                    assert isinstance(in_list, list)
                    present = val in in_list
                    return CommandResult(args, 0 if present else 1, "yes\n" if present else "no\n", "")
                if op.startswith("--add-ingress-zone="):
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    return _mutate_policy_zones(
                        args, pol_name, "ingress_zones", op.split("=", 1)[1], add=True
                    )
                if op.startswith("--remove-ingress-zone="):
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    return _mutate_policy_zones(
                        args, pol_name, "ingress_zones", op.split("=", 1)[1], add=False
                    )
                if op.startswith("--query-egress-zone="):
                    val = op.split("=", 1)[1]
                    eg_list = pinfo["egress_zones"]
                    assert isinstance(eg_list, list)
                    present = val in eg_list
                    return CommandResult(args, 0 if present else 1, "yes\n" if present else "no\n", "")
                if op.startswith("--add-egress-zone="):
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    return _mutate_policy_zones(
                        args, pol_name, "egress_zones", op.split("=", 1)[1], add=True
                    )
                if op.startswith("--remove-egress-zone="):
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    return _mutate_policy_zones(
                        args, pol_name, "egress_zones", op.split("=", 1)[1], add=False
                    )
                if op.startswith("--set-target="):
                    target_val = op.split("=", 1)[1].upper()
                    if target_val not in {"ACCEPT", "CONTINUE", "DROP", "REJECT", "DEFAULT"}:
                        return CommandResult(args, 2, "", f"INVALID_TARGET: {target_val}\n")
                    hook_res = _invoke_mutate_hooks(args)
                    if hook_res is not None:
                        return hook_res
                    pinfo["target"] = target_val
                    return CommandResult(args, 0, "success\n", "")
                return CommandResult(args, 2, "", f"ERROR: unsupported policy option '{op}'\n")

            return CommandResult(args, 2, "", f"ERROR: invalid firewalld arguments: {' '.join(args)}\n")

        responses: dict[tuple[str, ...], CommandResult | Exception | Callable[..., CommandResult]] = {
            ("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", ""),
        }
        runner = MockRunner(which_map=which_map, responses=responses)
        orig_run = runner.run

        def _custom_run(
            args: Sequence[str],
            *,
            input_text: str | None = None,
            check: bool = True,
            env: Mapping[str, str] | None = None,
            redact_input: bool = False,
            stream_to_stderr: object | None = None,
        ) -> CommandResult:
            args_tuple = tuple(args)
            if (
                args_tuple
                and args_tuple not in runner._sticky
                and not runner._queues.get(args_tuple)
                and args_tuple[0] in ("firewall-cmd", "firewall-offline-cmd", "systemctl")
            ):
                runner.calls.append(
                    RecordedCall(
                        args=args_tuple,
                        input_text=input_text,
                        check=check,
                        env=dict(env) if env is not None else None,
                        redact_input=redact_input,
                    )
                )
                result = _dispatch_firewalld(args_tuple)
                if check and result.returncode != 0:
                    raise ExecutionError(
                        f"Command '{' '.join(args_tuple)}' failed with exit code {result.returncode}: "
                        f"{result.stderr}"
                    )
                return result
            return orig_run(
                args,
                input_text=input_text,
                check=check,
                env=env,
                redact_input=redact_input,
                stream_to_stderr=stream_to_stderr,
            )

        runner.run = _custom_run  # type: ignore[method-assign]
        return runner

    @staticmethod
    def _make_active_runner(
        *,
        default_zone: str = "public",
        active_zones_stdout: str = "public (default)\n  interfaces: eth0\ndmz\n  interfaces: eth1\n",
        runtime_nic_zone: str | None = "public",
        perm_nic_zone: str | None = "public",
        existing_zones: str = "public dmz trusted",
        existing_policies: str = "allow-host-ipv6",
        policy_states: Mapping[str, Mapping[str, object]] | None = None,
        zone_interfaces: Mapping[str, Sequence[str]] | None = None,
        zone_rich_rules: Mapping[str, Sequence[str]] | None = None,
        zone_ports: Mapping[str, Sequence[str]] | None = None,
        with_selinux: bool = True,
        on_mutate: Callable[[tuple[str, ...]], CommandResult | None] | None = None,
    ) -> MockRunner:
        return TestFirewalldApplyAndRollback._make_firewalld_runner(
            mode="active",
            default_zone=default_zone,
            active_zones_stdout=active_zones_stdout,
            runtime_nic_zone=runtime_nic_zone,
            perm_nic_zone=perm_nic_zone,
            existing_zones=existing_zones,
            existing_policies=existing_policies,
            policy_states=policy_states,
            zone_interfaces=zone_interfaces,
            zone_rich_rules=zone_rich_rules,
            zone_ports=zone_ports,
            with_selinux=with_selinux,
            on_mutate=on_mutate,
        )

    @staticmethod
    def _make_offline_runner(
        *,
        default_zone: str = "public",
        ext_nic_zone: str | None = "public",
        existing_zones: str = "public dmz trusted",
        existing_policies: str = "",
        policy_states: Mapping[str, Mapping[str, object]] | None = None,
        zone_interfaces: Mapping[str, Sequence[str]] | None = None,
        zone_rich_rules: Mapping[str, Sequence[str]] | None = None,
        zone_ports: Mapping[str, Sequence[str]] | None = None,
        with_selinux: bool = False,
        target_fwd_dir: Path | None = None,
        simulate_xml: bool = False,
        fail_cmd: tuple[str, ...] | None = None,
        on_mutate: Callable[[tuple[str, ...]], CommandResult | None] | None = None,
    ) -> MockRunner:
        return TestFirewalldApplyAndRollback._make_firewalld_runner(
            mode="offline",
            default_zone=default_zone,
            runtime_nic_zone=None,
            perm_nic_zone=ext_nic_zone,
            existing_zones=existing_zones,
            existing_policies=existing_policies,
            policy_states=policy_states,
            zone_interfaces=zone_interfaces,
            zone_rich_rules=zone_rich_rules,
            zone_ports=zone_ports,
            with_selinux=with_selinux,
            target_fwd_dir=target_fwd_dir,
            simulate_xml=simulate_xml,
            fail_cmd=fail_cmd,
            on_mutate=on_mutate,
        )

    def test_firewalld_name_derivation_and_preview_apply_match(self) -> None:
        # Standard short names vs boundary lengths and ./+ sanitization.
        self.assertEqual(_derive_firewalld_names("wg0"), ("wg-setup-wg0", "wg-fwd-wg0"))
        self.assertEqual(
            _derive_firewalld_names("wg123456"),
            ("wg-setup-wg123456", "wg-fwd-wg123456"),
        )
        zone_9, policy_9 = _derive_firewalld_names("wg1234567")
        self.assertTrue(zone_9.startswith("wgz-"))
        self.assertEqual(policy_9, "wg-fwd-wg1234567")
        self.assertLessEqual(len(zone_9), 17)
        self.assertLessEqual(len(policy_9), 17)

        samples = [
            "wg0",
            "wg123456",
            "wg1234567",
            "wg.0",
            "wg+0",
            "wg-0",
            "a.b+c",
            "a.....",
            "wg0123456789012",
            "wg_long_name_01",
            "wg_long_name_02",
            "wgz-wg-0",
        ]
        derived_zones: dict[str, str] = {}
        derived_policies: dict[str, str] = {}
        for iface in samples:
            zone_name, policy_name = _derive_firewalld_names(iface)
            self.assertLessEqual(len(zone_name), 17)
            self.assertLessEqual(len(policy_name), 17)
            self.assertRegex(zone_name, r"^[a-zA-Z0-9_-]+$")
            self.assertRegex(policy_name, r"^[a-zA-Z0-9_-]+$")
            self.assertNotEqual(zone_name, policy_name)
            derived_zones[iface] = zone_name
            derived_policies[iface] = policy_name

        # Distinct interfaces must not collide with each other or across zone/policy namespaces.
        self.assertEqual(len(set(derived_zones.values())), len(samples))
        self.assertEqual(len(set(derived_policies.values())), len(samples))
        self.assertTrue(set(derived_zones.values()).isdisjoint(set(derived_policies.values())))

        # Rich rule helper format.
        self.assertEqual(
            _build_firewalld_ssh_rich_rule(2222),
            'rule priority="-32768" port port="2222" protocol="tcp" accept',
        )

        # Preview commands match mutating commands emitted by _apply_firewalld 100%.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            iface = "wg.0"
            state = FirewallState(
                FirewallBackend.FIREWALLD,
                has_ufw=False,
                has_nft=True,
                has_iptables=False,
                has_ip6tables=False,
                has_firewalld=True,
                firewalld_active=True,
                firewalld_default_zone="public",
                firewalld_active_zones={"public": ["eth0"], "dmz": []},
            )
            plan = FirewallManager.plan_rules(
                state, [2222, 22], 51820, iface, "eth0", os_family="rhel"
            )
            runner = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0\ndmz\n  sources: 10.0.0.0/8\n",
                runtime_nic_zone="public",
                with_selinux=False,
            )
            system = _make_system(root, runner, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(system, plan, root / "snap")
            mutating_calls = [
                list(c.args) for c in runner.calls if self._is_mutating_firewalld_call(c.args)
            ]
            expected_from_preview = [shlex.split(line) for line in plan.commands_preview]
            self.assertEqual(mutating_calls, expected_from_preview)

    def test_active_firewalld_apply_snapshot_and_permission_preserving_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fwd_dir = SystemPaths.under_root(root).firewalld_dir
            zones_dir = fwd_dir / "zones"
            services_dir = fwd_dir / "services"
            zones_dir.mkdir(parents=True, exist_ok=True)
            services_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(fwd_dir, 0o750)
            os.chmod(zones_dir, 0o750)
            os.chmod(services_dir, 0o750)

            conf_bytes = b"# pre-existing firewalld.conf\nDefaultZone=public\n"
            pub_xml_bytes = b"<!-- pre \xff raw-byte -->\n<zone><service name='ssh'/></zone>\n"
            pub_old_bytes = b"<zone><service name='dhcpv6-client'/></zone>\n"
            svc_bytes = b"<service><short>custom</short></service>\n"

            (fwd_dir / "firewalld.conf").write_bytes(conf_bytes)
            os.chmod(fwd_dir / "firewalld.conf", 0o644)
            (zones_dir / "public.xml").write_bytes(pub_xml_bytes)
            os.chmod(zones_dir / "public.xml", 0o644)
            (zones_dir / "public.xml.old").write_bytes(pub_old_bytes)
            os.chmod(zones_dir / "public.xml.old", 0o640)
            (services_dir / "custom.xml").write_bytes(svc_bytes)
            os.chmod(services_dir / "custom.xml", 0o644)

            def _simulate_firewall_cmd_mutation(args: tuple[str, ...]) -> CommandResult:
                if args == ("firewall-cmd", "--permanent", "--zone=public", "--add-port=51820/udp"):
                    (zones_dir / "public.xml").write_bytes(b"<zone>mutated</zone>\n")
                    os.chmod(zones_dir / "public.xml", 0o600)
                    os.chmod(zones_dir, 0o700)
                    os.chmod(fwd_dir, 0o700)
                    (fwd_dir / "firewalld.conf").write_bytes(b"DefaultZone=mutated\n")
                elif args == ("firewall-cmd", "--permanent", "--zone=trusted", "--add-port=51820/udp"):
                    (zones_dir / "trusted.xml.old").write_bytes(b"<zone>old</zone>\n")
                elif args == ("firewall-cmd", "--permanent", "--new-zone=wg-setup-wg0"):
                    (zones_dir / "wg-setup-wg0.xml").write_bytes(b"<zone>wg0</zone>\n")
                elif args == ("firewall-cmd", "--permanent", "--new-policy=wg-fwd-wg0"):
                    policies_dir = fwd_dir / "policies"
                    policies_dir.mkdir(mode=0o755, exist_ok=True)
                    (policies_dir / "wg-fwd-wg0.xml").write_bytes(b"<policy>fwd</policy>\n")
                    (policies_dir / "wg-fwd-wg0.xml.old").write_bytes(b"<policy>old</policy>\n")
                return CommandResult(args, 0, "success\n", "")

            runner = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0\ntrusted\n  sources: 10.0.0.0/8\n",
                runtime_nic_zone="public",
                existing_zones="public trusted",
                with_selinux=True,
                on_mutate=_simulate_firewall_cmd_mutation,
            )
            system = _make_system(root, runner, os_id="rocky", os_version="9.4")
            plan = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22, 2222],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
                os_family="rhel",
            )
            snap_dir = root / "snap_active"
            err_buf = io.StringIO()
            undo = FirewallManager.apply_with_rollback(
                system, plan, snap_dir, stderr=err_buf
            )
            self.assertEqual(err_buf.getvalue(), "")
            self.assertTrue(undo.reversible)

            # Snapshot directory is 0700 and all manifest/blob files are 0600.
            self.assertEqual(stat.S_IMODE(snap_dir.stat().st_mode), 0o700)
            manifest_path = snap_dir / "firewalld_manifest.json"
            self.assertTrue(manifest_path.is_file())
            self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o600)
            blobs = sorted(snap_dir.glob("fwd_*.bak"))
            self.assertEqual(len(blobs), 3)
            for blob in blobs:
                self.assertEqual(stat.S_IMODE(blob.stat().st_mode), 0o600)

            apply_cmds = [c.args for c in runner.calls]
            self.assertFalse(any("firewall-offline-cmd" in cmd for cmd in apply_cmds))
            for call in runner.calls:
                self.assertEqual(call.env, {"LC_ALL": "C"})
            restorecon_idx = apply_cmds.index(("restorecon", "-R", str(fwd_dir)))
            reload_idx = apply_cmds.index(("firewall-cmd", "--reload"))
            self.assertLess(restorecon_idx, reload_idx)
            self.assertEqual(apply_cmds[-1], ("firewall-cmd", "--reload"))

            # Rollback preserves pre-existing content + modes (0750/0644/0640), cleans new files,
            # removes empty new policies/, leaves services/custom.xml untouched, runs restorecon
            # ONLY on restored existing files, and runs firewall-cmd --reload LAST.
            runner.calls.clear()
            assert undo.undo_fn is not None
            undo.undo_fn()
            self.assertEqual(err_buf.getvalue(), "")

            self.assertEqual((fwd_dir / "firewalld.conf").read_bytes(), conf_bytes)
            self.assertEqual((zones_dir / "public.xml").read_bytes(), pub_xml_bytes)
            self.assertEqual((zones_dir / "public.xml.old").read_bytes(), pub_old_bytes)
            self.assertEqual((services_dir / "custom.xml").read_bytes(), svc_bytes)
            self.assertEqual(stat.S_IMODE(fwd_dir.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(zones_dir.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE((fwd_dir / "firewalld.conf").stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE((zones_dir / "public.xml").stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE((zones_dir / "public.xml.old").stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE((services_dir / "custom.xml").stat().st_mode), 0o644)

            self.assertFalse((zones_dir / "wg-setup-wg0.xml").exists())
            self.assertFalse((zones_dir / "trusted.xml.old").exists())
            self.assertFalse((fwd_dir / "policies").exists())

            rb_cmds = [c.args for c in runner.calls]
            restorecon_calls = [cmd for cmd in rb_cmds if cmd[0] == "restorecon"]
            self.assertEqual(len(restorecon_calls), 1)
            restorecon_targets = set(restorecon_calls[0][1:])
            self.assertNotIn("-R", restorecon_targets)
            self.assertEqual(
                restorecon_targets,
                {
                    str(fwd_dir / "firewalld.conf"),
                    str(zones_dir / "public.xml"),
                    str(zones_dir / "public.xml.old"),
                },
            )
            self.assertEqual(rb_cmds[-1], ("firewall-cmd", "--reload"))

            # Non-empty newly created policies/ and disappeared pre-existing dir preserve 0750 mode.
            def _mutate_with_dir_loss(args: tuple[str, ...]) -> CommandResult:
                if args == ("firewall-cmd", "--permanent", "--new-zone=wg-setup-wg0"):
                    (zones_dir / "public.xml").unlink()
                    (zones_dir / "public.xml.old").unlink()
                    zones_dir.rmdir()
                elif args == ("firewall-cmd", "--permanent", "--new-policy=wg-fwd-wg0"):
                    pol = fwd_dir / "policies"
                    pol.mkdir(mode=0o700, exist_ok=True)
                    (pol / "keep.txt").write_text("unrelated\n", encoding="utf-8")
                    (pol / "wg-fwd-wg0.xml").write_text("<policy/>\n", encoding="utf-8")
                return CommandResult(args, 0, "success\n", "")

            runner2 = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0\n",
                with_selinux=False,
                on_mutate=_mutate_with_dir_loss,
            )
            sys2 = _make_system(root, runner2, os_id="rocky", os_version="9.4")
            undo2 = FirewallManager.apply_with_rollback(sys2, plan, root / "snap_dir_loss")
            assert undo2.undo_fn is not None
            undo2.undo_fn()
            self.assertTrue(zones_dir.is_dir())
            self.assertEqual(stat.S_IMODE(zones_dir.stat().st_mode), 0o750)
            self.assertTrue((fwd_dir / "policies").is_dir())
            self.assertEqual(stat.S_IMODE((fwd_dir / "policies").stat().st_mode), 0o750)
            self.assertTrue((fwd_dir / "policies" / "keep.txt").is_file())
            self.assertFalse((fwd_dir / "policies" / "wg-fwd-wg0.xml").exists())

    def test_none_to_firewalld_offline_cmd_and_rollback_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fwd_dir = SystemPaths.under_root(root).firewalld_dir
            zones_dir = fwd_dir / "zones"
            zones_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(fwd_dir, 0o750)
            os.chmod(zones_dir, 0o750)
            (zones_dir / "public.xml").write_text("<zone>orig</zone>\n", encoding="utf-8")
            os.chmod(zones_dir / "public.xml", 0o644)

            def _make_local_offline_runner(
                *,
                target_fwd_dir: Path = fwd_dir,
                fail_cmd: tuple[str, ...] | None = None,
            ) -> MockRunner:
                return self._make_offline_runner(
                    default_zone="public",
                    ext_nic_zone="public",
                    existing_zones="public trusted",
                    with_selinux=True,
                    target_fwd_dir=target_fwd_dir,
                    simulate_xml=True,
                    fail_cmd=fail_cmd,
                )

            plan = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
                os_family="rhel",
            )

            # 1) Happy path + rollback ordering.
            runner1 = _make_local_offline_runner()
            sys1 = _make_system(root, runner1, os_id="fedora", os_version="40")
            undo1 = FirewallManager.apply_with_rollback(sys1, plan, root / "snap_off1")
            apply_cmds = [c.args for c in runner1.calls]
            self.assertFalse(any("--permanent" in arg for cmd in apply_cmds for arg in cmd))
            self.assertFalse(any(cmd[0] == "firewall-cmd" for cmd in apply_cmds))
            self.assertEqual(apply_cmds[-1], ("systemctl", "enable", "--now", "firewalld"))
            self.assertLess(
                apply_cmds.index(("restorecon", "-R", str(fwd_dir))),
                apply_cmds.index(("systemctl", "enable", "--now", "firewalld")),
            )

            runner1.calls.clear()
            assert undo1.undo_fn is not None
            undo1.undo_fn()
            rb_cmds = [c.args for c in runner1.calls]
            self.assertEqual(rb_cmds[0], ("systemctl", "disable", "--now", "firewalld"))
            self.assertEqual(rb_cmds[-1], ("restorecon", str(zones_dir / "public.xml")))
            self.assertFalse(any(cmd[0] == "firewall-cmd" for cmd in rb_cmds))
            self.assertEqual((zones_dir / "public.xml").read_text(encoding="utf-8"), "<zone>orig</zone>\n")
            self.assertEqual(stat.S_IMODE(fwd_dir.stat().st_mode), 0o750)
            self.assertFalse((zones_dir / "wg-setup-wg0.xml").exists())
            self.assertFalse((fwd_dir / "policies").exists())

            # 1b) Initially absent firewalld_dir: rollback removes empty dirs and skips restorecon.
            abs_root = root / "absent_fwd"
            abs_fwd_dir = SystemPaths.under_root(abs_root).firewalld_dir
            runner_abs = _make_local_offline_runner(target_fwd_dir=abs_fwd_dir)
            sys_abs = _make_system(abs_root, runner_abs, os_id="fedora", os_version="40")
            undo_abs = FirewallManager.apply_with_rollback(sys_abs, plan, abs_root / "snap_abs")
            runner_abs.calls.clear()
            assert undo_abs.undo_fn is not None
            undo_abs.undo_fn()
            self.assertFalse(abs_fwd_dir.exists())
            self.assertEqual(
                [c.args for c in runner_abs.calls],
                [("systemctl", "disable", "--now", "firewalld")],
            )

            # 2) Mid-apply failure BEFORE systemctl enable skips systemctl disable.
            runner2 = _make_local_offline_runner(
                fail_cmd=("firewall-offline-cmd", "--new-policy=wg-fwd-wg0")
            )
            sys2 = _make_system(root, runner2, os_id="fedora", os_version="40")
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(
                    sys2, plan, root / "snap_off2", register_undo=None
                )
            self.assertFalse(
                any(c.args == ("systemctl", "disable", "--now", "firewalld") for c in runner2.calls)
            )
            self.assertEqual((zones_dir / "public.xml").read_text(encoding="utf-8"), "<zone>orig</zone>\n")
            self.assertFalse((zones_dir / "wg-setup-wg0.xml").exists())

            # 3) Failure ON systemctl enable --now firewalld MUST invoke disable FIRST.
            runner3 = _make_local_offline_runner(
                fail_cmd=("systemctl", "enable", "--now", "firewalld")
            )
            sys3 = _make_system(root, runner3, os_id="fedora", os_version="40")
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(
                    sys3, plan, root / "snap_off3", register_undo=None
                )
            cmds3 = [c.args for c in runner3.calls]
            enable_idx = cmds3.index(("systemctl", "enable", "--now", "firewalld"))
            disable_idx = cmds3.index(("systemctl", "disable", "--now", "firewalld"))
            post_enable_restorecon = cmds3.index(
                ("restorecon", str(zones_dir / "public.xml")), enable_idx
            )
            self.assertLess(enable_idx, disable_idx)
            self.assertLess(disable_idx, post_enable_restorecon)

    def test_firewalld_egress_zone_fallback_input_union_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Active: runtime unbound -> permanent egress='dmz', union={dmz, public, trusted},
            #    excluding wg-setup-wg0 since not in active_zones and != egress.
            runner_perm = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth1\ntrusted\n  sources: 10.0.0.0/8\n",
                runtime_nic_zone=None,
                perm_nic_zone="dmz",
                with_selinux=False,
            )
            sys1 = _make_system(root / "perm_fb", runner_perm, os_id="rhel", os_version="9")
            plan_act = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            FirewallManager.apply_with_rollback(sys1, plan_act, root / "snap1")
            cmds1 = [c.args for c in runner_perm.calls]
            self.assertIn(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--add-egress-zone=dmz"),
                cmds1,
            )
            port_zones1 = [
                arg.split("=", 1)[1]
                for cmd in cmds1
                if "--add-port=51820/udp" in cmd
                for arg in cmd
                if arg.startswith("--zone=")
            ]
            self.assertEqual(port_zones1, ["dmz", "public", "trusted"])

            # 2) Active: both runtime and permanent unbound -> falls back to default_zone='FedoraServer'.
            runner_def = self._make_active_runner(
                default_zone="FedoraServer",
                active_zones_stdout="FedoraServer (default)\n  interfaces: lo\n",
                runtime_nic_zone=None,
                perm_nic_zone=None,
                existing_zones="FedoraServer public",
                with_selinux=False,
            )
            sys2 = _make_system(root / "def_fb", runner_def, os_id="fedora", os_version="40")
            FirewallManager.apply_with_rollback(sys2, plan_act, root / "snap2")
            self.assertIn(
                (
                    "firewall-cmd",
                    "--permanent",
                    "--policy=wg-fwd-wg0",
                    "--add-egress-zone=FedoraServer",
                ),
                [c.args for c in runner_def.calls],
            )

            # 3) Active: wg-setup-wg0 IS already in active_zones -> kept in input_zones.
            runner_inc = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0\nwg-setup-wg0\n  interfaces: wg0\n",
                runtime_nic_zone="public",
                existing_zones="public wg-setup-wg0",
                zone_interfaces={"public": ["eth0"], "wg-setup-wg0": ["wg0"]},
                with_selinux=False,
            )
            sys3 = _make_system(root / "inc_wg", runner_inc, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys3, plan_act, root / "snap3")
            port_zones3 = [
                arg.split("=", 1)[1]
                for c in runner_inc.calls
                if "--add-port=51820/udp" in c.args
                for arg in c.args
                if arg.startswith("--zone=")
            ]
            self.assertEqual(port_zones3, ["public", "wg-setup-wg0"])

            # 4) Active: runtime + perm + default all fail -> ExecutionError BEFORE mutations.
            runner_err1 = self._make_active_runner(
                runtime_nic_zone=None,
                perm_nic_zone=None,
                with_selinux=False,
            )
            runner_err1.set_response(
                ("firewall-cmd", "--get-default-zone"),
                CommandResult(("firewall-cmd", "--get-default-zone"), 1, "", "dbus error"),
            )
            sys_err1 = _make_system(root / "err1", runner_err1, os_id="rhel", os_version="9")
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(sys_err1, plan_act, root / "snap_err1")
            self.assertFalse(
                any(self._is_mutating_firewalld_call(c.args) for c in runner_err1.calls)
            )

            # 5) Active: --get-active-zones rc != 0 -> ExecutionError BEFORE mutations.
            runner_err2 = self._make_active_runner(with_selinux=False)
            runner_err2.set_response(
                ("firewall-cmd", "--get-active-zones"),
                CommandResult(("firewall-cmd", "--get-active-zones"), 1, "", "failed"),
            )
            sys_err2 = _make_system(root / "err2", runner_err2, os_id="rhel", os_version="9")
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(sys_err2, plan_act, root / "snap_err2")
            self.assertFalse(
                any(self._is_mutating_firewalld_call(c.args) for c in runner_err2.calls)
            )

            # 6) Offline: egress='external' != default='public' -> union=['external', 'public'];
            #    fallback to default='public' when unbound; error when both fail.
            plan_off = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            runner_off1 = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone="external",
                existing_zones="external public",
                with_selinux=False,
            )
            sys_off1 = _make_system(root / "off1", runner_off1, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys_off1, plan_off, root / "snap_off1")
            off_cmds1 = [c.args for c in runner_off1.calls]
            self.assertIn(
                ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--add-egress-zone=external"),
                off_cmds1,
            )
            off_port_zones = [
                arg.split("=", 1)[1]
                for cmd in off_cmds1
                if "--add-port=51820/udp" in cmd
                for arg in cmd
                if arg.startswith("--zone=")
            ]
            self.assertEqual(off_port_zones, ["external", "public"])

            # Realistic unbound rc=2 -> falls back to default_zone='public'.
            runner_off_fb = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone=None,
                existing_zones="public",
                with_selinux=False,
            )
            sys_off_fb = _make_system(root / "off_fb", runner_off_fb, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys_off_fb, plan_off, root / "snap_off_fb")
            self.assertIn(
                ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--add-egress-zone=public"),
                [c.args for c in runner_off_fb.calls],
            )

            # Defensive fallback when malformed rc=0 stdout ("no zone\n") is returned.
            runner_off_malformed = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone=None,
                existing_zones="public",
                with_selinux=False,
            )
            runner_off_malformed.set_response(
                ("firewall-offline-cmd", "--get-zone-of-interface=eth0"),
                CommandResult((), 0, "no zone\n", ""),
            )
            sys_off_malformed = _make_system(
                root / "off_malformed", runner_off_malformed, os_id="rhel", os_version="9"
            )
            FirewallManager.apply_with_rollback(
                sys_off_malformed, plan_off, root / "snap_off_malformed"
            )
            self.assertIn(
                ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--add-egress-zone=public"),
                [c.args for c in runner_off_malformed.calls],
            )

            runner_off_err = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone=None,
                existing_zones="public",
                with_selinux=False,
            )
            runner_off_err.set_response(
                ("firewall-offline-cmd", "--get-default-zone"),
                CommandResult((), 1, "", "err"),
            )
            sys_off_err = _make_system(root / "off_err", runner_off_err, os_id="rhel", os_version="9")
            with self.assertRaises(ExecutionError):
                FirewallManager.apply_with_rollback(sys_off_err, plan_off, root / "snap_off_err")
            self.assertFalse(
                any(self._is_mutating_firewalld_call(c.args) for c in runner_off_err.calls)
            )

    def test_firewalld_init_force_idempotency_and_change_interface(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rich_rule = _build_firewalld_ssh_rich_rule(22)
            plan = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )

            # 1) Full idempotency: everything pre-exists -> skips all add/new/set commands except reload.
            runner1 = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0\nwg-setup-wg0\n  interfaces: wg0\n",
                existing_zones="public wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"public": ["eth0"], "wg-setup-wg0": ["wg0"]},
                zone_rich_rules={"public": [rich_rule], "wg-setup-wg0": [rich_rule]},
                zone_ports={"public": ["51820/udp"], "wg-setup-wg0": ["51820/udp"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "ACCEPT",
                        "ingress_zones": ["wg-setup-wg0"],
                        "egress_zones": ["public"],
                    }
                },
                with_selinux=False,
            )

            sys1 = _make_system(root / "idem", runner1, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys1, plan, root / "snap1")
            mutating1 = [c.args for c in runner1.calls if self._is_mutating_firewalld_call(c.args)]
            self.assertEqual(mutating1, [("firewall-cmd", "--reload")])

            # 2) wg0 previously bound to 'public' + stale policy target CONTINUE -> uses --change-interface
            #    and updates target to ACCEPT.
            runner2 = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0 wg0\n",
                existing_zones="public wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"public": ["eth0", "wg0"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "continue",
                        "ingress_zones": ["wg-setup-wg0"],
                        "egress_zones": ["public"],
                    }
                },
                with_selinux=False,
            )
            runner2.set_response(
                ("firewall-cmd", "--permanent", "--info-policy=wg-fwd-wg0"),
                CommandResult(
                    (),
                    0,
                    "wg-fwd-wg0\n  Target: continue\n  ingress-zones: wg-setup-wg0\n  egress-zones: public\n",
                    "",
                ),
            )
            sys2 = _make_system(root / "rebind", runner2, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys2, plan, root / "snap2")
            cmds2 = [c.args for c in runner2.calls]
            self.assertIn(
                ("firewall-cmd", "--permanent", "--zone=wg-setup-wg0", "--change-interface=wg0"),
                cmds2,
            )
            self.assertNotIn(
                ("firewall-cmd", "--permanent", "--zone=wg-setup-wg0", "--add-interface=wg0"),
                cmds2,
            )
            self.assertIn(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--set-target=ACCEPT"),
                cmds2,
            )

            # 3) Active stale policy zones (ext_nic moved public -> dmz, stale ingress trusted)
            #    while target=ACCEPT: removes stale zones before add, skips --set-target, single --info-policy.
            runner3 = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="dmz\n  interfaces: eth0\npublic (default)\n",
                runtime_nic_zone="dmz",
                perm_nic_zone="dmz",
                existing_zones="public dmz trusted wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"dmz": ["eth0"], "wg-setup-wg0": ["wg0"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "ACCEPT",
                        "ingress_zones": ["wg-setup-wg0", "trusted"],
                        "egress_zones": ["public"],
                    }
                },
                with_selinux=False,
            )
            sys3 = _make_system(root / "stale_zones", runner3, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys3, plan, root / "snap3")
            cmds3 = [c.args for c in runner3.calls]
            info_calls3 = [
                c for c in cmds3 if c == ("firewall-cmd", "--permanent", "--info-policy=wg-fwd-wg0")
            ]
            self.assertEqual(len(info_calls3), 1)
            info_idx3 = cmds3.index(("firewall-cmd", "--permanent", "--info-policy=wg-fwd-wg0"))
            rm_in_idx3 = cmds3.index(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--remove-ingress-zone=trusted")
            )
            rm_eg_idx3 = cmds3.index(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--remove-egress-zone=public")
            )
            add_eg_idx3 = cmds3.index(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--add-egress-zone=dmz")
            )
            self.assertLess(info_idx3, rm_in_idx3)
            self.assertLess(rm_in_idx3, rm_eg_idx3)
            self.assertLess(rm_eg_idx3, add_eg_idx3)
            self.assertNotIn(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--set-target=ACCEPT"),
                cmds3,
            )
            final_info3 = runner3.run(
                ["firewall-cmd", "--permanent", "--info-policy=wg-fwd-wg0"],
                check=True,
                env={"LC_ALL": "C"},
            )
            self.assertEqual(
                _parse_firewalld_policy_info(final_info3.stdout),
                ("ACCEPT", ["wg-setup-wg0"], ["dmz"]),
            )

            # 4) Active policy with pre-existing ANY/HOST removes them BEFORE adding specific zones.
            runner4 = self._make_active_runner(
                default_zone="public",
                active_zones_stdout="public (default)\n  interfaces: eth0\n",
                existing_zones="public wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"public": ["eth0"], "wg-setup-wg0": ["wg0"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "DROP",
                        "ingress_zones": ["ANY"],
                        "egress_zones": ["HOST"],
                    }
                },
                with_selinux=False,
            )
            sys4 = _make_system(root / "any_host", runner4, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys4, plan, root / "snap4")
            cmds4 = [c.args for c in runner4.calls]
            self.assertLess(
                cmds4.index(
                    ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--remove-ingress-zone=ANY")
                ),
                cmds4.index(
                    ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--add-ingress-zone=wg-setup-wg0")
                ),
            )
            self.assertLess(
                cmds4.index(
                    ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--remove-egress-zone=HOST")
                ),
                cmds4.index(
                    ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--add-egress-zone=public")
                ),
            )
            self.assertIn(
                ("firewall-cmd", "--permanent", "--policy=wg-fwd-wg0", "--set-target=ACCEPT"),
                cmds4,
            )
            final_info4 = runner4.run(
                ["firewall-cmd", "--permanent", "--info-policy=wg-fwd-wg0"],
                check=True,
                env={"LC_ALL": "C"},
            )
            self.assertEqual(
                _parse_firewalld_policy_info(final_info4.stdout),
                ("ACCEPT", ["wg-setup-wg0"], ["public"]),
            )

    def test_firewalld_offline_init_force_idempotency_change_interface_and_stale_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rich_rule = _build_firewalld_ssh_rich_rule(22)
            plan_off = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )

            # 1) Offline full idempotency: only systemctl enable --now firewalld is mutating.
            runner_idem = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone="public",
                existing_zones="public wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"public": ["eth0"], "wg-setup-wg0": ["wg0"]},
                zone_rich_rules={"public": [rich_rule], "wg-setup-wg0": [rich_rule]},
                zone_ports={"public": ["51820/udp"], "wg-setup-wg0": ["51820/udp"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "ACCEPT",
                        "ingress_zones": ["wg-setup-wg0"],
                        "egress_zones": ["public"],
                    }
                },
                with_selinux=False,
            )
            sys_idem = _make_system(root / "off_idem", runner_idem, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys_idem, plan_off, root / "snap_idem")
            cmds_idem = [c.args for c in runner_idem.calls]
            self.assertFalse(any("--permanent" in arg for cmd in cmds_idem for arg in cmd))
            self.assertFalse(any(cmd[0] == "firewall-cmd" for cmd in cmds_idem))
            mutating_idem = [c for c in cmds_idem if self._is_mutating_firewalld_call(c)]
            self.assertEqual(mutating_idem, [("systemctl", "enable", "--now", "firewalld")])

            # 2) Offline --change-interface=wg0 + stale policy zone (public -> dmz) while target=ACCEPT.
            runner_rebind = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone="dmz",
                existing_zones="public dmz wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"dmz": ["eth0"], "public": ["wg0"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "ACCEPT",
                        "ingress_zones": ["wg-setup-wg0"],
                        "egress_zones": ["public"],
                    }
                },
                with_selinux=False,
            )
            sys_rebind = _make_system(root / "off_rebind", runner_rebind, os_id="fedora", os_version="40")
            FirewallManager.apply_with_rollback(sys_rebind, plan_off, root / "snap_rebind")
            cmds_rebind = [c.args for c in runner_rebind.calls]
            self.assertIn(
                ("firewall-offline-cmd", "--zone=wg-setup-wg0", "--change-interface=wg0"),
                cmds_rebind,
            )
            self.assertNotIn(
                ("firewall-offline-cmd", "--zone=wg-setup-wg0", "--add-interface=wg0"),
                cmds_rebind,
            )
            self.assertLess(
                cmds_rebind.index(("firewall-offline-cmd", "--info-policy=wg-fwd-wg0")),
                cmds_rebind.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--remove-egress-zone=public")
                ),
            )
            self.assertLess(
                cmds_rebind.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--remove-egress-zone=public")
                ),
                cmds_rebind.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--add-egress-zone=dmz")
                ),
            )
            self.assertNotIn(
                ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--set-target=ACCEPT"),
                cmds_rebind,
            )
            info_rebind = runner_rebind.run(
                ["firewall-offline-cmd", "--info-policy=wg-fwd-wg0"],
                check=True,
                env={"LC_ALL": "C"},
            )
            self.assertEqual(
                _parse_firewalld_policy_info(info_rebind.stdout),
                ("ACCEPT", ["wg-setup-wg0"], ["dmz"]),
            )

            # 3) Offline stale ANY/HOST removal + stale target CONTINUE -> ACCEPT.
            runner_any = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone="dmz",
                existing_zones="public dmz wg-setup-wg0",
                existing_policies="wg-fwd-wg0",
                zone_interfaces={"dmz": ["eth0"], "wg-setup-wg0": ["wg0"]},
                policy_states={
                    "wg-fwd-wg0": {
                        "target": "CONTINUE",
                        "ingress_zones": ["ANY"],
                        "egress_zones": ["HOST"],
                    }
                },
                with_selinux=False,
            )
            sys_any = _make_system(root / "off_any", runner_any, os_id="rhel", os_version="9")
            FirewallManager.apply_with_rollback(sys_any, plan_off, root / "snap_any")
            cmds_any = [c.args for c in runner_any.calls]
            self.assertLess(
                cmds_any.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--remove-ingress-zone=ANY")
                ),
                cmds_any.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--add-ingress-zone=wg-setup-wg0")
                ),
            )
            self.assertLess(
                cmds_any.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--remove-egress-zone=HOST")
                ),
                cmds_any.index(
                    ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--add-egress-zone=dmz")
                ),
            )
            self.assertIn(
                ("firewall-offline-cmd", "--policy=wg-fwd-wg0", "--set-target=ACCEPT"),
                cmds_any,
            )

            # 4) Policy info parser edge cases & strict active/offline mock runner guard checks.
            parsed_edge = _parse_firewalld_policy_info(
                "wg-fwd-wg0\n"
                "  Target: reject\n"
                "  ingress-zones:\n"
                "  egress-zones: (none) public public bad$zone dmz\n"
                "  egress-zones: evil\x00zone\n"
                "  target: evil\x1b[31m\n"
            )
            self.assertEqual(parsed_edge, ("REJECT", [], ["public", "dmz"]))

            active_strict = self._make_active_runner(with_selinux=False)
            self.assertNotEqual(
                active_strict.run(["firewall-offline-cmd", "--get-zones"], check=False).returncode, 0
            )
            self.assertNotEqual(
                active_strict.run(["firewall-cmd", "--get-zones"], check=False).returncode, 0
            )
            self.assertNotEqual(
                active_strict.run(["firewall-cmd", "--permanent", "--bogus-flag"], check=False).returncode,
                0,
            )
            self.assertNotEqual(
                active_strict.run(["firewall-cmd", "--permanent", "--reload"], check=False).returncode, 0
            )

            offline_strict = self._make_offline_runner(with_selinux=False)
            self.assertNotEqual(
                offline_strict.run(["firewall-cmd", "--get-default-zone"], check=False).returncode, 0
            )
            self.assertNotEqual(
                offline_strict.run(
                    ["firewall-offline-cmd", "--permanent", "--get-zones"], check=False
                ).returncode,
                0,
            )
            self.assertNotEqual(
                offline_strict.run(["firewall-offline-cmd", "--unknown-flag"], check=False).returncode,
                0,
            )

    def test_firewalld_register_undo_timing_auto_rollback_and_exit_6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fwd_dir = SystemPaths.under_root(root).firewalld_dir
            zones_dir = fwd_dir / "zones"
            zones_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(fwd_dir, 0o750)
            os.chmod(zones_dir, 0o750)
            (zones_dir / "public.xml").write_text("<zone>orig</zone>\n", encoding="utf-8")

            plan_act = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=False,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )

            # 1) register_undo fires AFTER zone resolution probes and BEFORE first mutation.
            runner1 = self._make_active_runner(with_selinux=False)
            sys1 = _make_system(root, runner1, os_id="rhel", os_version="9")
            calls_at_register: list[tuple[str, ...]] = []
            registered: list[UndoAction] = []

            def _register(action: UndoAction) -> None:
                calls_at_register.extend(c.args for c in runner1.calls)
                registered.append(action)

            FirewallManager.apply_with_rollback(
                sys1, plan_act, root / "snap1", register_undo=_register
            )
            self.assertEqual(len(registered), 1)
            self.assertTrue(len(calls_at_register) >= 3)
            self.assertFalse(
                any(self._is_mutating_firewalld_call(cmd) for cmd in calls_at_register)
            )
            self.assertTrue(
                any(
                    self._is_mutating_firewalld_call(c.args)
                    for c in runner1.calls[len(calls_at_register):]
                )
            )

            # 2) register_undo=None auto-rolls back on mid-apply failure.
            def _fail_new_policy(args: tuple[str, ...]) -> CommandResult:
                if args == ("firewall-cmd", "--permanent", "--new-zone=wg-setup-wg0"):
                    (zones_dir / "wg-setup-wg0.xml").write_text("<zone>wg0</zone>\n", encoding="utf-8")
                elif args == ("firewall-cmd", "--permanent", "--new-policy=wg-fwd-wg0"):
                    return CommandResult(args, 1, "", "policy error")
                return CommandResult(args, 0, "success\n", "")

            runner2 = self._make_active_runner(with_selinux=False, on_mutate=_fail_new_policy)
            sys2 = _make_system(root, runner2, os_id="rhel", os_version="9")
            with self.assertRaises(ExecutionError) as ctx_auto:
                FirewallManager.apply_with_rollback(
                    sys2, plan_act, root / "snap2", register_undo=None
                )
            self.assertEqual(ctx_auto.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertFalse((zones_dir / "wg-setup-wg0.xml").exists())
            self.assertIn(("firewall-cmd", "--reload"), [c.args for c in runner2.calls])

            # 3) Active rollback reload failure -> ExitCode.ROLLBACK_FAILED (6) while XML still restored.
            runner3 = self._make_active_runner(with_selinux=False)
            sys3 = _make_system(root, runner3, os_id="rhel", os_version="9")
            undo3 = FirewallManager.apply_with_rollback(sys3, plan_act, root / "snap3")
            (zones_dir / "public.xml").write_text("<zone>dirty</zone>\n", encoding="utf-8")
            runner3.set_response(
                ("firewall-cmd", "--reload"),
                CommandResult(("firewall-cmd", "--reload"), 1, "", "reload failed"),
            )
            with self.assertRaises(ExecutionError) as ctx_rb_act:
                assert undo3.undo_fn is not None
                undo3.undo_fn()
            self.assertEqual(ctx_rb_act.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertEqual((zones_dir / "public.xml").read_text(encoding="utf-8"), "<zone>orig</zone>\n")

            # 4) Offline rollback systemctl disable failure -> still restores XML and raises ExitCode.ROLLBACK_FAILED (6).
            plan_off = FirewallPlan(
                target_backend=FirewallBackend.FIREWALLD,
                enabling_from_inactive=True,
                modify_firewall=True,
                ssh_ports=[22],
                wg_port=51820,
                iface="wg0",
                ext_nic="eth0",
                ipv6_enabled=False,
            )
            runner4 = self._make_offline_runner(
                default_zone="public",
                ext_nic_zone="public",
                existing_zones="public",
                with_selinux=False,
            )
            sys4 = _make_system(root, runner4, os_id="rhel", os_version="9")
            undo4 = FirewallManager.apply_with_rollback(sys4, plan_off, root / "snap4")
            (zones_dir / "public.xml").write_text("<zone>dirty_off</zone>\n", encoding="utf-8")
            runner4.set_response(
                ("systemctl", "disable", "--now", "firewalld"),
                CommandResult(("systemctl", "disable", "--now", "firewalld"), 1, "", "disable failed"),
            )
            with self.assertRaises(ExecutionError) as ctx_rb_off:
                assert undo4.undo_fn is not None
                undo4.undo_fn()
            self.assertEqual(ctx_rb_off.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertEqual((zones_dir / "public.xml").read_text(encoding="utf-8"), "<zone>orig</zone>\n")

            # 5) Self-rollback double failure preserves snapshot path with ExitCode.ROLLBACK_FAILED (6).
            runner5 = self._make_active_runner(with_selinux=False)
            runner5.queue_responses(
                ("firewall-cmd", "--reload"),
                [
                    CommandResult(("firewall-cmd", "--reload"), 1, "", "apply reload failed"),
                    CommandResult(("firewall-cmd", "--reload"), 1, "", "rb reload failed"),
                ],
            )
            sys5 = _make_system(root, runner5, os_id="rhel", os_version="9")
            snap5 = root / "snap5"
            with self.assertRaises(ExecutionError) as ctx_dbl:
                FirewallManager.apply_with_rollback(sys5, plan_act, snap5, register_undo=None)
            self.assertEqual(ctx_dbl.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIn(str(snap5), str(ctx_dbl.exception))

            # 6) Non-WgSetup exceptions (OSError, ValidationError) on systemctl disable or firewall-cmd --reload
            #    in _apply_firewalld rollback MUST still restore XML state and raise ExitCode.ROLLBACK_FAILED (6).
            for exc_factory in (
                lambda: OSError("systemd socket closed"),
                lambda: ValidationError("invalid rollback state"),
            ):
                runner_off_exc = self._make_offline_runner(
                    default_zone="public",
                    ext_nic_zone="public",
                    existing_zones="public",
                    target_fwd_dir=fwd_dir,
                    simulate_xml=True,
                    with_selinux=False,
                )
                sys_off_exc = _make_system(root, runner_off_exc, os_id="rhel", os_version="9")
                undo_off_exc = FirewallManager.apply_with_rollback(
                    sys_off_exc, plan_off, root / f"snap_off_exc_{type(exc_factory()).__name__}"
                )
                (zones_dir / "public.xml").write_text("<zone>dirty_exc</zone>\n", encoding="utf-8")
                runner_off_exc.set_response(
                    ("systemctl", "disable", "--now", "firewalld"),
                    exc_factory(),
                )
                with self.assertRaises(ExecutionError) as ctx_off_exc:
                    assert undo_off_exc.undo_fn is not None
                    undo_off_exc.undo_fn()
                self.assertEqual(ctx_off_exc.exception.exit_code, ExitCode.ROLLBACK_FAILED)
                self.assertEqual(
                    (zones_dir / "public.xml").read_text(encoding="utf-8"), "<zone>orig</zone>\n"
                )
                self.assertFalse((zones_dir / "wg-setup-wg0.xml").exists())

                runner_act_exc = self._make_active_runner(with_selinux=False)
                sys_act_exc = _make_system(root, runner_act_exc, os_id="rhel", os_version="9")
                undo_act_exc = FirewallManager.apply_with_rollback(
                    sys_act_exc, plan_act, root / f"snap_act_exc_{type(exc_factory()).__name__}"
                )
                (zones_dir / "public.xml").write_text("<zone>dirty_act</zone>\n", encoding="utf-8")
                runner_act_exc.set_response(("firewall-cmd", "--reload"), exc_factory())
                with self.assertRaises(ExecutionError) as ctx_act_exc:
                    assert undo_act_exc.undo_fn is not None
                    undo_act_exc.undo_fn()
                self.assertEqual(ctx_act_exc.exception.exit_code, ExitCode.ROLLBACK_FAILED)
                self.assertEqual(
                    (zones_dir / "public.xml").read_text(encoding="utf-8"), "<zone>orig</zone>\n"
                )

    def test_firewalld_symlinks_blocked_and_selinux_guards(self) -> None:
        plan_act = FirewallPlan(
            target_backend=FirewallBackend.FIREWALLD,
            enabling_from_inactive=False,
            modify_firewall=True,
            ssh_ports=[22],
            wg_port=51820,
            iface="wg0",
            ext_nic="eth0",
            ipv6_enabled=False,
        )

        # 1) Pre-apply symlink / FIFO checks run BEFORE any firewalld command executes.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_target = root / "real_target"
            real_target.mkdir()
            real_file = root / "real.xml"
            real_file.write_text("<zone/>\n", encoding="utf-8")

            cases = ("dir_root", "dir_zones", "dir_policies", "file_xml", "file_conf", "fifo_xml")
            for case in cases:
                case_root = root / case
                runner = self._make_active_runner(with_selinux=False)
                system = _make_system(case_root, runner, os_id="rhel", os_version="9")
                fwd_dir = system.paths.firewalld_dir
                fwd_dir.parent.mkdir(parents=True, exist_ok=True)
                if case == "dir_root":
                    os.symlink(real_target, fwd_dir)
                elif case == "dir_zones":
                    fwd_dir.mkdir(parents=True, exist_ok=True)
                    os.symlink(real_target, fwd_dir / "zones")
                elif case == "dir_policies":
                    fwd_dir.mkdir(parents=True, exist_ok=True)
                    os.symlink(real_target, fwd_dir / "policies")
                elif case == "file_xml":
                    (fwd_dir / "zones").mkdir(parents=True, exist_ok=True)
                    os.symlink(real_file, fwd_dir / "zones" / "public.xml")
                elif case == "file_conf":
                    fwd_dir.mkdir(parents=True, exist_ok=True)
                    os.symlink(real_file, fwd_dir / "firewalld.conf")
                elif case == "fifo_xml":
                    (fwd_dir / "zones").mkdir(parents=True, exist_ok=True)
                    os.mkfifo(fwd_dir / "zones" / "bad.xml")

                with self.assertRaises(ExecutionError, msg=f"case={case}"):
                    FirewallManager.apply_with_rollback(system, plan_act, case_root / "snap")
                self.assertEqual(runner.calls, [], msg=f"case={case} ran commands unexpectedly")

            # 2) Rollback refuses symlink placed at target or new XML file -> ExitCode.ROLLBACK_FAILED (6).
            for rb_case in ("existing_target_symlink", "new_xml_symlink"):
                rb_root = root / rb_case
                runner = self._make_active_runner(with_selinux=False)
                sys_rb = _make_system(rb_root, runner, os_id="rhel", os_version="9")
                zones_dir = sys_rb.paths.firewalld_dir / "zones"
                zones_dir.mkdir(parents=True, exist_ok=True)
                pub_xml = zones_dir / "public.xml"
                pub_xml.write_text("<zone>orig</zone>\n", encoding="utf-8")

                undo = FirewallManager.apply_with_rollback(sys_rb, plan_act, rb_root / "snap")
                if rb_case == "existing_target_symlink":
                    pub_xml.unlink()
                    os.symlink(real_file, pub_xml)
                else:
                    os.symlink(real_file, zones_dir / "evil.xml")

                with self.assertRaises(ExecutionError) as ctx_rb_sym:
                    assert undo.undo_fn is not None
                    undo.undo_fn()
                self.assertEqual(ctx_rb_sym.exception.exit_code, ExitCode.ROLLBACK_FAILED)
                self.assertEqual(real_file.read_text(encoding="utf-8"), "<zone/>\n")

            # 3) SELinux guards: system_mode=False & DryRunCommandRunner skip restorecon;
            #    restorecon failure logs [WARN] without aborting apply or rollback.
            nomode_root = root / "nomode"
            runner_nm = self._make_active_runner(with_selinux=True)
            sys_nm = _make_system(nomode_root, runner_nm, os_id="rhel", os_version="9")
            (sys_nm.paths.firewalld_dir / "zones").mkdir(parents=True, exist_ok=True)
            (sys_nm.paths.firewalld_dir / "zones" / "public.xml").write_text("<zone/>\n", encoding="utf-8")
            undo_nm = FirewallManager.apply_with_rollback(
                sys_nm, plan_act, nomode_root / "snap", system_mode=False
            )
            assert undo_nm.undo_fn is not None
            undo_nm.undo_fn()
            self.assertFalse(any(c.args[0] == "restorecon" for c in runner_nm.calls))

            dry_root = root / "dry"
            dry_delegate = self._make_active_runner(with_selinux=True)
            dry_runner = DryRunCommandRunner(read_delegate=dry_delegate)
            sys_dry = _make_system(dry_root, dry_runner, os_id="rhel", os_version="9")  # type: ignore[arg-type]
            (sys_dry.paths.firewalld_dir / "zones").mkdir(parents=True, exist_ok=True)
            (sys_dry.paths.firewalld_dir / "zones" / "public.xml").write_text("<zone/>\n", encoding="utf-8")
            undo_dry = FirewallManager.apply_with_rollback(
                sys_dry, plan_act, dry_root / "snap", system_mode=True
            )
            assert undo_dry.undo_fn is not None
            undo_dry.undo_fn()
            self.assertFalse(any("restorecon" in cmd for cmd in dry_runner.recorded_commands))
            self.assertFalse(any(c.args[0] == "restorecon" for c in dry_delegate.calls))

            warn_root = root / "warn"
            runner_warn = self._make_active_runner(with_selinux=True)
            sys_warn = _make_system(warn_root, runner_warn, os_id="rhel", os_version="9")
            (sys_warn.paths.firewalld_dir / "zones").mkdir(parents=True, exist_ok=True)
            pub_warn = sys_warn.paths.firewalld_dir / "zones" / "public.xml"
            pub_warn.write_text("<zone/>\n", encoding="utf-8")
            runner_warn.set_response(
                ("restorecon", "-R", str(sys_warn.paths.firewalld_dir)),
                CommandResult(("restorecon",), 1, "", "selinux apply err"),
            )
            runner_warn.set_response(
                ("restorecon", str(pub_warn)),
                ExecutionError("selinux rb crashed"),
            )
            err_warn = io.StringIO()
            undo_warn = FirewallManager.apply_with_rollback(
                sys_warn, plan_act, warn_root / "snap", stderr=err_warn
            )
            assert undo_warn.undo_fn is not None
            undo_warn.undo_fn()
            warn_lines = [line for line in err_warn.getvalue().splitlines() if line.startswith("[WARN]")]
            self.assertEqual(len(warn_lines), 2)
            self.assertTrue(err_warn.getvalue().isascii())


if __name__ == "__main__":
    unittest.main()
