"""Shared test doubles, isolated host builders, permission assertions, and optional pytest fixtures."""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING
from xml.sax.saxutils import escape as _xml_escape

try:
    import pytest
except ImportError:
    pytest = None  # type: ignore[assignment]

from wg_setup.config import save_client_config_file, save_server_config_file
from wg_setup.crypto import ensure_secure_dir
from wg_setup.models import (
    ClientConfig,
    ExecutionError,
    PeerConfig,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    WgEnvironmentError,
)
from wg_setup.network import get_server_addresses
from wg_setup.system import CommandResult, SystemAdapter, SystemPaths, _validate_command_args

if TYPE_CHECKING:
    from wg_setup.service import ExecutionContext


_FIREWALLD_NAME_RE = re.compile(r"[a-zA-Z0-9_-]{1,17}", re.ASCII)
_FIREWALLD_POLICY_TARGETS = frozenset({"ACCEPT", "CONTINUE", "DROP", "REJECT", "DEFAULT"})
_DNF_ALLOWED_FLAGS = frozenset({"-y", "--assumeyes", "-q", "--quiet"})


def make_test_key(byte_val: int) -> str:
    """Return a deterministic 44-char base64 WireGuard key for tests."""
    return base64.b64encode(bytes([byte_val % 256]) * 32).decode("ascii")


SERVER_PRIV = make_test_key(1)
SERVER_PUB = make_test_key(2)
PEER1_PRIV = make_test_key(3)
PEER1_PUB = make_test_key(4)
PEER1_PSK = make_test_key(5)
PEER2_PRIV = make_test_key(6)
PEER2_PUB = make_test_key(7)
PEER2_PSK = make_test_key(8)
UNMANAGED_PUB = make_test_key(9)


class EncodedStringIO(io.StringIO):
    """StringIO double supporting configurable .encoding and .isatty()."""

    def __init__(
        self,
        initial_value: str = "",
        *,
        encoding: str = "utf-8",
        is_tty: bool = False,
    ) -> None:
        super().__init__(initial_value)
        self._encoding = encoding
        self._is_tty = is_tty

    @property
    def encoding(self) -> str:
        """Return configured stream encoding."""
        return self._encoding

    def isatty(self) -> bool:
        """Return configured TTY flag."""
        return self._is_tty


@dataclass(frozen=True)
class RecordedCall:
    """Single command execution record captured by MockRunner."""

    args: tuple[str, ...]
    input_text: str | None
    check: bool
    env: dict[str, str] | None
    redact_input: bool
    stream_to_stderr: object | None


OutcomeType = CommandResult | Exception | Callable[..., CommandResult]


class MockRunner:
    """Isolated CommandRunner double supporting exact, queued, and prefix outcomes."""

    def __init__(
        self,
        *,
        responses: Mapping[tuple[str, ...], OutcomeType] | None = None,
        which_map: Mapping[str, str | None] | None = None,
        default_returncode: int = 0,
    ) -> None:
        self._sticky: dict[tuple[str, ...], OutcomeType] = {}
        self._queues: dict[tuple[str, ...], deque[OutcomeType]] = {}
        self._prefixes: dict[tuple[str, ...], OutcomeType] = {}
        if responses:
            for key, value in responses.items():
                self._sticky[tuple(key)] = value
        self.which_map: dict[str, str | None] = dict(which_map) if which_map else {}
        self.default_returncode = default_returncode
        self.calls: list[RecordedCall] = []
        self.captured_files: list[tuple[tuple[str, ...], str]] = []

    def set_response(self, args: Sequence[str], outcome: OutcomeType) -> None:
        """Register a sticky response for an exact command argv tuple."""
        self._sticky[tuple(args)] = outcome

    def queue_responses(self, args: Sequence[str], outcomes: Sequence[OutcomeType]) -> None:
        """Queue sequential responses for an exact command argv tuple."""
        self._queues[tuple(args)] = deque(outcomes)

    def set_prefix_response(self, prefix: Sequence[str], outcome: OutcomeType) -> None:
        """Register a fallback response matched by longest argv prefix."""
        self._prefixes[tuple(prefix)] = outcome

    def _lookup_outcome(self, args_tuple: tuple[str, ...]) -> OutcomeType | None:
        queue = self._queues.get(args_tuple)
        if queue:
            return queue.popleft()
        if args_tuple in self._sticky:
            return self._sticky[args_tuple]
        best_prefix: tuple[str, ...] | None = None
        for prefix in self._prefixes:
            if len(args_tuple) >= len(prefix) and args_tuple[: len(prefix)] == prefix:
                if best_prefix is None or len(prefix) > len(best_prefix):
                    best_prefix = prefix
        if best_prefix is not None:
            return self._prefixes[best_prefix]
        return None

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
        """Simulate running an external command without touching the host."""
        args_tuple = _validate_command_args(args)
        self.calls.append(
            RecordedCall(
                args=args_tuple,
                input_text=input_text,
                check=check,
                env=dict(env) if env is not None else None,
                redact_input=redact_input,
                stream_to_stderr=stream_to_stderr,
            )
        )
        if args_tuple[0] in self.which_map and self.which_map[args_tuple[0]] is None:
            raise WgEnvironmentError(f"Required command not found: {args_tuple[0]}.")
        outcome = self._lookup_outcome(args_tuple)
        if outcome is None:
            result = CommandResult(
                args=args_tuple,
                returncode=self.default_returncode,
                stdout="",
                stderr="",
            )
        elif isinstance(outcome, BaseException):
            raise outcome
        elif callable(outcome):
            result = outcome(
                args_tuple,
                input_text=input_text,
                check=check,
                env=env,
                redact_input=redact_input,
                stream_to_stderr=stream_to_stderr,
            )
        else:
            result = outcome

        if stream_to_stderr is not None:
            if result.stdout:
                stream_to_stderr.write(result.stdout)  # type: ignore[attr-defined]
            if result.stderr:
                stream_to_stderr.write(result.stderr)  # type: ignore[attr-defined]
            stream_to_stderr.flush()  # type: ignore[attr-defined]

        if check and result.returncode != 0:
            raise ExecutionError(
                f"Command '{' '.join(args_tuple)}' failed with exit code {result.returncode}: {result.stderr}"
            )
        return result

    def which(self, binary: str) -> str | None:
        """Return mocked binary path or None."""
        return self.which_map.get(binary)


def setup_isolated_host_files(
    root: Path,
    *,
    os_id: str = "ubuntu",
    os_version: str = "24.04",
    ipv6_available: bool = True,
    ssh_ports: Sequence[int] = (22,),
) -> SystemPaths:
    """Create isolated OS, SSH, and IPv6 proc files under temporary root."""
    paths = SystemPaths.under_root(root)
    paths.os_release.parent.mkdir(parents=True, exist_ok=True)
    paths.os_release.write_text(f'ID={os_id}\nVERSION_ID="{os_version}"\n', encoding="utf-8")

    paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
    if ssh_ports:
        paths.sshd_config.write_text(
            "\n".join(f"Port {port}" for port in ssh_ports) + "\n",
            encoding="utf-8",
        )
    else:
        paths.sshd_config.write_text("# empty sshd_config\n", encoding="utf-8")

    paths.ipv6_disable_proc.parent.mkdir(parents=True, exist_ok=True)
    paths.ipv6_disable_proc.write_text("0\n" if ipv6_available else "1\n", encoding="utf-8")
    if ipv6_available:
        paths.proc_if_inet6.parent.mkdir(parents=True, exist_ok=True)
        paths.proc_if_inet6.write_text(
            "00000000000000000000000000000001 01 80 10 80       lo\n",
            encoding="utf-8",
        )
    elif paths.proc_if_inet6.exists():
        paths.proc_if_inet6.unlink()
    return paths


def make_system_adapter(
    root: Path,
    runner: MockRunner,
    *,
    is_root: bool = True,
    tun_available: bool = True,
    os_id: str = "ubuntu",
    os_version: str = "24.04",
    ipv6_available: bool = True,
    ssh_ports: Sequence[int] = (22,),
) -> SystemAdapter:
    """Construct a completely isolated SystemAdapter rooted under temporary root."""
    paths = setup_isolated_host_files(
        root,
        os_id=os_id,
        os_version=os_version,
        ipv6_available=ipv6_available,
        ssh_ports=ssh_ports,
    )
    real_stat = os.stat

    def fake_stat(path: Path | str) -> os.stat_result:
        if Path(path) == paths.tun_device:
            if not tun_available:
                raise FileNotFoundError(str(path))
            return os.stat_result((stat.S_IFCHR | 0o666, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_stat(path)

    return SystemAdapter(
        runner=runner,
        paths=paths,
        geteuid=(lambda: 0) if is_root else (lambda: 1000),
        stat_fn=fake_stat,
    )


def make_standard_runner(
    *,
    public_ip: str | None = "93.184.216.34",
    ext_nic: str | None = "eth0",
    wg_installed: bool = True,
    wg_quick_installed: bool | None = None,
    qrencode_installed: bool = True,
    has_iptables: bool = True,
    has_ip6tables: bool = True,
    has_nft: bool = False,
    has_ufw: bool = False,
    ufw_active: bool = False,
    nft_active: bool = False,
    iptables_active: bool = False,
    ssh_ports: Sequence[int] = (22,),
    iface_up: bool = False,
    svc_enabled: bool = False,
    dynamic_keys: bool = True,
    has_firewalld: bool = False,
    firewalld_active: bool = False,
    firewalld_default_zone: str = "public",
    firewalld_active_zones: Mapping[str, Sequence[str]] | None = None,
    firewalld_offline_available: bool | None = None,
    firewalld_dir: Path | None = None,
    selinux_mode: str = "Disabled",
    has_restorecon: bool | None = None,
) -> MockRunner:
    """Create a stateful MockRunner supporting WireGuard lifecycle, network, and firewall probes."""
    resolved_wg_quick = wg_installed if wg_quick_installed is None else wg_quick_installed
    resolved_fwd_offline = (
        has_firewalld if firewalld_offline_available is None else firewalld_offline_available
    )
    resolved_restorecon = (
        (selinux_mode.strip().lower() != "disabled")
        if has_restorecon is None
        else has_restorecon
    )
    which_map: dict[str, str | None] = {
        "wg": "/usr/bin/wg" if wg_installed else None,
        "wg-quick": "/usr/bin/wg-quick" if resolved_wg_quick else None,
        "qrencode": "/usr/bin/qrencode" if qrencode_installed else None,
        "iptables": "/usr/sbin/iptables" if has_iptables else None,
        "ip6tables": "/usr/sbin/ip6tables" if has_ip6tables else None,
        "iptables-save": "/usr/sbin/iptables-save" if has_iptables else None,
        "ip6tables-save": "/usr/sbin/ip6tables-save" if has_ip6tables else None,
        "iptables-restore": "/usr/sbin/iptables-restore" if has_iptables else None,
        "ip6tables-restore": "/usr/sbin/ip6tables-restore" if has_ip6tables else None,
        "nft": "/usr/sbin/nft" if has_nft else None,
        "ufw": "/usr/sbin/ufw" if has_ufw else None,
        "firewall-cmd": "/usr/bin/firewall-cmd" if has_firewalld else None,
        "firewall-offline-cmd": "/usr/bin/firewall-offline-cmd" if resolved_fwd_offline else None,
        "getenforce": "/usr/sbin/getenforce",
        "restorecon": "/usr/sbin/restorecon" if resolved_restorecon else None,
        "dnf": "/usr/bin/dnf",
        "netfilter-persistent": None,
    }
    runner = MockRunner(which_map=which_map, default_returncode=0)

    key_pairs = [
        (SERVER_PRIV, SERVER_PUB),
        (PEER1_PRIV, PEER1_PUB),
        (PEER2_PRIV, PEER2_PUB),
        (make_test_key(10), make_test_key(11)),
        (make_test_key(12), make_test_key(13)),
        (make_test_key(14), make_test_key(15)),
    ]
    priv_to_pub = {priv: pub for priv, pub in key_pairs}
    psk_pool = [PEER1_PSK, PEER2_PSK, make_test_key(16), make_test_key(17)]
    counters = {"genkey": 0, "genpsk": 0}
    iface_states: dict[str, dict[str, bool]] = {}

    fwd_state: dict[str, object] = {
        "active": bool(firewalld_active),
        "enabled": bool(firewalld_active),
        "default_zone": firewalld_default_zone,
    }
    active_zones_map: dict[str, list[str]] = (
        {z: list(ifaces) for z, ifaces in firewalld_active_zones.items()}
        if firewalld_active_zones is not None
        else {firewalld_default_zone: [ext_nic] if ext_nic else []}
    )
    perm_zones: dict[str, dict[str, set[str]]] = {}
    for z_name, z_ifaces in active_zones_map.items():
        perm_zones[z_name] = {
            "interfaces": set(z_ifaces),
            "ports": set(),
            "rich_rules": set(),
        }
    if firewalld_default_zone not in perm_zones:
        perm_zones[firewalld_default_zone] = {
            "interfaces": set(),
            "ports": set(),
            "rich_rules": set(),
        }
    perm_policies: dict[str, dict[str, object]] = {}

    def _ensure_fwd_subdir(sub: str) -> Path | None:
        if firewalld_dir is None:
            return None
        if not firewalld_dir.exists():
            firewalld_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(firewalld_dir, 0o750)
        target_dir = firewalld_dir / sub
        if not target_dir.exists():
            target_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(target_dir, 0o750)
        return target_dir

    def _sync_zone_xml(zone: str) -> None:
        zones_dir = _ensure_fwd_subdir("zones")
        if zones_dir is None:
            return
        z_data = perm_zones.setdefault(
            zone,
            {"interfaces": set(), "ports": set(), "rich_rules": set()},
        )
        xml_path = zones_dir / f"{zone}.xml"
        orig_mode = stat.S_IMODE(os.lstat(xml_path).st_mode) if xml_path.exists() else 0o644
        lines = ['<?xml version="1.0" encoding="utf-8"?>', "<zone>"]
        for iface_name in sorted(z_data["interfaces"]):
            lines.append(f'  <interface name="{_xml_escape(iface_name)}"/>')
        for port_spec in sorted(z_data["ports"]):
            if "/" in port_spec:
                p_num, p_proto = port_spec.split("/", 1)
                lines.append(
                    f'  <port protocol="{_xml_escape(p_proto)}" port="{_xml_escape(p_num)}"/>'
                )
        for rule in sorted(z_data["rich_rules"]):
            lines.append(f"  <rule>{_xml_escape(rule)}</rule>")
        lines.append("</zone>\n")
        xml_path.write_text("\n".join(lines), encoding="utf-8")
        os.chmod(xml_path, orig_mode)

    def _sync_policy_xml(policy: str) -> None:
        policies_dir = _ensure_fwd_subdir("policies")
        if policies_dir is None:
            return
        p_data = perm_policies[policy]
        xml_path = policies_dir / f"{policy}.xml"
        orig_mode = stat.S_IMODE(os.lstat(xml_path).st_mode) if xml_path.exists() else 0o644
        target = str(p_data.get("target", "CONTINUE"))
        lines = [
            '<?xml version="1.0" encoding="utf-8"?>',
            f'<policy target="{_xml_escape(target)}">',
        ]
        for iz in sorted(p_data["ingress"]):  # type: ignore[arg-type]
            lines.append(f'  <ingress-zone name="{_xml_escape(iz)}"/>')
        for ez in sorted(p_data["egress"]):  # type: ignore[arg-type]
            lines.append(f'  <egress-zone name="{_xml_escape(ez)}"/>')
        lines.append("</policy>\n")
        xml_path.write_text("\n".join(lines), encoding="utf-8")
        os.chmod(xml_path, orig_mode)

    def _refresh_active_zones_from_perm() -> None:
        default_z = str(fwd_state["default_zone"])
        refreshed: dict[str, list[str]] = {}
        for z_name, z_data in perm_zones.items():
            if z_data["interfaces"] or z_name == default_z:
                refreshed[z_name] = sorted(z_data["interfaces"])
        active_zones_map.clear()
        active_zones_map.update(refreshed)

    def _format_active_zones() -> str:
        default_z = str(fwd_state["default_zone"])
        lines: list[str] = []
        for z_name, ifaces in active_zones_map.items():
            header = f"{z_name} (default)" if z_name == default_z else z_name
            lines.append(header)
            if ifaces:
                lines.append(f"  interfaces: {' '.join(ifaces)}")
        return "\n".join(lines) + ("\n" if lines else "")

    def _mutate_policy_direction_zone(
        full_args: tuple[str, ...],
        p_name: str,
        p_data: dict[str, object],
        direction: str,
        z_name: str,
        *,
        add: bool,
    ) -> CommandResult:
        if not z_name or (z_name not in perm_zones and z_name not in ("ANY", "HOST")):
            return CommandResult(full_args, 101, "", f"Error: INVALID_ZONE: {z_name}\n")
        same_zones = p_data[direction]
        other_dir = "egress" if direction == "ingress" else "ingress"
        other_zones = p_data[other_dir]
        assert isinstance(same_zones, set) and isinstance(other_zones, set)
        if add:
            if z_name in ("ANY", "HOST"):
                if any(existing != z_name for existing in same_zones):
                    return CommandResult(full_args, 124, "", f"Error: ZONE_CONFLICT: {z_name}\n")
            elif "ANY" in same_zones or "HOST" in same_zones:
                return CommandResult(full_args, 124, "", f"Error: ZONE_CONFLICT: {z_name}\n")
            if z_name == "HOST" and "HOST" in other_zones:
                return CommandResult(
                    full_args,
                    124,
                    "",
                    "Error: INVALID_POLICY: HOST cannot be in both ingress and egress\n",
                )
            same_zones.add(z_name)
            _sync_policy_xml(p_name)
            return CommandResult(full_args, 0, "success\n", "")
        if z_name not in same_zones:
            return CommandResult(full_args, 11, "", f"Error: NOT_ENABLED: {z_name}\n")
        same_zones.discard(z_name)
        _sync_policy_xml(p_name)
        return CommandResult(full_args, 0, "success\n", "")

    def _handle_perm_firewalld_op(
        full_args: tuple[str, ...],
        rest: tuple[str, ...],
        *,
        is_offline: bool = False,
    ) -> CommandResult:
        if rest in (("--reload",), ("--get-active-zones",), ("--state",)):
            return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
        if rest == ("--get-default-zone",):
            if not is_offline:
                return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
            return CommandResult(full_args, 0, f"{fwd_state['default_zone']}\n", "")
        if rest == ("--get-zones",):
            return CommandResult(full_args, 0, " ".join(sorted(perm_zones)) + "\n", "")
        if rest == ("--get-policies",):
            return CommandResult(full_args, 0, " ".join(sorted(perm_policies)) + "\n", "")
        if len(rest) == 1 and rest[0].startswith("--get-zone-of-interface="):
            iface_q = rest[0].split("=", 1)[1]
            if not iface_q:
                return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
            for z_name, z_data in perm_zones.items():
                if iface_q in z_data["interfaces"]:
                    return CommandResult(full_args, 0, f"{z_name}\n", "")
            return CommandResult(full_args, 2, "", "no zone\n")
        if len(rest) == 1 and rest[0].startswith("--new-zone="):
            z_name = rest[0].split("=", 1)[1]
            if _FIREWALLD_NAME_RE.fullmatch(z_name) is None:
                return CommandResult(full_args, 102, "", f"Error: INVALID_NAME: {z_name}\n")
            if z_name in perm_zones:
                return CommandResult(full_args, 26, "", f"Error: NAME_CONFLICT: {z_name}\n")
            perm_zones[z_name] = {"interfaces": set(), "ports": set(), "rich_rules": set()}
            _sync_zone_xml(z_name)
            return CommandResult(full_args, 0, "success\n", "")
        if len(rest) == 1 and rest[0].startswith("--new-policy="):
            p_name = rest[0].split("=", 1)[1]
            if _FIREWALLD_NAME_RE.fullmatch(p_name) is None:
                return CommandResult(full_args, 102, "", f"Error: INVALID_NAME: {p_name}\n")
            if p_name in perm_policies:
                return CommandResult(full_args, 26, "", f"Error: NAME_CONFLICT: {p_name}\n")
            perm_policies[p_name] = {"ingress": set(), "egress": set(), "target": "CONTINUE"}
            _sync_policy_xml(p_name)
            return CommandResult(full_args, 0, "success\n", "")
        if len(rest) == 1 and rest[0].startswith("--info-policy="):
            p_name = rest[0].split("=", 1)[1]
            p_data = perm_policies.get(p_name)
            if p_data is None:
                return CommandResult(full_args, 123, "", f"Error: INVALID_POLICY: {p_name}\n")
            ingress_str = " ".join(sorted(p_data["ingress"]))  # type: ignore[arg-type]
            egress_str = " ".join(sorted(p_data["egress"]))  # type: ignore[arg-type]
            out = (
                f"{p_name}\n"
                f"  priority: -1\n"
                f"  target: {p_data['target']}\n"
                f"  ingress-zones: {ingress_str}\n"
                f"  egress-zones: {egress_str}\n"
            )
            return CommandResult(full_args, 0, out, "")
        if len(rest) == 2 and rest[0].startswith("--zone="):
            z_name = rest[0].split("=", 1)[1]
            op = rest[1]
            z_data = perm_zones.get(z_name)
            if z_data is None:
                return CommandResult(full_args, 112, "", f"Error: INVALID_ZONE: {z_name}\n")
            if op.startswith("--query-rich-rule="):
                rule = op.split("=", 1)[1]
                has_it = rule in z_data["rich_rules"]
                return CommandResult(full_args, 0 if has_it else 1, "yes\n" if has_it else "no\n", "")
            if op.startswith("--add-rich-rule="):
                rule = op.split("=", 1)[1]
                if not rule:
                    return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
                z_data["rich_rules"].add(rule)
                _sync_zone_xml(z_name)
                return CommandResult(full_args, 0, "success\n", "")
            if op.startswith("--query-port="):
                port_spec = op.split("=", 1)[1]
                has_it = port_spec in z_data["ports"]
                return CommandResult(full_args, 0 if has_it else 1, "yes\n" if has_it else "no\n", "")
            if op.startswith("--add-port="):
                port_spec = op.split("=", 1)[1]
                if not port_spec:
                    return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
                z_data["ports"].add(port_spec)
                _sync_zone_xml(z_name)
                return CommandResult(full_args, 0, "success\n", "")
            if op.startswith("--query-interface="):
                iface_name = op.split("=", 1)[1]
                has_it = iface_name in z_data["interfaces"]
                return CommandResult(full_args, 0 if has_it else 1, "yes\n" if has_it else "no\n", "")
            if op.startswith("--add-interface="):
                iface_name = op.split("=", 1)[1]
                if not iface_name:
                    return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
                for other_z, other_data in perm_zones.items():
                    if other_z != z_name and iface_name in other_data["interfaces"]:
                        return CommandResult(full_args, 18, "", f"Error: ZONE_CONFLICT: {iface_name}\n")
                z_data["interfaces"].add(iface_name)
                _sync_zone_xml(z_name)
                return CommandResult(full_args, 0, "success\n", "")
            if op.startswith("--change-interface="):
                iface_name = op.split("=", 1)[1]
                if not iface_name:
                    return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")
                for other_z, other_data in perm_zones.items():
                    if other_z != z_name and iface_name in other_data["interfaces"]:
                        other_data["interfaces"].discard(iface_name)
                        _sync_zone_xml(other_z)
                z_data["interfaces"].add(iface_name)
                _sync_zone_xml(z_name)
                return CommandResult(full_args, 0, "success\n", "")
        if len(rest) == 2 and rest[0].startswith("--policy="):
            p_name = rest[0].split("=", 1)[1]
            op = rest[1]
            p_data = perm_policies.get(p_name)
            if p_data is None:
                return CommandResult(full_args, 123, "", f"Error: INVALID_POLICY: {p_name}\n")
            if op.startswith("--query-ingress-zone="):
                z_name = op.split("=", 1)[1]
                has_it = z_name in p_data["ingress"]  # type: ignore[operator]
                return CommandResult(full_args, 0 if has_it else 1, "yes\n" if has_it else "no\n", "")
            if op.startswith("--add-ingress-zone="):
                z_name = op.split("=", 1)[1]
                return _mutate_policy_direction_zone(
                    full_args, p_name, p_data, "ingress", z_name, add=True
                )
            if op.startswith("--remove-ingress-zone="):
                z_name = op.split("=", 1)[1]
                return _mutate_policy_direction_zone(
                    full_args, p_name, p_data, "ingress", z_name, add=False
                )
            if op.startswith("--query-egress-zone="):
                z_name = op.split("=", 1)[1]
                has_it = z_name in p_data["egress"]  # type: ignore[operator]
                return CommandResult(full_args, 0 if has_it else 1, "yes\n" if has_it else "no\n", "")
            if op.startswith("--add-egress-zone="):
                z_name = op.split("=", 1)[1]
                return _mutate_policy_direction_zone(
                    full_args, p_name, p_data, "egress", z_name, add=True
                )
            if op.startswith("--remove-egress-zone="):
                z_name = op.split("=", 1)[1]
                return _mutate_policy_direction_zone(
                    full_args, p_name, p_data, "egress", z_name, add=False
                )
            if op.startswith("--set-target="):
                target_val = op.split("=", 1)[1]
                if target_val not in _FIREWALLD_POLICY_TARGETS:
                    return CommandResult(full_args, 2, "", f"Error: INVALID_TARGET: {target_val}\n")
                p_data["target"] = target_val
                _sync_policy_xml(p_name)
                return CommandResult(full_args, 0, "success\n", "")
        return CommandResult(full_args, 2, "", "Error: INVALID_OPTION\n")

    def handle_firewall_cmd(args: tuple[str, ...], **_kw: object) -> CommandResult:
        if runner.which("firewall-cmd") is None:
            raise WgEnvironmentError("Required command not found: firewall-cmd.")
        rest = args[1:]
        if not rest:
            return CommandResult(args, 2, "", "Error: INVALID_OPTION\n")
        if rest == ("--state",):
            if fwd_state["active"]:
                return CommandResult(args, 0, "running\n", "")
            return CommandResult(args, 252, "", "not running\n")
        if rest and rest[0] == "--permanent":
            if not fwd_state["active"]:
                return CommandResult(args, 252, "", "not running\n")
            return _handle_perm_firewalld_op(args, rest[1:], is_offline=False)
        if not fwd_state["active"]:
            return CommandResult(args, 252, "", "not running\n")
        if rest == ("--get-default-zone",):
            return CommandResult(args, 0, f"{fwd_state['default_zone']}\n", "")
        if rest == ("--get-active-zones",):
            return CommandResult(args, 0, _format_active_zones(), "")
        if len(rest) == 1 and rest[0].startswith("--get-zone-of-interface="):
            iface_q = rest[0].split("=", 1)[1]
            if not iface_q:
                return CommandResult(args, 2, "", "Error: INVALID_OPTION\n")
            for z_name, ifaces in active_zones_map.items():
                if iface_q in ifaces:
                    return CommandResult(args, 0, f"{z_name}\n", "")
            return CommandResult(args, 2, "", "no zone\n")
        if rest == ("--reload",):
            _refresh_active_zones_from_perm()
            return CommandResult(args, 0, "success\n", "")
        return CommandResult(args, 2, "", "Error: INVALID_OPTION\n")

    def handle_firewall_offline_cmd(args: tuple[str, ...], **_kw: object) -> CommandResult:
        if runner.which("firewall-offline-cmd") is None:
            raise WgEnvironmentError("Required command not found: firewall-offline-cmd.")
        rest = args[1:]
        if any(tok in ("--permanent", "--reload", "--get-active-zones", "--state") for tok in rest):
            return CommandResult(
                args,
                2,
                "",
                "usage: firewall-offline-cmd: error: unrecognized arguments\n",
            )
        return _handle_perm_firewalld_op(args, rest, is_offline=True)

    def handle_restorecon(args: tuple[str, ...], **_kw: object) -> CommandResult:
        if runner.which("restorecon") is None:
            raise WgEnvironmentError("Required command not found: restorecon.")
        return CommandResult(args, 0, "", "")

    def handle_dnf(
        args: tuple[str, ...],
        *,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
        **_kw: object,
    ) -> CommandResult:
        if runner.which("dnf") is None:
            raise WgEnvironmentError("Required command not found: dnf.")
        if input_text is not None:
            return CommandResult(args, 1, "", "Operation aborted.\n")
        if env is None or env.get("LC_ALL") != "C":
            return CommandResult(args, 1, "", "Error: LC_ALL=C required for dnf.\n")
        if len(args) < 3 or args[1] != "install":
            sub = args[1] if len(args) >= 2 else ""
            return CommandResult(args, 1, "", f"No such command: {sub}\n")

        flags: list[str] = []
        packages: list[str] = []
        for tok in args[2:]:
            if tok.startswith("-"):
                if tok not in _DNF_ALLOWED_FLAGS:
                    return CommandResult(args, 2, "", f"dnf: error: unrecognized arguments: {tok}\n")
                flags.append(tok)
            else:
                packages.append(tok)

        if "-y" not in flags and "--assumeyes" not in flags:
            return CommandResult(args, 1, "", "Operation aborted.\n")
        if not packages:
            return CommandResult(args, 1, "", "Error: Need to specify packages to install.\n")

        installed: list[str] = []
        for tok in packages:
            installed.append(tok)
            if tok == "wireguard-tools":
                runner.which_map["wg"] = "/usr/bin/wg"
                runner.which_map["wg-quick"] = "/usr/bin/wg-quick"
            elif tok == "qrencode":
                runner.which_map["qrencode"] = "/usr/bin/qrencode"
        return CommandResult(args, 0, f"Installed: {' '.join(installed)}\n", "")

    def _iface_state(iface: str) -> dict[str, bool]:
        if iface not in iface_states:
            iface_states[iface] = {"up": iface_up, "enabled": svc_enabled}
        return iface_states[iface]

    def handle_wg_genkey(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        if not dynamic_keys:
            return CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", "")
        idx = counters["genkey"]
        counters["genkey"] += 1
        if idx < len(key_pairs):
            priv = key_pairs[idx][0]
        else:
            priv = make_test_key(20 + idx * 2)
            priv_to_pub[priv] = make_test_key(21 + idx * 2)
        return CommandResult(("wg", "genkey"), 0, f"{priv}\n", "")

    def handle_wg_pubkey(
        _args: tuple[str, ...],
        *,
        input_text: str | None = None,
        **_kw: object,
    ) -> CommandResult:
        raw_priv = (input_text or "").strip()
        if raw_priv in priv_to_pub:
            pub = priv_to_pub[raw_priv]
        else:
            digest = hashlib.sha256(raw_priv.encode("utf-8")).digest()
            pub = base64.b64encode(digest).decode("ascii")
        return CommandResult(("wg", "pubkey"), 0, f"{pub}\n", "")

    def handle_wg_genpsk(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        if not dynamic_keys:
            return CommandResult(("wg", "genpsk"), 0, f"{PEER1_PSK}\n", "")
        idx = counters["genpsk"]
        counters["genpsk"] += 1
        psk = psk_pool[idx] if idx < len(psk_pool) else make_test_key(40 + idx)
        return CommandResult(("wg", "genpsk"), 0, f"{psk}\n", "")

    def handle_wg_show(args: tuple[str, ...], **_kw: object) -> CommandResult:
        iface = args[2] if len(args) > 2 else "wg0"
        up = _iface_state(iface)["up"]
        return CommandResult(args, 0 if up else 1, f"interface: {iface}\n" if up else "", "")

    def handle_wg_syncconf(args: tuple[str, ...], **_kw: object) -> CommandResult:
        if len(args) >= 4:
            cfg_file = Path(args[3])
            if cfg_file.exists():
                runner.captured_files.append((args, cfg_file.read_text(encoding="utf-8")))
        return CommandResult(args, 0, "", "")

    def handle_ip_link_show(args: tuple[str, ...], **_kw: object) -> CommandResult:
        iface = args[3] if len(args) > 3 else "wg0"
        up = _iface_state(iface)["up"]
        return CommandResult(
            args,
            0 if up else 1,
            f"4: {iface}: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n" if up else "",
            "",
        )

    def handle_systemctl(args: tuple[str, ...], **_kw: object) -> CommandResult:
        if len(args) >= 3 and args[1] == "show" and args[2] in ("ssh.socket", "sshd.socket"):
            return CommandResult(args, 1, "", "")
        if len(args) >= 4 and args[1] in ("is-active", "is-enabled") and args[2] == "--quiet":
            if args[3] == "nftables":
                return CommandResult(args, 0 if nft_active else 3, "", "")
            if args[3] == "firewalld":
                if args[1] == "is-active":
                    return CommandResult(args, 0 if fwd_state["active"] else 3, "", "")
                return CommandResult(args, 0 if fwd_state["enabled"] else 1, "", "")
            return CommandResult(args, 1, "", "")
        unit = args[-1]
        if unit == "firewalld":
            op = args[1]
            if op == "is-enabled":
                return CommandResult(
                    args,
                    0 if fwd_state["enabled"] else 1,
                    "enabled\n" if fwd_state["enabled"] else "disabled\n",
                    "",
                )
            if op == "is-active":
                return CommandResult(
                    args,
                    0 if fwd_state["active"] else 3,
                    "active\n" if fwd_state["active"] else "inactive\n",
                    "",
                )
            if op == "enable":
                fwd_state["enabled"] = True
                if "--now" in args:
                    fwd_state["active"] = True
                    _refresh_active_zones_from_perm()
                return CommandResult(args, 0, "", "")
            if op == "disable":
                fwd_state["enabled"] = False
                if "--now" in args:
                    fwd_state["active"] = False
                return CommandResult(args, 0, "", "")
            if op == "start":
                fwd_state["active"] = True
                _refresh_active_zones_from_perm()
                return CommandResult(args, 0, "", "")
            if op == "stop":
                fwd_state["active"] = False
                return CommandResult(args, 0, "", "")
        if unit.startswith("wg-quick@"):
            iface = unit.split("@", 1)[1]
            st = _iface_state(iface)
            op = args[1]
            if op == "is-enabled":
                return CommandResult(args, 0 if st["enabled"] else 1, "enabled\n" if st["enabled"] else "disabled\n", "")
            if op == "is-active":
                return CommandResult(args, 0 if st["up"] else 3, "active\n" if st["up"] else "inactive\n", "")
            if op == "enable":
                st["enabled"] = True
                if "--now" in args:
                    st["up"] = True
                return CommandResult(args, 0, "", "")
            if op == "disable":
                st["enabled"] = False
                if "--now" in args:
                    st["up"] = False
                return CommandResult(args, 0, "", "")
            if op == "start":
                st["up"] = True
                return CommandResult(args, 0, "", "")
            if op == "stop":
                st["up"] = False
                return CommandResult(args, 0, "", "")
        return CommandResult(args, 0, "", "")

    def handle_wg_quick(args: tuple[str, ...], **_kw: object) -> CommandResult:
        if len(args) >= 3:
            iface = args[2]
            st = _iface_state(iface)
            if args[1] == "down":
                st["up"] = False
            elif args[1] == "up":
                st["up"] = True
        return CommandResult(args, 0, "", "")

    def handle_qrencode(args: tuple[str, ...], **_kw: object) -> CommandResult:
        fmt = args[2] if len(args) >= 3 and args[1] == "-t" else "ASCII"
        if fmt == "ansiutf8":
            return CommandResult(args, 0, "\u2588\u2588\u2588 QR-UTF8 \u2588\u2588\u2588\n", "")
        return CommandResult(args, 0, "### QR-ASCII ###\n", "")

    runner.set_response(["wg", "genkey"], handle_wg_genkey)
    runner.set_response(["wg", "pubkey"], handle_wg_pubkey)
    runner.set_response(["wg", "genpsk"], handle_wg_genpsk)
    runner.set_prefix_response(["wg", "show"], handle_wg_show)
    runner.set_prefix_response(["wg", "syncconf"], handle_wg_syncconf)
    runner.set_prefix_response(["ip", "link", "show"], handle_ip_link_show)
    runner.set_prefix_response(["systemctl"], handle_systemctl)
    runner.set_prefix_response(["wg-quick"], handle_wg_quick)
    runner.set_prefix_response(["qrencode"], handle_qrencode)
    runner.set_prefix_response(["firewall-cmd"], handle_firewall_cmd)
    runner.set_prefix_response(["firewall-offline-cmd"], handle_firewall_offline_cmd)
    runner.set_prefix_response(["restorecon"], handle_restorecon)
    runner.set_prefix_response(["dnf"], handle_dnf)
    runner.set_response(
        ["getenforce"],
        CommandResult(("getenforce",), 0, f"{selinux_mode}\n", ""),
    )

    if ext_nic:
        runner.set_response(
            ["ip", "-4", "route", "show", "default"],
            CommandResult(("ip", "-4", "route", "show", "default"), 0, f"default via 192.0.2.1 dev {ext_nic}\n", ""),
        )
        if public_ip:
            runner.set_response(
                ["ip", "-4", "-o", "addr", "show", "dev", ext_nic],
                CommandResult(
                    ("ip", "-4", "-o", "addr", "show", "dev", ext_nic),
                    0,
                    f"2: {ext_nic}    inet {public_ip}/24 brd 203.0.113.255 scope global {ext_nic}\n",
                    "",
                ),
            )
        else:
            runner.set_response(
                ["ip", "-4", "-o", "addr", "show", "dev", ext_nic],
                CommandResult(("ip", "-4", "-o", "addr", "show", "dev", ext_nic), 0, "", ""),
            )
            runner.set_prefix_response(
                ["ip", "-6", "-o", "addr", "show"],
                CommandResult(("ip", "-6", "-o", "addr", "show"), 1, "", ""),
            )
        runner.set_response(
            ["ip", "-4", "route", "show"],
            CommandResult(("ip", "-4", "route", "show"), 0, f"default via 192.0.2.1 dev {ext_nic}\n", ""),
        )
    else:
        runner.set_response(
            ["ip", "-4", "route", "show", "default"],
            CommandResult(("ip", "-4", "route", "show", "default"), 0, "", ""),
        )
        runner.set_response(
            ["ip", "-4", "route", "show"],
            CommandResult(("ip", "-4", "route", "show"), 0, "", ""),
        )
        if not public_ip:
            runner.set_prefix_response(
                ["ip", "-4", "-o", "addr", "show"],
                CommandResult(("ip", "-4", "-o", "addr", "show"), 1, "", ""),
            )
            runner.set_prefix_response(
                ["ip", "-6", "-o", "addr", "show"],
                CommandResult(("ip", "-6", "-o", "addr", "show"), 1, "", ""),
            )

    runner.set_response(
        ["ip", "-6", "route", "show"],
        CommandResult(("ip", "-6", "route", "show"), 0, "", ""),
    )

    ss_lines = "\n".join(
        f'LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:* users:(("sshd",pid=100,fd=3))'
        for port in ssh_ports
    )
    runner.set_response(
        ["ss", "-tlnp"],
        CommandResult(("ss", "-tlnp"), 0, ss_lines + ("\n" if ss_lines else ""), ""),
    )
    runner.set_response(
        ["ufw", "status"],
        CommandResult(
            ("ufw", "status"),
            0,
            "Status: active\n" if ufw_active else "Status: inactive\n",
            "",
        ),
    )
    runner.set_response(
        ["ufw", "--version"],
        CommandResult(("ufw", "--version"), 0, "ufw 0.36.2\n", ""),
    )
    runner.set_response(
        ["nft", "list", "ruleset"],
        CommandResult(
            ("nft", "list", "ruleset"),
            0,
            "table inet filter {\n}\n" if nft_active else "",
            "",
        ),
    )
    runner.set_response(
        ["nft", "-j", "list", "ruleset"],
        CommandResult(
            ("nft", "-j", "list", "ruleset"),
            0,
            '{"nftables": []}' if not nft_active else '{"nftables": [{"chain": {"family": "inet", "table": "filter", "name": "input", "hook": "input"}}]}',
            "",
        ),
    )
    if iptables_active:
        ipt_out = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n"
    else:
        ipt_out = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
    runner.set_response(["iptables", "-S"], CommandResult(("iptables", "-S"), 0, ipt_out, ""))
    runner.set_response(["ip6tables", "-S"], CommandResult(("ip6tables", "-S"), 0, ipt_out, ""))
    runner.set_response(["iptables-save"], CommandResult(("iptables-save"), 0, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", ""))
    runner.set_response(["ip6tables-save"], CommandResult(("ip6tables-save"), 0, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", ""))
    return runner


def write_sample_server(
    ctx: ExecutionContext,
    *,
    endpoint: str = "93.184.216.34",
    port: int = 51820,
    subnet: str = "10.8.0.0/24",
    ipv6_subnet: str | None = None,
    tunnel_mode: TunnelMode = TunnelMode.FULL,
    allowed_ips: list[str] | None = None,
    dns: list[str] | None = None,
    use_psk: bool = True,
    keepalive: int = 25,
    store_client_key: bool = True,
    with_peer: bool = False,
    peer_name: str = "alice",
    store_peer_key: bool = True,
    with_unmanaged: bool = False,
) -> None:
    """Create a 0700/0600 SSOT server config (and optional peers) under ctx.config_dir."""
    ensure_secure_dir(ctx.config_dir, mode=0o700)
    ensure_secure_dir(ctx.clients_dir, mode=0o700)

    resolved_dns = ["1.1.1.1"] if dns is None and tunnel_mode == TunnelMode.FULL else dns
    resolved_aips = (
        allowed_ips
        if allowed_ips is not None
        else (["0.0.0.0/0"] if tunnel_mode == TunnelMode.FULL else [subnet])
    )
    server_addrs = get_server_addresses(subnet, ipv6_subnet)

    peers: list[PeerConfig] = []
    if with_peer:
        peer_aips = ["10.8.0.2/32"]
        peers.append(
            PeerConfig(
                public_key=PEER1_PUB,
                name=peer_name,
                managed=True,
                preshared_key=PEER1_PSK if use_psk else None,
                allowed_ips=peer_aips,
                persistent_keepalive=keepalive,
            )
        )
        if store_peer_key:
            client_cfg = ClientConfig(
                peer_name=peer_name,
                addresses=peer_aips,
                private_key=PEER1_PRIV,
                dns=resolved_dns,
                server_public_key=SERVER_PUB,
                preshared_key=PEER1_PSK if use_psk else None,
                endpoint_host=endpoint,
                endpoint_port=port,
                allowed_ips=resolved_aips,
                persistent_keepalive=keepalive,
            )
            save_client_config_file(
                ctx.client_config_path(peer_name),
                client_cfg,
                config_dir=ctx.config_dir,
                check_managed_dir=True,
            )
    if with_unmanaged:
        peers.append(
            PeerConfig(
                public_key=UNMANAGED_PUB,
                managed=False,
                allowed_ips=["10.8.0.50/32"],
            )
        )

    server = ServerConfig(
        interface_name=ctx.interface_name,
        addresses=server_addrs,
        listen_port=port,
        private_key=SERVER_PRIV,
        metadata=ServerMetadata(
            version=1,
            tunnel_mode=tunnel_mode,
            allowed_ips=resolved_aips,
            dns=resolved_dns,
            endpoint=endpoint,
            client_dir=str(ctx.clients_dir),
            use_psk=use_psk,
            keepalive=keepalive,
            store_client_key=store_client_key,
            ipv6_subnet=ipv6_subnet,
        ),
        peers=peers,
    )
    save_server_config_file(
        ctx.config_path,
        server,
        config_dir=ctx.config_dir,
        check_managed_dir=True,
        allow_overwrite=True,
    )


def assert_pure_ascii_7bit(text: str, *, allow_newline: bool = True) -> None:
    """Assert that text contains only printable 7-bit ASCII characters (0x20..0x7E)."""
    for idx, ch in enumerate(text):
        code = ord(ch)
        if allow_newline and ch == "\n":
            continue
        if not (0x20 <= code <= 0x7E):
            raise AssertionError(
                f"Non-7-bit-printable-ASCII char {ch!r} (0x{code:02x}) at index {idx} in {text!r}"
            )


def assert_no_secrets_leaked(text: str, *secrets_list: str) -> None:
    """Assert that none of the provided secret strings appear in text."""
    for secret in secrets_list:
        if secret and secret in text:
            raise AssertionError(f"Secret leaked in output: {secret[:8]}...")


def assert_dir_mode(path: Path, expected_mode: int = 0o700) -> None:
    """Assert path is a non-symlink directory with exact POSIX permission bits."""
    lst = os.lstat(path)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise AssertionError(f"Expected regular directory at '{path}', got mode {oct(lst.st_mode)}")
    actual_mode = stat.S_IMODE(lst.st_mode)
    if actual_mode != expected_mode:
        raise AssertionError(
            f"Directory '{path}' mode {oct(actual_mode)} != expected {oct(expected_mode)}"
        )


def assert_file_mode(path: Path, expected_mode: int = 0o600) -> None:
    """Assert path is a non-symlink regular file with exact POSIX permission bits."""
    lst = os.lstat(path)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise AssertionError(f"Expected regular file at '{path}', got mode {oct(lst.st_mode)}")
    actual_mode = stat.S_IMODE(lst.st_mode)
    if actual_mode != expected_mode:
        raise AssertionError(
            f"File '{path}' mode {oct(actual_mode)} != expected {oct(expected_mode)}"
        )


def assert_tree_permissions(
    config_dir: Path,
    *,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> None:
    """Recursively verify every directory is 0700 and every file is 0600 without symlinks."""
    assert_dir_mode(config_dir, dir_mode)
    stack = [config_dir]
    while stack:
        current = stack.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                entry_path = Path(entry.path)
                lst = os.lstat(entry_path)
                if stat.S_ISLNK(lst.st_mode):
                    raise AssertionError(f"Unexpected symlink inside '{config_dir}': '{entry_path}'")
                if stat.S_ISDIR(lst.st_mode):
                    assert_dir_mode(entry_path, dir_mode)
                    stack.append(entry_path)
                elif stat.S_ISREG(lst.st_mode):
                    assert_file_mode(entry_path, file_mode)
                else:
                    raise AssertionError(f"Unexpected non-regular entry '{entry_path}'")


if pytest is not None:

    @pytest.fixture
    def isolated_root(tmp_path: Path) -> Path:
        """Return an isolated temporary root directory."""
        return tmp_path

    @pytest.fixture
    def standard_runner() -> MockRunner:
        """Return a default mocked CommandRunner."""
        return make_standard_runner()

    @pytest.fixture
    def system_adapter(tmp_path: Path, standard_runner: MockRunner) -> SystemAdapter:
        """Return an isolated SystemAdapter rooted under tmp_path."""
        return make_system_adapter(tmp_path, standard_runner, is_root=True)
