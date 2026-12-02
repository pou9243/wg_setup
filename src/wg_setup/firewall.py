"""Host firewall backend detection, SSH-first rule planning, NAT templates, and rollback."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from typing import TextIO

from .crypto import (
    atomic_write_secure_file,
    ensure_secure_dir,
    read_secure_file,
    temp_secure_file,
)
from .models import (
    ConflictError,
    ExecutionError,
    ExitCode,
    FirewallBackend,
    UndoAction,
    ValidationError,
    WgEnvironmentError,
    _has_control_char,
    validate_interface_name,
    validate_ipv4_subnet,
    validate_ipv6_subnet,
    validate_nic_name,
    validate_port,
)
from .system import CommandResult, SystemAdapter, SystemPaths

__all__ = [
    "FirewallState",
    "FirewallPlan",
    "detect_firewall_state",
    "select_nat_tool",
    "build_nat_rules",
    "FirewallManager",
]

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

_LC_ALL_C = {"LC_ALL": "C"}

_UFW_ACTIVE_RE = re.compile(r"^\s*status:\s*active\b", re.IGNORECASE | re.MULTILINE)
_NFT_CHAIN_OR_POLICY_RE = re.compile(
    r"(?:\bchain\b|\bpolicy\s+(?:drop|reject)\b)",
    re.IGNORECASE,
)
_IPTABLES_ACTIVE_RE = re.compile(
    r"^\s*(?:-P\s+\S+\s+(?:DROP|REJECT)\b|-A\s+\S+)",
    re.MULTILINE,
)
_UFW_IPV6_LINE_RE = re.compile(
    r"^(\s*IPV6\s*=\s*)([^#\r\n]*?)(\s*(?:#.*)?)$"
)
_UFW_VERSION_RE = re.compile(r"\bufw\s+([0-9]+(?:\.[0-9]+)+)", re.IGNORECASE)
_UFW_MIN_VERSION = (0, 36)
_NFT_ALLOWED_FAMILIES = frozenset({"inet", "ip", "ip6"})
_NFT_ALLOWED_HOOKS = frozenset({"input", "forward"})
_FIREWALLD_ZONE_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", re.ASCII)
_FIREWALLD_POLICY_TARGET_RE = re.compile(r"^\s*target\s*:\s*(\S+)\s*$", re.IGNORECASE)
_FIREWALLD_POLICY_INGRESS_RE = re.compile(
    r"^\s*ingress-zones\s*:\s*(.*)$", re.IGNORECASE
)
_FIREWALLD_POLICY_EGRESS_RE = re.compile(
    r"^\s*egress-zones\s*:\s*(.*)$", re.IGNORECASE
)
_FIREWALLD_MAX_NAME_LEN = 17
_FIREWALLD_DEFAULT_DIR_MODE = 0o750
_FIREWALLD_DEFAULT_FILE_MODE = 0o644
_FIREWALLD_SCOPED_SUBDIRS: tuple[str, ...] = ("zones", "policies")
_FIREWALLD_MANAGED_SUFFIXES: tuple[str, ...] = (".xml", ".xml.old")
_VALID_OS_FAMILIES = frozenset({"debian", "rhel", "unknown"})


@dataclass
class FirewallState:
    """Detected host firewall tools, service states, and active backend."""

    active_backend: FirewallBackend
    has_ufw: bool
    has_nft: bool
    has_iptables: bool
    has_ip6tables: bool
    ipv6_kernel_available: bool = False
    ufw_active: bool = False
    nft_service_active: bool = False
    nft_service_enabled: bool = False
    ufw_version: tuple[int, ...] | None = None
    warnings: list[str] = field(default_factory=list)
    has_firewalld: bool = False
    firewalld_active: bool = False
    firewalld_default_zone: str | None = None
    firewalld_active_zones: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class FirewallPlan:
    """Planned firewall modifications and command previews prior to execution."""

    target_backend: FirewallBackend
    enabling_from_inactive: bool
    modify_firewall: bool
    ssh_ports: list[int]
    wg_port: int
    iface: str
    ext_nic: str
    ipv6_enabled: bool
    commands_preview: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ufw_version: tuple[int, ...] | None = None
    os_family: str | None = None


@dataclass(frozen=True)
class _FileSnapshot:
    """Captured state and permissions of a host system configuration file."""

    target_path: Path
    existed: bool
    mode: int
    snapshot_path: Path | None = None


@dataclass(frozen=True)
class _DirSnapshot:
    """Captured existence and permissions of a host firewalld directory."""

    target_path: Path
    existed: bool
    mode: int


@dataclass(frozen=True)
class _FirewalldSnapshot:
    """Captured directory modes, scoped XML files, and manifest path under /etc/firewalld."""

    dir_snaps: tuple[_DirSnapshot, ...]
    file_snaps: tuple[_FileSnapshot, ...]
    manifest_path: Path | None = None


def _run_probe(
    system: SystemAdapter,
    args: Sequence[str],
    warnings: list[str],
) -> CommandResult | None:
    """Run a read-only probe with LC_ALL=C and check=False, degrading on env/exec errors."""
    try:
        return system.runner.run(args, check=False, env=_LC_ALL_C)
    except (WgEnvironmentError, ExecutionError) as exc:
        safe_exc = _sanitize_ascii_text(str(exc))
        warnings.append(f"Firewall probe '{' '.join(args)}' unavailable: {safe_exc}")
        return None


def _is_nft_service_enabled(
    system: SystemAdapter,
    warnings: list[str] | None = None,
) -> bool:
    """Check whether nftables.service is enabled via systemctl is-enabled --quiet nftables."""
    try:
        res = system.runner.run(
            ["systemctl", "is-enabled", "--quiet", "nftables"],
            check=False,
            env=_LC_ALL_C,
        )
    except (WgEnvironmentError, ExecutionError) as exc:
        if warnings is not None:
            safe_exc = _sanitize_ascii_text(str(exc))
            warnings.append(
                f"Firewall probe 'systemctl is-enabled --quiet nftables' unavailable: {safe_exc}"
            )
        return False

    if res.returncode != 0:
        return False
    state = res.stdout.strip().lower()
    return state not in {"disabled", "masked", "masked-runtime", "not-found"}


def _parse_ufw_version(stdout: str) -> tuple[int, ...] | None:
    """Parse 'ufw --version' stdout into a comparable integer tuple."""
    match = _UFW_VERSION_RE.search(stdout)
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _ensure_ufw_supported_version(version: tuple[int, ...] | None) -> None:
    """Raise WgEnvironmentError if a detected UFW version is older than 0.36."""
    if version is not None and version < _UFW_MIN_VERSION:
        ver_str = ".".join(str(part) for part in version)
        raise WgEnvironmentError(
            f"Unsupported UFW version {ver_str}; UFW >= 0.36 is required."
        )


def _sanitize_ascii_text(text: str) -> str:
    """Normalize text to printable 7-bit ASCII without control characters."""
    chunks: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            chunks.append(" ")
        elif 0x20 <= code < 0x7F:
            chunks.append(ch)
        else:
            chunks.append("?")
    return " ".join("".join(chunks).split())


def _normalize_os_family(os_family: str) -> str:
    """Validate and normalize OS family string to 'debian', 'rhel', or 'unknown'."""
    if not isinstance(os_family, str) or _has_control_char(os_family):
        raise ValidationError(
            "Invalid OS family: expected 'debian', 'rhel', or 'unknown'."
        )
    normalized = os_family.strip().lower()
    if normalized not in _VALID_OS_FAMILIES:
        raise ValidationError(
            "Invalid OS family: expected 'debian', 'rhel', or 'unknown'."
        )
    return normalized


def _resolve_plan_os_family(plan: FirewallPlan, system: SystemAdapter) -> str:
    """Resolve effective OS family from FirewallPlan override or SystemAdapter detection."""
    if plan.os_family is not None:
        return _normalize_os_family(plan.os_family)
    detected = _normalize_os_family(system.get_os_family())
    return detected if detected != "unknown" else "debian"


def _validate_firewalld_zone_name(token: str) -> str | None:
    """Validate a firewalld zone token against ASCII length and character rules."""
    if not isinstance(token, str) or not token or _has_control_char(token):
        return None
    if _FIREWALLD_ZONE_NAME_RE.fullmatch(token) is None:
        return None
    return token


def _parse_firewalld_default_zone(stdout: str) -> str | None:
    """Parse 'firewall-cmd --get-default-zone' output into a validated zone name."""
    non_empty_lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if len(non_empty_lines) != 1:
        return None
    token = non_empty_lines[0]
    if len(token.split()) != 1:
        return None
    return _validate_firewalld_zone_name(token)


def _parse_firewalld_active_zones(stdout: str) -> dict[str, list[str]]:
    """Parse 'firewall-cmd --get-active-zones' output into {zone: [interfaces]}."""
    zones: dict[str, list[str]] = {}
    current_zone: str | None = None

    for raw_line in stdout.splitlines():
        if _has_control_char(raw_line):
            if raw_line and not raw_line[0].isspace():
                current_zone = None
            continue
        if not raw_line or not raw_line.strip():
            continue

        if not raw_line[0].isspace():
            tokens = raw_line.strip().split()
            if len(tokens) == 1 or (len(tokens) == 2 and tokens[1] == "(default)"):
                zone_name = _validate_firewalld_zone_name(tokens[0])
            else:
                zone_name = None
            current_zone = zone_name
            if current_zone is not None:
                zones.setdefault(current_zone, [])
            continue

        if current_zone is None:
            continue

        stripped = raw_line.strip()
        if stripped.startswith("interfaces:"):
            iface_str = stripped[len("interfaces:"):].strip()
            existing = zones[current_zone]
            for nic_tok in iface_str.split():
                try:
                    valid_nic = validate_nic_name(nic_tok)
                except ValidationError:
                    continue
                if valid_nic not in existing:
                    existing.append(valid_nic)
        elif stripped.startswith("sources:"):
            zones.setdefault(current_zone, [])

    return zones


def _derive_firewalld_names(iface: str) -> tuple[str, str]:
    """Derive safe, collision-resistant firewalld zone and policy names (<= 17 ASCII chars)."""
    valid_iface = validate_interface_name(iface)
    needs_sanitize = ("." in valid_iface) or ("+" in valid_iface)
    digest = hashlib.sha256(valid_iface.encode("ascii")).hexdigest()[:6]
    sanitized_stem = (
        valid_iface.replace(".", "-").replace("+", "-")[:6].rstrip("-") or "wg"
    )
    direct_zone = f"wg-setup-{valid_iface}"
    zone_name = (
        direct_zone
        if not needs_sanitize and len(direct_zone) <= _FIREWALLD_MAX_NAME_LEN
        else f"wgz-{sanitized_stem}-{digest}"
    )
    direct_policy = f"wg-fwd-{valid_iface}"
    policy_name = (
        direct_policy
        if not needs_sanitize and len(direct_policy) <= _FIREWALLD_MAX_NAME_LEN
        else f"wgf-{sanitized_stem}-{digest}"
    )
    return (zone_name, policy_name)


def _build_firewalld_ssh_rich_rule(ssh_port: int) -> str:
    """Render top-priority firewalld rich rule permitting SSH TCP traffic."""
    valid_port = validate_port(ssh_port, "SSH port")
    return f'rule priority="-32768" port port="{valid_port}" protocol="tcp" accept'


def _parse_firewalld_name_list(stdout: str) -> set[str]:
    """Parse space/newline-separated firewalld zone or policy names."""
    names: set[str] = set()
    for token in stdout.split():
        valid_name = _validate_firewalld_zone_name(token)
        if valid_name is not None:
            names.add(valid_name)
    return names


def _parse_firewalld_zone_tokens(raw_value: str) -> list[str]:
    """Parse space-separated firewalld policy zone tokens, ignoring empty/(none)."""
    zones: list[str] = []
    for tok in raw_value.split():
        if tok.lower() == "(none)":
            continue
        valid_zone = _validate_firewalld_zone_name(tok)
        if valid_zone is not None and valid_zone not in zones:
            zones.append(valid_zone)
    return zones


def _parse_firewalld_policy_info(
    stdout: str,
) -> tuple[str | None, list[str], list[str]]:
    """Extract target, ingress-zones, and egress-zones from '--info-policy' output."""
    target: str | None = None
    ingress_zones: list[str] = []
    egress_zones: list[str] = []

    for line in stdout.splitlines():
        if _has_control_char(line):
            continue
        target_match = _FIREWALLD_POLICY_TARGET_RE.match(line)
        if target_match is not None:
            tok = target_match.group(1).strip()
            if tok and tok.lower() != "(none)":
                target = tok.upper()
            continue
        ingress_match = _FIREWALLD_POLICY_INGRESS_RE.match(line)
        if ingress_match is not None:
            for zone in _parse_firewalld_zone_tokens(ingress_match.group(1)):
                if zone not in ingress_zones:
                    ingress_zones.append(zone)
            continue
        egress_match = _FIREWALLD_POLICY_EGRESS_RE.match(line)
        if egress_match is not None:
            for zone in _parse_firewalld_zone_tokens(egress_match.group(1)):
                if zone not in egress_zones:
                    egress_zones.append(zone)

    return (target, ingress_zones, egress_zones)


def _parse_firewalld_policy_target(stdout: str) -> str | None:
    """Extract uppercase target value from 'firewall-cmd --info-policy' output."""
    target, _, _ = _parse_firewalld_policy_info(stdout)
    return target


def _query_firewalld_bool(
    system: SystemAdapter,
    base_cmd: Sequence[str],
    extra_args: Sequence[str],
) -> bool:
    """Execute a firewalld --query-* command and return True only when rc=0 and stdout='yes'."""
    res = system.runner.run([*base_cmd, *extra_args], check=False, env=_LC_ALL_C)
    return res.returncode == 0 and res.stdout.strip().lower() == "yes"


def _get_firewalld_zone_of_interface(
    system: SystemAdapter,
    base_cmd: Sequence[str],
    iface_or_nic: str,
) -> str | None:
    """Query the firewalld zone bound to iface_or_nic, returning None if unbound or invalid."""
    res = system.runner.run(
        [*base_cmd, f"--get-zone-of-interface={iface_or_nic}"],
        check=False,
        env=_LC_ALL_C,
    )
    if res.returncode != 0:
        return None
    return _parse_firewalld_default_zone(res.stdout)


def _resolve_firewalld_zones(
    system: SystemAdapter,
    *,
    enabling_from_inactive: bool,
    ext_nic: str,
    iface_zone: str,
) -> tuple[str, list[str]]:
    """Resolve egress zone and sorted target INPUT zones for active or offline firewalld."""
    if enabling_from_inactive:
        offline_cmd = ["firewall-offline-cmd"]
        def_res = system.runner.run(
            [*offline_cmd, "--get-default-zone"],
            check=False,
            env=_LC_ALL_C,
        )
        default_zone = (
            _parse_firewalld_default_zone(def_res.stdout)
            if def_res.returncode == 0
            else None
        )
        egress_zone = _get_firewalld_zone_of_interface(system, offline_cmd, ext_nic)
        if egress_zone is None:
            egress_zone = default_zone
        if egress_zone is None:
            raise ExecutionError(
                "Unable to determine firewalld egress zone or default zone in offline mode."
            )
        input_zones_set: set[str] = {egress_zone}
        if default_zone is not None:
            input_zones_set.add(default_zone)
        if iface_zone != egress_zone:
            input_zones_set.discard(iface_zone)
        return (egress_zone, sorted(input_zones_set))

    egress_zone = _get_firewalld_zone_of_interface(system, ["firewall-cmd"], ext_nic)
    if egress_zone is None:
        egress_zone = _get_firewalld_zone_of_interface(
            system,
            ["firewall-cmd", "--permanent"],
            ext_nic,
        )

    def_res = system.runner.run(
        ["firewall-cmd", "--get-default-zone"],
        check=False,
        env=_LC_ALL_C,
    )
    default_zone = (
        _parse_firewalld_default_zone(def_res.stdout)
        if def_res.returncode == 0
        else None
    )
    if egress_zone is None:
        egress_zone = default_zone
    if egress_zone is None:
        raise ExecutionError(
            "Unable to determine firewalld egress zone or default zone."
        )

    active_res = system.runner.run(
        ["firewall-cmd", "--get-active-zones"],
        check=False,
        env=_LC_ALL_C,
    )
    if active_res.returncode != 0:
        raise ExecutionError(
            f"Failed to query active firewalld zones (exit code {active_res.returncode})."
        )
    active_map = _parse_firewalld_active_zones(active_res.stdout)
    input_zones_set = set(active_map.keys()) | {egress_zone}
    if default_zone is not None:
        input_zones_set.add(default_zone)
    if iface_zone not in active_map and iface_zone != egress_zone:
        input_zones_set.discard(iface_zone)
    return (egress_zone, sorted(input_zones_set))


def _is_existing_system_regular_file(path: Path) -> bool:
    """Return True if path exists and is a regular file via lstat (rejecting symlinks)."""
    try:
        lst = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(lst.st_mode)


def _check_iptables_active(
    system: SystemAdapter,
    binary: str,
    warnings: list[str],
) -> bool:
    """Probe iptables/ip6tables -S for DROP/REJECT policies or explicit -A rules."""
    res = _run_probe(system, [binary, "-S"], warnings)
    if res is None:
        return False
    if res.returncode != 0:
        warnings.append(
            f"Firewall probe '{binary} -S' exited with status {res.returncode}."
        )
        return False
    return _IPTABLES_ACTIVE_RE.search(res.stdout) is not None


def detect_firewall_state(system: SystemAdapter) -> FirewallState:
    """Detect available firewall tools and active host firewall backend in priority order."""
    if not isinstance(system, SystemAdapter):
        raise ValidationError("Invalid SystemAdapter instance.")

    warnings: list[str] = []
    has_ufw = system.command_exists("ufw")
    has_firewalld = system.command_exists("firewall-cmd")
    has_nft = system.command_exists("nft")
    has_iptables = system.command_exists("iptables")
    has_ip6tables = system.command_exists("ip6tables")
    ipv6_kernel_available = system.is_ipv6_kernel_available()

    ufw_active = False
    ufw_version: tuple[int, ...] | None = None
    if has_ufw:
        ufw_res = _run_probe(system, ["ufw", "status"], warnings)
        if ufw_res is not None:
            if ufw_res.returncode != 0:
                warnings.append(
                    f"Firewall probe 'ufw status' exited with status {ufw_res.returncode}."
                )
            else:
                ufw_active = _UFW_ACTIVE_RE.search(ufw_res.stdout) is not None

        ver_res = _run_probe(system, ["ufw", "--version"], warnings)
        if ver_res is not None:
            if ver_res.returncode != 0:
                warnings.append(
                    f"Firewall probe 'ufw --version' exited with status {ver_res.returncode}."
                )
            else:
                ufw_version = _parse_ufw_version(ver_res.stdout)
                if ufw_version is None:
                    warnings.append("Unable to parse 'ufw --version' output.")

    firewalld_active = False
    firewalld_default_zone: str | None = None
    firewalld_active_zones: dict[str, list[str]] = {}
    if has_firewalld:
        fwd_res = _run_probe(system, ["firewall-cmd", "--state"], warnings)
        if fwd_res is not None:
            if fwd_res.returncode == 0 and fwd_res.stdout.strip().lower() == "running":
                firewalld_active = True
            else:
                combined = f"{fwd_res.stdout}\n{fwd_res.stderr}"
                if fwd_res.returncode not in (0, 252) and "not running" not in combined.lower():
                    warnings.append(
                        "Firewall probe 'firewall-cmd --state' exited with status "
                        f"{fwd_res.returncode}."
                    )

        if firewalld_active:
            def_zone_res = _run_probe(
                system,
                ["firewall-cmd", "--get-default-zone"],
                warnings,
            )
            if def_zone_res is not None:
                if def_zone_res.returncode != 0:
                    warnings.append(
                        "Firewall probe 'firewall-cmd --get-default-zone' exited with status "
                        f"{def_zone_res.returncode}."
                    )
                else:
                    firewalld_default_zone = _parse_firewalld_default_zone(def_zone_res.stdout)
                    if firewalld_default_zone is None:
                        warnings.append(
                            "Unable to parse 'firewall-cmd --get-default-zone' output."
                        )

            active_zones_res = _run_probe(
                system,
                ["firewall-cmd", "--get-active-zones"],
                warnings,
            )
            if active_zones_res is not None:
                if active_zones_res.returncode != 0:
                    warnings.append(
                        "Firewall probe 'firewall-cmd --get-active-zones' exited with status "
                        f"{active_zones_res.returncode}."
                    )
                else:
                    firewalld_active_zones = _parse_firewalld_active_zones(
                        active_zones_res.stdout
                    )
                    if active_zones_res.stdout.strip() and not firewalld_active_zones:
                        warnings.append(
                            "Unable to parse 'firewall-cmd --get-active-zones' output."
                        )

    nft_service_active = False
    nft_service_enabled = False
    nft_ruleset_active = False
    if has_nft and not firewalld_active:
        svc_active_res = _run_probe(
            system,
            ["systemctl", "is-active", "--quiet", "nftables"],
            warnings,
        )
        nft_service_active = svc_active_res is not None and svc_active_res.returncode == 0
        nft_service_enabled = _is_nft_service_enabled(system, warnings)

        if not ufw_active and not nft_service_active:
            nft_res = _run_probe(system, ["nft", "list", "ruleset"], warnings)
            if nft_res is not None:
                if nft_res.returncode != 0:
                    warnings.append(
                        f"Firewall probe 'nft list ruleset' exited with status {nft_res.returncode}."
                    )
                else:
                    nft_ruleset_active = _NFT_CHAIN_OR_POLICY_RE.search(nft_res.stdout) is not None

    nft_active = (not firewalld_active) and (nft_service_active or nft_ruleset_active)

    iptables_active = False
    if not ufw_active and not firewalld_active and not nft_active and has_iptables:
        iptables_active = _check_iptables_active(system, "iptables", warnings)
        if not iptables_active and ipv6_kernel_available and has_ip6tables:
            iptables_active = _check_iptables_active(system, "ip6tables", warnings)

    if ufw_active:
        active_backend = FirewallBackend.UFW
    elif firewalld_active:
        active_backend = FirewallBackend.FIREWALLD
    elif nft_active:
        active_backend = FirewallBackend.NFTABLES
    elif iptables_active:
        active_backend = FirewallBackend.IPTABLES
    else:
        active_backend = FirewallBackend.NONE

    return FirewallState(
        active_backend=active_backend,
        has_ufw=has_ufw,
        has_nft=has_nft,
        has_iptables=has_iptables,
        has_ip6tables=has_ip6tables,
        ipv6_kernel_available=ipv6_kernel_available,
        ufw_active=ufw_active,
        nft_service_active=nft_service_active,
        nft_service_enabled=nft_service_enabled,
        ufw_version=ufw_version,
        warnings=warnings,
        has_firewalld=has_firewalld,
        firewalld_active=firewalld_active,
        firewalld_default_zone=firewalld_default_zone,
        firewalld_active_zones=firewalld_active_zones,
    )


def select_nat_tool(
    target_backend: FirewallBackend,
    has_nft: bool,
    has_iptables: bool,
    has_ip6tables: bool = False,
    ipv6_enabled: bool = False,
    *,
    strict: bool = False,
) -> tuple[str, list[str]]:
    """Select 'nft' or 'iptables' for WireGuard PostUp/PostDown NAT rules."""
    if not isinstance(target_backend, FirewallBackend):
        raise ValidationError("Invalid target firewall backend.")

    iptables_ready = has_iptables and (not ipv6_enabled or has_ip6tables)

    if target_backend in (FirewallBackend.NFTABLES, FirewallBackend.FIREWALLD):
        if has_nft:
            return ("nft", [])
        if iptables_ready:
            return (
                "iptables",
                [
                    f"Target firewall is {target_backend.value}, but 'nft' was not found; "
                    "falling back to 'iptables' NAT rules."
                ],
            )
    else:
        if not iptables_ready and has_nft:
            return ("nft", [])
        if iptables_ready:
            return ("iptables", [])

    if ipv6_enabled and has_iptables and not has_ip6tables:
        missing_msg = (
            "IPv6 NAT requires 'ip6tables' or 'nft', neither of which was found."
        )
    else:
        missing_msg = (
            "No supported NAT tool ('iptables' or 'nft') was found on PATH."
        )

    if strict:
        raise WgEnvironmentError(missing_msg)
    return ("iptables", [missing_msg])


def _derive_nft_nat_table_name(iface: str) -> str:
    """Derive an nftables-safe, collision-free NAT table name for an interface."""
    valid_iface = validate_interface_name(iface)
    if "." not in valid_iface and "+" not in valid_iface:
        return f"wg_setup_{valid_iface}"
    digest = hashlib.sha256(valid_iface.encode("ascii")).hexdigest()[:12]
    stem = valid_iface.replace(".", "-").replace("+", "-")[:12].strip("-") or "wg"
    return f"wg_setup_nat_{stem}_{digest}"


def build_nat_rules(
    nat_tool: str,
    iface: str,
    ext_nic: str,
    ipv4_subnet: str,
    ipv6_subnet: str | None = None,
    *,
    target_backend: FirewallBackend = FirewallBackend.NONE,
) -> tuple[list[str], list[str]]:
    """Build validated PostUp and PostDown NAT/forwarding rules for wg0.conf."""
    if nat_tool not in ("nft", "iptables"):
        raise ValidationError("Invalid NAT tool: expected 'nft' or 'iptables'.")
    if not isinstance(target_backend, FirewallBackend):
        raise ValidationError("Invalid target firewall backend.")

    valid_iface = validate_interface_name(iface)
    valid_nic = validate_nic_name(ext_nic)
    net4 = validate_ipv4_subnet(ipv4_subnet)
    net6 = validate_ipv6_subnet(ipv6_subnet) if ipv6_subnet is not None else None

    if nat_tool == "nft":
        table_name = _derive_nft_nat_table_name(valid_iface)
        post_up = [
            f"nft add table inet {table_name}",
            (
                f"nft add chain inet {table_name} postrouting "
                "'{ type nat hook postrouting priority srcnat; policy accept; }'"
            ),
            (
                f"nft add rule inet {table_name} postrouting "
                f"oifname '\"{valid_nic}\"' ip saddr {net4} masquerade"
            ),
        ]
        if net6 is not None:
            post_up.append(
                f"nft add rule inet {table_name} postrouting "
                f"oifname '\"{valid_nic}\"' ip6 saddr {net6} masquerade"
            )
        post_down = [f"nft delete table inet {table_name} 2>/dev/null || true"]
        return (post_up, post_down)

    post_up = []
    post_down = []
    include_forward = target_backend not in (
        FirewallBackend.UFW,
        FirewallBackend.FIREWALLD,
    )

    family_specs: list[tuple[str, str]] = [("iptables", str(net4))]
    if net6 is not None:
        family_specs.append(("ip6tables", str(net6)))

    for binary, subnet_cidr in family_specs:
        if include_forward:
            post_up.append(
                f"{binary} -I FORWARD 1 -i {valid_iface} -o {valid_nic} -j ACCEPT"
            )
            post_up.append(
                f"{binary} -I FORWARD 1 -i {valid_nic} -o {valid_iface} "
                "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
            )
            post_down.append(
                f"{binary} -D FORWARD -i {valid_iface} -o {valid_nic} -j ACCEPT 2>/dev/null || true"
            )
            post_down.append(
                f"{binary} -D FORWARD -i {valid_nic} -o {valid_iface} "
                "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true"
            )
        post_up.append(
            f"{binary} -t nat -A POSTROUTING -s {subnet_cidr} -o {valid_nic} -j MASQUERADE"
        )
        post_down.append(
            f"{binary} -t nat -D POSTROUTING -s {subnet_cidr} -o {valid_nic} "
            "-j MASQUERADE 2>/dev/null || true"
        )

    return (post_up, post_down)


def _normalize_ssh_ports(ssh_ports: Sequence[int]) -> list[int]:
    """Validate and return sorted unique TCP SSH port numbers."""
    if isinstance(ssh_ports, (str, bytes, bytearray)) or not isinstance(ssh_ports, Sequence):
        raise ValidationError("Invalid SSH ports: expected a sequence of port integers.")
    return sorted({validate_port(port, "SSH port") for port in ssh_ports})


def _inspect_system_dir(path: Path) -> tuple[bool, int]:
    """Verify path is a non-symlink directory via lstat+O_DIRECTORY|O_NOFOLLOW and return mode."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return (False, _FIREWALLD_DEFAULT_DIR_MODE)
    except NotADirectoryError as exc:
        raise ExecutionError(f"System directory ancestor is not a directory: {path}") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe system directory: {path}") from exc
        raise ExecutionError(f"Failed to inspect system directory {path}: {exc}") from exc

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise ExecutionError(f"Refusing symlink or non-directory system path: {path}")

    try:
        fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except FileNotFoundError:
        return (False, _FIREWALLD_DEFAULT_DIR_MODE)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO):
            raise ExecutionError(f"Refusing symlink or non-directory system path: {path}") from exc
        raise ExecutionError(f"Failed to open system directory {path}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            raise ExecutionError(f"Refusing replaced or non-directory system path: {path}")
        return (True, stat.S_IMODE(fst.st_mode))
    except OSError as exc:
        raise ExecutionError(f"Failed to verify system directory {path}: {exc}") from exc
    finally:
        os.close(fd)


def _fchmod_system_dir(path: Path, mode: int) -> None:
    """Apply exact permissions to an existing non-symlink directory via O_DIRECTORY|O_NOFOLLOW."""
    try:
        lst = os.lstat(path)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe system directory: {path}") from exc
        raise ExecutionError(f"Failed to inspect system directory {path}: {exc}") from exc

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise ExecutionError(f"Refusing symlink or non-directory system path: {path}")

    try:
        fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO):
            raise ExecutionError(f"Refusing symlink or non-directory system path: {path}") from exc
        raise ExecutionError(f"Failed to open system directory {path}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            raise ExecutionError(f"Refusing replaced or non-directory system path: {path}")
        os.fchmod(fd, mode)
    except OSError as exc:
        raise ExecutionError(f"Failed to set permissions on system directory {path}: {exc}") from exc
    finally:
        os.close(fd)


def _ensure_parent_dir_without_chmod(parent: Path, *, create_mode: int = 0o755) -> None:
    """Verify/create parent directories without changing permissions of existing ancestors."""
    try:
        lst = os.lstat(parent)
    except FileNotFoundError:
        pass
    except NotADirectoryError as exc:
        raise ExecutionError(f"Parent path is not a directory: {parent}") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe parent path: {parent}") from exc
        raise ExecutionError(f"Failed to inspect parent directory {parent}: {exc}") from exc
    else:
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
            raise ExecutionError(f"Refusing symlink or non-directory parent: {parent}")
        return

    to_create: list[Path] = []
    cur = parent
    while True:
        try:
            lst = os.lstat(cur)
        except FileNotFoundError:
            to_create.append(cur)
            next_parent = cur.parent
            if next_parent == cur:
                raise ExecutionError(f"Root directory missing for path: {parent}")
            cur = next_parent
        except OSError as exc:
            raise ExecutionError(f"Failed to inspect ancestor directory {cur}: {exc}") from exc
        else:
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                raise ExecutionError(f"Refusing symlink or non-directory ancestor: {cur}")
            break

    for missing_dir in reversed(to_create):
        try:
            os.mkdir(missing_dir, create_mode)
        except FileExistsError:
            lst = os.lstat(missing_dir)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                raise ExecutionError(f"Refusing symlink or non-directory ancestor: {missing_dir}")
        except OSError as exc:
            raise ExecutionError(f"Failed to create directory {missing_dir}: {exc}") from exc
        else:
            _fchmod_system_dir(missing_dir, create_mode)


def _safe_read_system_bytes(path: Path) -> tuple[bool, bytes | None, int | None]:
    """Read raw bytes from a host system file via lstat + O_NOFOLLOW|O_NONBLOCK + fstat(S_ISREG)."""
    try:
        parent_lst = os.lstat(path.parent)
    except FileNotFoundError:
        return (False, None, None)
    except NotADirectoryError as exc:
        raise ExecutionError(f"Refusing system file under non-directory parent: {path}") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe system file parent: {path}") from exc
        raise ExecutionError(f"Failed to inspect system file parent {path}: {exc}") from exc

    if stat.S_ISLNK(parent_lst.st_mode) or not stat.S_ISDIR(parent_lst.st_mode):
        raise ExecutionError(f"Refusing system file under symlink or non-directory: {path}")

    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return (False, None, None)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe system file: {path}") from exc
        raise ExecutionError(f"Failed to inspect system file {path}: {exc}") from exc

    if not stat.S_ISREG(lst.st_mode):
        raise ExecutionError(f"Refusing symlink or non-regular system file: {path}")

    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return (False, None, None)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
            raise ExecutionError(f"Refusing symlink or non-regular system file: {path}") from exc
        raise ExecutionError(f"Failed to open system file {path}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
            raise ExecutionError(f"Refusing replaced or non-regular system file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        mode = stat.S_IMODE(fst.st_mode)
    except OSError as exc:
        raise ExecutionError(f"Failed to read system file {path}: {exc}") from exc
    finally:
        os.close(fd)

    return (True, raw_bytes, mode)


def _safe_read_system_file(path: Path) -> tuple[bool, str | None, int | None]:
    """Read a UTF-8 host system file via lstat + O_NOFOLLOW|O_NONBLOCK + fstat(S_ISREG)."""
    existed, raw_bytes, mode = _safe_read_system_bytes(path)
    if not existed or raw_bytes is None:
        return (False, None, None)
    try:
        return (True, raw_bytes.decode("utf-8"), mode)
    except UnicodeDecodeError as exc:
        raise ExecutionError(f"Failed to decode system file {path} as UTF-8.") from exc


def _inspect_system_target_regular(path: Path) -> None:
    """Verify existing system file target is a regular file (not symlink/FIFO/dir/special)."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe system file target: {path}") from exc
        raise ExecutionError(f"Failed to inspect system file target {path}: {exc}") from exc

    if not stat.S_ISREG(lst.st_mode):
        raise ExecutionError(f"Refusing symlink or non-regular system file target: {path}")


def _atomic_replace_system_bytes(
    path: Path,
    content: bytes,
    *,
    mode: int = 0o644,
    dir_create_mode: int = 0o755,
) -> None:
    """Atomically write/replace raw bytes in a host system file without chmodding existing dirs."""
    _ensure_parent_dir_without_chmod(path.parent, create_mode=dir_create_mode)
    _inspect_system_target_regular(path)

    try:
        dir_fd = os.open(path.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
            raise ExecutionError(f"Refusing symlink or non-directory parent for {path}") from exc
        raise ExecutionError(f"Failed to open parent directory for {path}: {exc}") from exc

    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK
    fd: int | None = None
    try:
        try:
            fd = os.open(tmp_path, flags, mode)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
                raise ExecutionError(f"Refusing unsafe temporary file {tmp_path}") from exc
            raise ExecutionError(f"Failed to create temporary system file {tmp_path}: {exc}") from exc

        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ExecutionError(f"Refusing non-regular temporary file {tmp_path}")
        os.fchmod(fd, mode)
        view = memoryview(content)
        written = 0
        while written < len(content):
            chunk_written = os.write(fd, view[written:])
            if chunk_written <= 0:
                raise ExecutionError(f"Short write while writing temporary file {tmp_path}")
            written += chunk_written
        os.fsync(fd)
        os.close(fd)
        fd = None

        _inspect_system_target_regular(path)
        os.replace(tmp_path, path)
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise
    except BaseException as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_lst = os.lstat(tmp_path)
            if stat.S_ISREG(tmp_lst.st_mode):
                os.unlink(tmp_path)
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise ExecutionError(f"Failed to atomically replace system file {path}: {exc}") from exc
        raise
    finally:
        os.close(dir_fd)


def _atomic_replace_system_file(
    path: Path,
    content: str,
    *,
    mode: int = 0o644,
    dir_create_mode: int = 0o755,
) -> None:
    """Atomically write/replace a UTF-8 host system file without modifying parent permissions."""
    _atomic_replace_system_bytes(
        path,
        content.encode("utf-8"),
        mode=mode,
        dir_create_mode=dir_create_mode,
    )


def _safe_unlink_system_file(path: Path) -> bool:
    """Safely unlink a host system file only if parent is non-symlink dir and target is S_ISREG."""
    try:
        parent_lst = os.lstat(path.parent)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe parent path for unlink: {path}") from exc
        raise ExecutionError(f"Failed to inspect parent directory for {path}: {exc}") from exc

    if stat.S_ISLNK(parent_lst.st_mode) or not stat.S_ISDIR(parent_lst.st_mode):
        raise ExecutionError(f"Refusing to unlink under symlink or non-directory: {path}")

    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ExecutionError(f"Refusing unsafe system file unlink: {path}") from exc
        raise ExecutionError(f"Failed to inspect system file for unlink {path}: {exc}") from exc

    if not stat.S_ISREG(lst.st_mode):
        raise ExecutionError(f"Refusing to unlink symlink or non-regular system file: {path}")

    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ExecutionError(f"Failed to unlink system file {path}: {exc}") from exc
    return True


def _snapshot_system_file(
    target_path: Path,
    snap_root: Path,
    snap_name: str,
    *,
    default_mode: int = 0o644,
) -> tuple[_FileSnapshot, str | None]:
    """Snapshot a system file into snapshot_dir with 0600 permissions if it exists."""
    existed, content, orig_mode = _safe_read_system_file(target_path)
    if not existed or content is None:
        return (_FileSnapshot(target_path=target_path, existed=False, mode=default_mode), None)

    snap_path = atomic_write_secure_file(
        snap_root / snap_name,
        content,
        mode=0o600,
        allow_overwrite=True,
        config_dir=snap_root,
        check_managed_dir=True,
    )
    return (
        _FileSnapshot(
            target_path=target_path,
            existed=True,
            mode=orig_mode if orig_mode is not None else default_mode,
            snapshot_path=snap_path,
        ),
        content,
    )


def _restore_system_file(snap: _FileSnapshot) -> None:
    """Restore a host system file from snapshot, or unlink if it did not previously exist."""
    if not snap.existed:
        _safe_unlink_system_file(snap.target_path)
        return
    if snap.snapshot_path is None:
        raise ExecutionError(f"Missing snapshot file for {snap.target_path}")
    content = read_secure_file(snap.snapshot_path)
    _atomic_replace_system_file(snap.target_path, content, mode=snap.mode)


def _is_scoped_firewalld_filename(name: str, *, is_top_level: bool) -> bool:
    """Return True for scoped firewalld configuration filenames."""
    if is_top_level and name == "firewalld.conf":
        return True
    return name.endswith(_FIREWALLD_MANAGED_SUFFIXES)


def _write_snapshot_blob_bytes(dest_path: Path, raw_bytes: bytes) -> None:
    """Create a 0600 snapshot blob via O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK and fsync."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK
    fd: int | None = None
    created = False
    try:
        try:
            fd = os.open(dest_path, flags, 0o600)
            created = True
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
                raise ExecutionError(f"Refusing unsafe snapshot path: {dest_path}") from exc
            raise ExecutionError(f"Failed to create snapshot blob {dest_path}: {exc}") from exc

        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ExecutionError(f"Refusing non-regular snapshot blob: {dest_path}")
        os.fchmod(fd, 0o600)
        view = memoryview(raw_bytes)
        written = 0
        while written < len(raw_bytes):
            chunk_written = os.write(fd, view[written:])
            if chunk_written <= 0:
                raise ExecutionError(f"Short write while writing snapshot blob {dest_path}")
            written += chunk_written
        os.fsync(fd)
    except BaseException as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = None
        if created:
            try:
                lst = os.lstat(dest_path)
                if stat.S_ISREG(lst.st_mode):
                    os.unlink(dest_path)
            except OSError:
                pass
        if isinstance(exc, OSError):
            raise ExecutionError(f"Failed to write snapshot blob {dest_path}: {exc}") from exc
        raise
    finally:
        if fd is not None:
            os.close(fd)


def _snapshot_firewalld_state(
    firewalld_dir: Path,
    snap_root: Path,
) -> _FirewalldSnapshot:
    """Snapshot /etc/firewalld directory modes and scoped XML/conf files with 0600 blobs."""
    zones_dir = firewalld_dir / _FIREWALLD_SCOPED_SUBDIRS[0]
    policies_dir = firewalld_dir / _FIREWALLD_SCOPED_SUBDIRS[1]
    scoped_dirs: tuple[tuple[Path, bool], ...] = (
        (firewalld_dir, True),
        (zones_dir, False),
        (policies_dir, False),
    )

    dir_snaps: list[_DirSnapshot] = []
    file_snaps: list[_FileSnapshot] = []
    blob_idx = 0

    for dir_path, is_top_level in scoped_dirs:
        existed, dir_mode = _inspect_system_dir(dir_path)
        dir_snaps.append(
            _DirSnapshot(target_path=dir_path, existed=existed, mode=dir_mode)
        )
        if not existed:
            continue

        with os.scandir(dir_path) as it:
            entries = sorted(it, key=lambda item: item.name)

        for entry in entries:
            if not _is_scoped_firewalld_filename(entry.name, is_top_level=is_top_level):
                continue
            entry_path = dir_path / entry.name
            read_ok, raw_bytes, file_mode = _safe_read_system_bytes(entry_path)
            if not read_ok or raw_bytes is None:
                continue
            blob_path = snap_root / f"fwd_{blob_idx:04d}.bak"
            _write_snapshot_blob_bytes(blob_path, raw_bytes)
            blob_idx += 1
            file_snaps.append(
                _FileSnapshot(
                    target_path=entry_path,
                    existed=True,
                    mode=file_mode if file_mode is not None else _FIREWALLD_DEFAULT_FILE_MODE,
                    snapshot_path=blob_path,
                )
            )

    manifest_data = {
        "firewalld_dir": str(firewalld_dir),
        "dirs": [
            {
                "target_path": str(ds.target_path),
                "existed": ds.existed,
                "mode": ds.mode,
            }
            for ds in dir_snaps
        ],
        "files": [
            {
                "target_path": str(fs.target_path),
                "mode": fs.mode,
                "blob": str(fs.snapshot_path) if fs.snapshot_path is not None else None,
            }
            for fs in file_snaps
        ],
    }
    manifest_path = atomic_write_secure_file(
        snap_root / "firewalld_manifest.json",
        json.dumps(manifest_data, indent=2, sort_keys=True) + "\n",
        mode=0o600,
        allow_overwrite=True,
        config_dir=snap_root,
        check_managed_dir=True,
    )
    return _FirewalldSnapshot(
        dir_snaps=tuple(dir_snaps),
        file_snaps=tuple(file_snaps),
        manifest_path=manifest_path,
    )


def _restore_firewalld_state(
    firewalld_dir: Path,
    snapshot: _FirewalldSnapshot,
) -> tuple[list[Path], list[str]]:
    """Restore firewalld directories/files preserving modes and unlinking new XML files."""
    restored_existing_files: list[Path] = []
    errors: list[str] = []

    for dir_snap in snapshot.dir_snaps:
        if not dir_snap.existed:
            continue
        try:
            existed_now, _ = _inspect_system_dir(dir_snap.target_path)
            if not existed_now:
                _ensure_parent_dir_without_chmod(
                    dir_snap.target_path,
                    create_mode=dir_snap.mode,
                )
                _fchmod_system_dir(dir_snap.target_path, dir_snap.mode)
        except BaseException as exc:
            errors.append(str(exc))

    snap_paths_set: set[Path] = set()
    for file_snap in snapshot.file_snaps:
        snap_paths_set.add(file_snap.target_path)
        if not file_snap.existed:
            continue
        if file_snap.snapshot_path is None:
            errors.append(f"Missing snapshot blob for {file_snap.target_path}")
            continue
        try:
            read_ok, raw_bytes, _ = _safe_read_system_bytes(file_snap.snapshot_path)
            if not read_ok or raw_bytes is None:
                errors.append(f"Snapshot blob missing for {file_snap.target_path}")
                continue
            _atomic_replace_system_bytes(
                file_snap.target_path,
                raw_bytes,
                mode=file_snap.mode,
                dir_create_mode=_FIREWALLD_DEFAULT_DIR_MODE,
            )
            restored_existing_files.append(file_snap.target_path)
        except BaseException as exc:
            errors.append(str(exc))

    zones_dir = firewalld_dir / _FIREWALLD_SCOPED_SUBDIRS[0]
    policies_dir = firewalld_dir / _FIREWALLD_SCOPED_SUBDIRS[1]
    for dir_path in (firewalld_dir, zones_dir, policies_dir):
        try:
            existed_now, _ = _inspect_system_dir(dir_path)
        except BaseException as exc:
            errors.append(str(exc))
            continue
        if not existed_now:
            continue
        try:
            with os.scandir(dir_path) as it:
                entries = sorted(it, key=lambda item: item.name)
        except OSError as exc:
            errors.append(f"Failed to scan firewalld directory {dir_path}: {exc}")
            continue
        for entry in entries:
            if not entry.name.endswith(_FIREWALLD_MANAGED_SUFFIXES):
                continue
            entry_path = dir_path / entry.name
            if entry_path in snap_paths_set:
                continue
            try:
                _safe_unlink_system_file(entry_path)
            except BaseException as exc:
                errors.append(str(exc))

    for dir_snap in reversed(snapshot.dir_snaps):
        try:
            existed_now, _ = _inspect_system_dir(dir_snap.target_path)
        except BaseException as exc:
            errors.append(str(exc))
            continue
        if not existed_now:
            continue
        if dir_snap.existed:
            try:
                _fchmod_system_dir(dir_snap.target_path, dir_snap.mode)
            except BaseException as exc:
                errors.append(str(exc))
        else:
            try:
                with os.scandir(dir_snap.target_path) as it:
                    is_empty = next(it, None) is None
                if is_empty:
                    os.rmdir(dir_snap.target_path)
                else:
                    _fchmod_system_dir(
                        dir_snap.target_path,
                        _FIREWALLD_DEFAULT_DIR_MODE,
                    )
            except BaseException as exc:
                errors.append(str(exc))

    return (restored_existing_files, errors)


def _ensure_ufw_ipv6_enabled(content: str | None) -> tuple[str, bool]:
    """Ensure IPV6=yes is configured in /etc/default/ufw content."""
    if content is None:
        return ("IPV6=yes\n", True)

    changed = False
    found_ipv6 = False
    out_chunks: list[str] = []

    for raw_line in content.splitlines(keepends=True):
        if raw_line.endswith("\r\n"):
            line, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith(("\n", "\r")):
            line, eol = raw_line[:-1], raw_line[-1]
        else:
            line, eol = raw_line, ""

        match = _UFW_IPV6_LINE_RE.match(line)
        if match is not None:
            found_ipv6 = True
            val_raw = match.group(2).strip()
            if len(val_raw) >= 2 and val_raw[0] == val_raw[-1] and val_raw[0] in ('"', "'"):
                val_norm = val_raw[1:-1].strip().lower()
            else:
                val_norm = val_raw.lower()
            if val_norm == "yes":
                out_chunks.append(raw_line)
            else:
                changed = True
                out_chunks.append(f"IPV6=yes{match.group(3)}{eol}")
        else:
            out_chunks.append(raw_line)

    result = "".join(out_chunks)
    if not found_ipv6:
        if result and not result.endswith(("\n", "\r")):
            result += "\n"
        result += "IPV6=yes\n"
        changed = True

    return (result, changed)


def _format_nft_port_set(ports: Sequence[int]) -> str:
    """Format sorted SSH ports as an nftables set literal '{ p1, p2 }'."""
    return "{ " + ", ".join(str(p) for p in ports) + " }"


def _render_nftables_filter_conf(
    ssh_ports: Sequence[int],
    wg_port: int,
    iface: str,
    ext_nic: str,
) -> str:
    """Render initial /etc/nftables.conf with table inet wg_setup_filter (policy drop)."""
    port_set = _format_nft_port_set(ssh_ports)
    lines = [
        "#!/usr/sbin/nft -f",
        "flush ruleset",
        "",
        "table inet wg_setup_filter {",
        "    chain input {",
        "        type filter hook input priority filter; policy drop;",
        f"        tcp dport {port_set} accept",
        f"        udp dport {wg_port} accept",
        '        iifname "lo" accept',
        "        ct state established,related accept",
        "        ip protocol icmp accept",
        "        meta l4proto ipv6-icmp accept",
        "    }",
        "    chain forward {",
        "        type filter hook forward priority filter; policy drop;",
        "        ct state established,related accept",
        f'        iifname "{iface}" oifname "{ext_nic}" accept',
        "    }",
        "    chain output {",
        "        type filter hook output priority filter; policy accept;",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def _render_nftables_persisted_ruleset(ruleset_stdout: str) -> str:
    """Wrap 'nft list ruleset' output with nftables.conf shebang and flush ruleset header."""
    body = ruleset_stdout.lstrip("\r\n")
    if body and not body.endswith("\n"):
        body += "\n"
    if body.startswith("#!/usr/sbin/nft"):
        return body
    return f"#!/usr/sbin/nft -f\nflush ruleset\n\n{body}"


def _parse_nft_hook_chains(
    json_stdout: str,
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Parse 'nft -j list ruleset' into deduplicated (family, table, chain) lists."""
    try:
        payload = json.loads(json_stdout)
    except json.JSONDecodeError as exc:
        raise ExecutionError("Failed to parse 'nft -j list ruleset' JSON output.") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("nftables"), list):
        raise ExecutionError("Unexpected 'nft -j list ruleset' JSON structure.")

    input_chains: list[tuple[str, str, str]] = []
    forward_chains: list[tuple[str, str, str]] = []
    seen_input: set[tuple[str, str, str]] = set()
    seen_forward: set[tuple[str, str, str]] = set()

    for item in payload["nftables"]:
        if not isinstance(item, dict):
            continue
        chain_obj = item.get("chain")
        if not isinstance(chain_obj, dict):
            continue

        family = chain_obj.get("family")
        table = chain_obj.get("table")
        name = chain_obj.get("name")
        hook = chain_obj.get("hook")
        chain_type = chain_obj.get("type")

        if family not in _NFT_ALLOWED_FAMILIES or hook not in _NFT_ALLOWED_HOOKS:
            continue
        if chain_type is not None and chain_type != "filter":
            continue
        if not isinstance(table, str) or not table or _has_control_char(table):
            continue
        if not isinstance(name, str) or not name or _has_control_char(name):
            continue

        key = (family, table, name)
        if hook == "input" and key not in seen_input:
            seen_input.add(key)
            input_chains.append(key)
        elif hook == "forward" and key not in seen_forward:
            seen_forward.add(key)
            forward_chains.append(key)

    return (input_chains, forward_chains)


def _write_warn(stderr: TextIO | None, message: str) -> None:
    """Write a 7-bit ASCII [WARN] line to target stderr stream."""
    target = stderr if stderr is not None else sys.stderr
    target.write(f"[WARN] {_sanitize_ascii_text(message)}\n")
    target.flush()


def _save_rhel_iptables_init(
    system: SystemAdapter,
    init_path: Path,
    label: str,
    stderr: TextIO,
    *,
    during_rollback: bool,
) -> bool:
    """Run an existing RHEL iptables/ip6tables init 'save' script, warning on absence/failure."""
    safe_path = _sanitize_ascii_text(str(init_path))
    if not _is_existing_system_regular_file(init_path):
        if during_rollback:
            _write_warn(
                stderr,
                f"RHEL/Fedora persistence script '{safe_path}' not found during rollback; "
                f"live {label} rules were restored, but saved rules on disk may be stale.",
            )
        else:
            _write_warn(
                stderr,
                f"RHEL/Fedora persistence script '{safe_path}' not found; {label} rules are active "
                "in memory only and may not persist across reboot.",
            )
        return False

    try:
        system.runner.run([str(init_path), "save"], check=True, env=_LC_ALL_C)
        return True
    except (WgEnvironmentError, ExecutionError) as exc:
        safe_exc = _sanitize_ascii_text(str(exc))
        if during_rollback:
            _write_warn(
                stderr,
                f"{safe_path} save failed during rollback ({safe_exc}); live {label} "
                "rules were restored, but saved rules on disk may be stale.",
            )
        else:
            _write_warn(
                stderr,
                f"{safe_path} save failed ({safe_exc}); {label} rules are active in "
                "memory only and may not persist across reboot.",
            )
        return False


class FirewallManager:
    """Planner and transactional applier/rollback manager for host firewalls."""

    @staticmethod
    def plan_rules(
        state: FirewallState,
        ssh_ports: Sequence[int],
        wg_port: int,
        iface: str,
        ext_nic: str,
        ipv6_enabled: bool = False,
        enable_firewall: bool = False,
        os_family: str = "debian",
        *,
        paths: SystemPaths | None = None,
    ) -> FirewallPlan:
        """Build a FirewallPlan and enforce SSH lockout safety checks."""
        if not isinstance(state, FirewallState):
            raise ValidationError("Invalid FirewallState object.")
        norm_os_family = _normalize_os_family(os_family)
        if paths is not None and not isinstance(paths, SystemPaths):
            raise ValidationError("Invalid SystemPaths object.")

        valid_iface = validate_interface_name(iface)
        valid_nic = validate_nic_name(ext_nic)
        valid_wg_port = validate_port(wg_port, "WireGuard port")
        sorted_ssh = _normalize_ssh_ports(ssh_ports)
        warnings: list[str] = []

        if state.active_backend == FirewallBackend.NONE:
            if not enable_firewall:
                warnings.append(
                    "No active firewall detected; leaving host firewall unchanged "
                    "(non-interference mode)."
                )
                return FirewallPlan(
                    target_backend=FirewallBackend.NONE,
                    enabling_from_inactive=False,
                    modify_firewall=False,
                    ssh_ports=sorted_ssh,
                    wg_port=valid_wg_port,
                    iface=valid_iface,
                    ext_nic=valid_nic,
                    ipv6_enabled=ipv6_enabled,
                    commands_preview=[],
                    warnings=warnings,
                    os_family=norm_os_family,
                )

            enabling_from_inactive = True
            if norm_os_family == "rhel":
                candidates = (
                    (state.has_firewalld, FirewallBackend.FIREWALLD),
                    (state.has_ufw, FirewallBackend.UFW),
                    (state.has_nft, FirewallBackend.NFTABLES),
                    (state.has_iptables, FirewallBackend.IPTABLES),
                )
            else:
                candidates = (
                    (state.has_ufw, FirewallBackend.UFW),
                    (state.has_firewalld, FirewallBackend.FIREWALLD),
                    (state.has_nft, FirewallBackend.NFTABLES),
                    (state.has_iptables, FirewallBackend.IPTABLES),
                )

            target_backend: FirewallBackend | None = None
            for available, backend in candidates:
                if available:
                    target_backend = backend
                    break
            if target_backend is None:
                raise WgEnvironmentError(
                    "Cannot enable firewall: none of 'ufw', 'firewalld', 'nft', or "
                    "'iptables' is installed."
                )
        else:
            target_backend = state.active_backend
            enabling_from_inactive = False

        if not sorted_ssh:
            raise ConflictError(
                "No SSH listening ports detected; refusing to modify firewall rules to prevent "
                "SSH lockout. Specify --ssh-port explicitly."
            )

        if target_backend == FirewallBackend.UFW:
            _ensure_ufw_supported_version(state.ufw_version)

        if ipv6_enabled and target_backend == FirewallBackend.IPTABLES and not state.has_ip6tables:
            warnings.append(
                "IPv6 is enabled, but 'ip6tables' was not found; skipping IPv6 iptables rules."
            )

        preview = FirewallManager._build_commands_preview(
            target_backend=target_backend,
            enabling_from_inactive=enabling_from_inactive,
            ssh_ports=sorted_ssh,
            wg_port=valid_wg_port,
            iface=valid_iface,
            ext_nic=valid_nic,
            state=state,
            os_family=norm_os_family,
            ipv6_enabled=ipv6_enabled,
            paths=paths,
            warnings_out=warnings,
        )

        return FirewallPlan(
            target_backend=target_backend,
            enabling_from_inactive=enabling_from_inactive,
            modify_firewall=True,
            ssh_ports=sorted_ssh,
            wg_port=valid_wg_port,
            iface=valid_iface,
            ext_nic=valid_nic,
            ipv6_enabled=ipv6_enabled,
            commands_preview=preview,
            warnings=warnings,
            ufw_version=state.ufw_version if target_backend == FirewallBackend.UFW else None,
            os_family=norm_os_family,
        )

    @staticmethod
    def _build_commands_preview(
        *,
        target_backend: FirewallBackend,
        enabling_from_inactive: bool,
        ssh_ports: Sequence[int],
        wg_port: int,
        iface: str,
        ext_nic: str,
        state: FirewallState,
        os_family: str = "debian",
        ipv6_enabled: bool = False,
        paths: SystemPaths | None = None,
        warnings_out: list[str] | None = None,
    ) -> list[str]:
        """Generate human-readable 7-bit ASCII preview lines for planned firewall operations."""
        norm_os_family = _normalize_os_family(os_family)
        if paths is not None and not isinstance(paths, SystemPaths):
            raise ValidationError("Invalid SystemPaths object.")
        resolved_paths = paths if paths is not None else SystemPaths()
        preview: list[str] = []

        if target_backend == FirewallBackend.UFW:
            if state.ipv6_kernel_available:
                preview.append("Update /etc/default/ufw (IPV6=yes) if needed")
                if not enabling_from_inactive:
                    preview.append("ufw reload (if /etc/default/ufw changed)")
            for port in reversed(ssh_ports):
                preview.append(f"ufw prepend allow {port}/tcp comment wg-setup-ssh")
            preview.append(f"ufw allow {wg_port}/udp comment wg-setup-{iface}")
            preview.append(
                f"ufw route allow in on {iface} out on {ext_nic} comment wg-setup-{iface}-fwd"
            )
            if enabling_from_inactive:
                preview.append("ufw --force enable")
            return preview

        if target_backend == FirewallBackend.FIREWALLD:
            iface_zone, fwd_policy = _derive_firewalld_names(iface)
            cmd_prefix = (
                "firewall-offline-cmd"
                if enabling_from_inactive
                else "firewall-cmd --permanent"
            )
            egress_zone: str | None = None
            for zone_name, nics in state.firewalld_active_zones.items():
                if ext_nic in nics:
                    egress_zone = zone_name
                    break
            if egress_zone is None:
                egress_zone = state.firewalld_default_zone or "<egress_zone>"

            concrete_zones: set[str] = set(state.firewalld_active_zones.keys())
            if state.firewalld_default_zone is not None:
                concrete_zones.add(state.firewalld_default_zone)
            if egress_zone != "<egress_zone>":
                concrete_zones.add(egress_zone)
            if (
                iface_zone not in state.firewalld_active_zones
                and iface_zone != egress_zone
            ):
                concrete_zones.discard(iface_zone)
            target_zones = (
                sorted(concrete_zones) if concrete_zones else ["<target_zone>"]
            )

            for zone_name in target_zones:
                for port in ssh_ports:
                    rich_rule = _build_firewalld_ssh_rich_rule(port)
                    preview.append(
                        f"{cmd_prefix} --zone={zone_name} --add-rich-rule='{rich_rule}'"
                    )
                preview.append(
                    f"{cmd_prefix} --zone={zone_name} --add-port={wg_port}/udp"
                )

            preview.append(f"{cmd_prefix} --new-zone={iface_zone}")
            preview.append(f"{cmd_prefix} --zone={iface_zone} --add-interface={iface}")
            preview.append(f"{cmd_prefix} --new-policy={fwd_policy}")
            preview.append(
                f"{cmd_prefix} --policy={fwd_policy} --add-ingress-zone={iface_zone}"
            )
            preview.append(
                f"{cmd_prefix} --policy={fwd_policy} --add-egress-zone={egress_zone}"
            )
            preview.append(f"{cmd_prefix} --policy={fwd_policy} --set-target=ACCEPT")

            if enabling_from_inactive:
                preview.append("systemctl enable --now firewalld")
            else:
                preview.append("firewall-cmd --reload")
            return preview

        if target_backend == FirewallBackend.NFTABLES:
            conf_path = (
                resolved_paths.nftables_sysconfig_conf
                if norm_os_family == "rhel"
                else resolved_paths.nftables_conf
            )
            if enabling_from_inactive:
                preview.append("nft -c -f <temp_nftables_conf>")
                preview.append(f"Write {conf_path} (table inet wg_setup_filter)")
                preview.append("systemctl enable --now nftables")
            else:
                port_set = _format_nft_port_set(ssh_ports)
                preview.append("nft -j list ruleset")
                preview.append(
                    f"nft insert rule <family> <table> <input_chain> udp dport {wg_port} accept"
                )
                preview.append(
                    f"nft insert rule <family> <table> <input_chain> tcp dport {port_set} accept"
                )
                preview.append(
                    f'nft insert rule <family> <table> <forward_chain> iifname "{iface}" '
                    f'oifname "{ext_nic}" accept'
                )
                preview.append(
                    "nft insert rule <family> <table> <forward_chain> "
                    "ct state established,related accept"
                )
                if state.nft_service_enabled:
                    preview.append(
                        f"nft -c -f <temp_nftables_conf> && update {conf_path}"
                    )
            return preview

        if target_backend == FirewallBackend.IPTABLES:
            bins = ["iptables"]
            if state.ipv6_kernel_available and state.has_ip6tables:
                bins.append("ip6tables")
            for binary in bins:
                icmp_proto = "icmp" if binary == "iptables" else "ipv6-icmp"
                if enabling_from_inactive:
                    preview.append(f"{binary} -A INPUT -i lo -j ACCEPT")
                    preview.append(
                        f"{binary} -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
                    )
                    preview.append(f"{binary} -A INPUT -p {icmp_proto} -j ACCEPT")
                preview.append(f"{binary} -I INPUT 1 -p udp --dport {wg_port} -j ACCEPT")
                for port in reversed(ssh_ports):
                    preview.append(f"{binary} -I INPUT 1 -p tcp --dport {port} -j ACCEPT")
                preview.append(
                    f"{binary} -I FORWARD 1 -i {iface} -o {ext_nic} -j ACCEPT"
                )
                preview.append(
                    f"{binary} -I FORWARD 1 -i {ext_nic} -o {iface} "
                    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
                )
                if enabling_from_inactive:
                    preview.append(f"{binary} -P INPUT DROP")
                    preview.append(f"{binary} -P FORWARD DROP")

            if norm_os_family == "rhel":
                need_ip6_save = (
                    ipv6_enabled
                    and state.ipv6_kernel_available
                    and state.has_ip6tables
                )
                if paths is None:
                    preview.append(f"{resolved_paths.iptables_init} save")
                    if need_ip6_save:
                        preview.append(f"{resolved_paths.ip6tables_init} save")
                else:
                    if _is_existing_system_regular_file(paths.iptables_init):
                        preview.append(f"{paths.iptables_init} save")
                    elif warnings_out is not None:
                        safe_v4 = _sanitize_ascii_text(str(paths.iptables_init))
                        warnings_out.append(
                            f"RHEL/Fedora persistence script '{safe_v4}' not found; iptables rules "
                            "will be active in memory only and may not persist across reboot."
                        )
                    if need_ip6_save:
                        if _is_existing_system_regular_file(paths.ip6tables_init):
                            preview.append(f"{paths.ip6tables_init} save")
                        elif warnings_out is not None:
                            safe_v6 = _sanitize_ascii_text(str(paths.ip6tables_init))
                            warnings_out.append(
                                f"RHEL/Fedora persistence script '{safe_v6}' not found; ip6tables rules "
                                "will be active in memory only and may not persist across reboot."
                            )
            else:
                preview.append("netfilter-persistent save")
            return preview

        return preview

    @staticmethod
    def apply_with_rollback(
        system: SystemAdapter,
        plan: FirewallPlan,
        snapshot_dir: Path,
        *,
        register_undo: Callable[[UndoAction], None] | None = None,
        stderr: TextIO | None = None,
        system_mode: bool = True,
    ) -> UndoAction:
        """Snapshot host firewall state, apply rules, and register or self-run rollback."""
        if not isinstance(system, SystemAdapter):
            raise ValidationError("Invalid SystemAdapter instance.")
        if not isinstance(plan, FirewallPlan):
            raise ValidationError("Invalid FirewallPlan object.")
        if not isinstance(system_mode, bool):
            raise ValidationError("Invalid system_mode flag: expected a boolean.")

        valid_iface = validate_interface_name(plan.iface)
        valid_nic = validate_nic_name(plan.ext_nic)
        valid_wg_port = validate_port(plan.wg_port, "WireGuard port")
        sorted_ssh = _normalize_ssh_ports(plan.ssh_ports)
        if plan.os_family is not None:
            _normalize_os_family(plan.os_family)

        if not plan.modify_firewall:
            return UndoAction(
                name="firewall",
                description="Firewall left unchanged (non-interference mode)",
                undo_fn=None,
                reversible=False,
            )

        if plan.target_backend == FirewallBackend.NONE:
            raise ValidationError("FirewallPlan has modify_firewall=True with target_backend=NONE.")

        if not sorted_ssh:
            raise ConflictError(
                "Refusing to modify firewall without at least one protected SSH port."
            )

        os_family = _resolve_plan_os_family(plan, system)
        snap_root = ensure_secure_dir(snapshot_dir, mode=0o700)
        target_stderr = stderr if stderr is not None else sys.stderr

        if plan.target_backend == FirewallBackend.FIREWALLD:
            return FirewallManager._apply_firewalld(
                system=system,
                plan=plan,
                snap_root=snap_root,
                sorted_ssh=sorted_ssh,
                wg_port=valid_wg_port,
                iface=valid_iface,
                ext_nic=valid_nic,
                register_undo=register_undo,
                stderr=target_stderr,
                system_mode=system_mode,
            )

        if plan.target_backend == FirewallBackend.UFW:
            return FirewallManager._apply_ufw(
                system=system,
                plan=plan,
                snap_root=snap_root,
                sorted_ssh=sorted_ssh,
                wg_port=valid_wg_port,
                iface=valid_iface,
                ext_nic=valid_nic,
                register_undo=register_undo,
            )

        if plan.target_backend == FirewallBackend.NFTABLES:
            return FirewallManager._apply_nftables(
                system=system,
                plan=plan,
                snap_root=snap_root,
                sorted_ssh=sorted_ssh,
                wg_port=valid_wg_port,
                iface=valid_iface,
                ext_nic=valid_nic,
                register_undo=register_undo,
                stderr=target_stderr,
                os_family=os_family,
                system_mode=system_mode,
            )

        if plan.target_backend == FirewallBackend.IPTABLES:
            return FirewallManager._apply_iptables(
                system=system,
                plan=plan,
                snap_root=snap_root,
                sorted_ssh=sorted_ssh,
                wg_port=valid_wg_port,
                iface=valid_iface,
                ext_nic=valid_nic,
                register_undo=register_undo,
                stderr=target_stderr,
                os_family=os_family,
            )

        raise ValidationError(f"Unsupported firewall backend: {plan.target_backend}")

    @staticmethod
    def _execute_with_undo_policy(
        *,
        undo_action: UndoAction,
        snap_root: Path,
        mutate_fn: Callable[[], None],
        register_undo: Callable[[UndoAction], None] | None,
    ) -> UndoAction:
        """Register undo before mutation when provided, or self-rollback on failure."""
        if register_undo is not None:
            register_undo(undo_action)
            mutate_fn()
            return undo_action

        try:
            mutate_fn()
        except BaseException as exc:
            try:
                assert undo_action.undo_fn is not None
                undo_action.undo_fn()
            except BaseException as rb_exc:
                raise ExecutionError(
                    f"Firewall apply failed ({exc}) and automatic rollback also failed "
                    f"({rb_exc}). Snapshot preserved at {snap_root}.",
                    exit_code=ExitCode.ROLLBACK_FAILED,
                ) from rb_exc
            raise

        return undo_action

    @staticmethod
    def _apply_ufw(
        *,
        system: SystemAdapter,
        plan: FirewallPlan,
        snap_root: Path,
        sorted_ssh: list[int],
        wg_port: int,
        iface: str,
        ext_nic: str,
        register_undo: Callable[[UndoAction], None] | None,
    ) -> UndoAction:
        user_snap, _ = _snapshot_system_file(
            system.paths.ufw_user_rules,
            snap_root,
            "ufw_user.rules",
            default_mode=0o640,
        )
        user6_snap, _ = _snapshot_system_file(
            system.paths.ufw_user6_rules,
            snap_root,
            "ufw_user6.rules",
            default_mode=0o640,
        )
        default_snap, default_content = _snapshot_system_file(
            system.paths.ufw_default_conf,
            snap_root,
            "ufw_default.conf",
            default_mode=0o644,
        )
        if plan.ufw_version is not None:
            _ensure_ufw_supported_version(plan.ufw_version)
        else:
            ver_res = system.runner.run(["ufw", "--version"], check=False, env=_LC_ALL_C)
            if ver_res.returncode == 0:
                _ensure_ufw_supported_version(_parse_ufw_version(ver_res.stdout))

        ipv6_kernel_available = system.is_ipv6_kernel_available()

        def _rollback() -> None:
            errors: list[str] = []
            for snap in (user_snap, user6_snap, default_snap):
                try:
                    _restore_system_file(snap)
                except BaseException as exc:
                    errors.append(str(exc))
            try:
                cmd = (
                    ["ufw", "--force", "disable"]
                    if plan.enabling_from_inactive
                    else ["ufw", "reload"]
                )
                system.runner.run(cmd, check=True, env=_LC_ALL_C)
            except BaseException as exc:
                errors.append(str(exc))

            if errors:
                raise ExecutionError(
                    f"Failed to rollback UFW firewall state: {'; '.join(errors)}",
                    exit_code=ExitCode.ROLLBACK_FAILED,
                )

        undo_action = UndoAction(
            name="firewall",
            description=f"Restore UFW rules and state for {iface}",
            undo_fn=_rollback,
            reversible=True,
        )

        def _mutate() -> None:
            if ipv6_kernel_available:
                updated_default, changed = _ensure_ufw_ipv6_enabled(default_content)
                if changed:
                    _atomic_replace_system_file(
                        system.paths.ufw_default_conf,
                        updated_default,
                        mode=default_snap.mode,
                    )
                    if not plan.enabling_from_inactive:
                        system.runner.run(["ufw", "reload"], check=True, env=_LC_ALL_C)

            for ssh_port in reversed(sorted_ssh):
                system.runner.run(
                    [
                        "ufw",
                        "prepend",
                        "allow",
                        f"{ssh_port}/tcp",
                        "comment",
                        "wg-setup-ssh",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )

            system.runner.run(
                [
                    "ufw",
                    "allow",
                    f"{wg_port}/udp",
                    "comment",
                    f"wg-setup-{iface}",
                ],
                check=True,
                env=_LC_ALL_C,
            )
            system.runner.run(
                [
                    "ufw",
                    "route",
                    "allow",
                    "in",
                    "on",
                    iface,
                    "out",
                    "on",
                    ext_nic,
                    "comment",
                    f"wg-setup-{iface}-fwd",
                ],
                check=True,
                env=_LC_ALL_C,
            )

            if plan.enabling_from_inactive:
                system.runner.run(["ufw", "--force", "enable"], check=True, env=_LC_ALL_C)

        return FirewallManager._execute_with_undo_policy(
            undo_action=undo_action,
            snap_root=snap_root,
            mutate_fn=_mutate,
            register_undo=register_undo,
        )

    @staticmethod
    def _apply_nftables(
        *,
        system: SystemAdapter,
        plan: FirewallPlan,
        snap_root: Path,
        sorted_ssh: list[int],
        wg_port: int,
        iface: str,
        ext_nic: str,
        register_undo: Callable[[UndoAction], None] | None,
        stderr: TextIO,
        os_family: str,
        system_mode: bool,
    ) -> UndoAction:
        conf_path = (
            system.paths.nftables_sysconfig_conf
            if os_family == "rhel"
            else system.paths.nftables_conf
        )
        conf_snap, _ = _snapshot_system_file(
            conf_path,
            snap_root,
            "nftables.conf",
            default_mode=0o644,
        )
        runtime_res = system.runner.run(["nft", "list", "ruleset"], check=True, env=_LC_ALL_C)
        runtime_snapshot_path = atomic_write_secure_file(
            snap_root / "nft_runtime.ruleset",
            runtime_res.stdout,
            mode=0o600,
            allow_overwrite=True,
            config_dir=snap_root,
            check_managed_dir=True,
        )

        enable_attempted = False

        def _rollback() -> None:
            errors: list[str] = []
            # Step 1: When enabling from inactive, disable/stop nftables BEFORE restoring
            # runtime ruleset so ExecStop flush does not wipe restored runtime tables.
            if plan.enabling_from_inactive and enable_attempted:
                try:
                    system.runner.run(
                        ["systemctl", "disable", "--now", "nftables"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                except BaseException as exc:
                    errors.append(str(exc))

            # Step 2: Restore nftables conf or unlink if it did not previously exist.
            try:
                _restore_system_file(conf_snap)
                if conf_snap.existed:
                    system.restore_selinux_context(
                        conf_path,
                        system_mode=system_mode,
                        stderr=stderr,
                    )
            except BaseException as exc:
                errors.append(str(exc))

            # Step 3: Flush and restore previous runtime ruleset via nft -f -.
            try:
                runtime_text = read_secure_file(runtime_snapshot_path)
                if runtime_text and not runtime_text.endswith("\n"):
                    runtime_text += "\n"
                restore_script = f"flush ruleset\n{runtime_text}"
                system.runner.run(
                    ["nft", "-f", "-"],
                    input_text=restore_script,
                    check=True,
                    env=_LC_ALL_C,
                )
            except BaseException as exc:
                errors.append(str(exc))

            if errors:
                raise ExecutionError(
                    f"Failed to rollback nftables firewall state: {'; '.join(errors)}",
                    exit_code=ExitCode.ROLLBACK_FAILED,
                )

        undo_action = UndoAction(
            name="firewall",
            description=f"Restore nftables ruleset and service state for {iface}",
            undo_fn=_rollback,
            reversible=True,
        )

        def _mutate() -> None:
            nonlocal enable_attempted
            if plan.enabling_from_inactive:
                conf_text = _render_nftables_filter_conf(
                    sorted_ssh,
                    wg_port,
                    iface,
                    ext_nic,
                )
                with temp_secure_file(
                    snap_root,
                    "nftables-check",
                    conf_text,
                    suffix=".nft",
                    mode=0o600,
                ) as tmp_conf:
                    system.runner.run(
                        ["nft", "-c", "-f", str(tmp_conf)],
                        check=True,
                        env=_LC_ALL_C,
                    )
                _atomic_replace_system_file(
                    conf_path,
                    conf_text,
                    mode=conf_snap.mode,
                )
                system.restore_selinux_context(
                    conf_path,
                    system_mode=system_mode,
                    stderr=stderr,
                )
                enable_attempted = True
                system.runner.run(
                    ["systemctl", "enable", "--now", "nftables"],
                    check=True,
                    env=_LC_ALL_C,
                )
                return

            json_res = system.runner.run(
                ["nft", "-j", "list", "ruleset"],
                check=True,
                env=_LC_ALL_C,
            )
            input_chains, forward_chains = _parse_nft_hook_chains(json_res.stdout)

            if not input_chains or not forward_chains:
                system.runner.run(
                    ["nft", "add", "table", "inet", "wg_setup_filter"],
                    check=True,
                    env=_LC_ALL_C,
                )
                if not input_chains:
                    system.runner.run(
                        [
                            "nft",
                            "add",
                            "chain",
                            "inet",
                            "wg_setup_filter",
                            "input",
                            "{ type filter hook input priority filter; policy accept; }",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )
                    input_chains.append(("inet", "wg_setup_filter", "input"))
                if not forward_chains:
                    system.runner.run(
                        [
                            "nft",
                            "add",
                            "chain",
                            "inet",
                            "wg_setup_filter",
                            "forward",
                            "{ type filter hook forward priority filter; policy accept; }",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )
                    forward_chains.append(("inet", "wg_setup_filter", "forward"))

            port_set = _format_nft_port_set(sorted_ssh)
            for family, table, chain in input_chains:
                # Reverse order because 'nft insert rule' prepends at index 0.
                system.runner.run(
                    [
                        "nft",
                        "insert",
                        "rule",
                        family,
                        table,
                        chain,
                        "udp",
                        "dport",
                        str(wg_port),
                        "accept",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )
                system.runner.run(
                    [
                        "nft",
                        "insert",
                        "rule",
                        family,
                        table,
                        chain,
                        "tcp",
                        "dport",
                        port_set,
                        "accept",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )

            for family, table, chain in forward_chains:
                system.runner.run(
                    [
                        "nft",
                        "insert",
                        "rule",
                        family,
                        table,
                        chain,
                        "iifname",
                        f'"{iface}"',
                        "oifname",
                        f'"{ext_nic}"',
                        "accept",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )
                system.runner.run(
                    [
                        "nft",
                        "insert",
                        "rule",
                        family,
                        table,
                        chain,
                        "ct",
                        "state",
                        "established,related",
                        "accept",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )

            if _is_nft_service_enabled(system):
                updated_res = system.runner.run(
                    ["nft", "list", "ruleset"],
                    check=True,
                    env=_LC_ALL_C,
                )
                persist_text = _render_nftables_persisted_ruleset(updated_res.stdout)
                with temp_secure_file(
                    snap_root,
                    "nftables-persist",
                    persist_text,
                    suffix=".nft",
                    mode=0o600,
                ) as tmp_conf:
                    system.runner.run(
                        ["nft", "-c", "-f", str(tmp_conf)],
                        check=True,
                        env=_LC_ALL_C,
                    )
                _atomic_replace_system_file(
                    conf_path,
                    persist_text,
                    mode=conf_snap.mode,
                )
                system.restore_selinux_context(
                    conf_path,
                    system_mode=system_mode,
                    stderr=stderr,
                )
            else:
                _write_warn(
                    stderr,
                    "nftables.service is not enabled; updated runtime ruleset without "
                    f"modifying {conf_path}.",
                )

        return FirewallManager._execute_with_undo_policy(
            undo_action=undo_action,
            snap_root=snap_root,
            mutate_fn=_mutate,
            register_undo=register_undo,
        )

    @staticmethod
    def _apply_iptables(
        *,
        system: SystemAdapter,
        plan: FirewallPlan,
        snap_root: Path,
        sorted_ssh: list[int],
        wg_port: int,
        iface: str,
        ext_nic: str,
        register_undo: Callable[[UndoAction], None] | None,
        stderr: TextIO,
        os_family: str,
    ) -> UndoAction:
        default_empty_filter = (
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
        )
        v4_res = system.runner.run(["iptables-save"], check=True, env=_LC_ALL_C)
        v4_snapshot_content = v4_res.stdout if v4_res.stdout.strip() else default_empty_filter
        v4_snap_path = atomic_write_secure_file(
            snap_root / "iptables_v4.rules",
            v4_snapshot_content,
            mode=0o600,
            allow_overwrite=True,
            config_dir=snap_root,
            check_managed_dir=True,
        )

        use_ip6 = system.is_ipv6_kernel_available() and system.command_exists("ip6tables")
        v6_snap_path: Path | None = None
        if use_ip6:
            v6_res = system.runner.run(["ip6tables-save"], check=True, env=_LC_ALL_C)
            v6_snapshot_content = v6_res.stdout if v6_res.stdout.strip() else default_empty_filter
            v6_snap_path = atomic_write_secure_file(
                snap_root / "iptables_v6.rules",
                v6_snapshot_content,
                mode=0o600,
                allow_overwrite=True,
                config_dir=snap_root,
                check_managed_dir=True,
            )

        persisted_rules = False
        persisted_init_scripts: list[tuple[Path, str]] = []

        def _rollback() -> None:
            errors: list[str] = []
            try:
                v4_text = read_secure_file(v4_snap_path)
                system.runner.run(
                    ["iptables-restore"],
                    input_text=v4_text,
                    check=True,
                    env=_LC_ALL_C,
                )
            except BaseException as exc:
                errors.append(str(exc))

            if v6_snap_path is not None:
                try:
                    v6_text = read_secure_file(v6_snap_path)
                    system.runner.run(
                        ["ip6tables-restore"],
                        input_text=v6_text,
                        check=True,
                        env=_LC_ALL_C,
                    )
                except BaseException as exc:
                    errors.append(str(exc))

            if os_family == "rhel":
                for init_path, label in persisted_init_scripts:
                    _save_rhel_iptables_init(
                        system,
                        init_path,
                        label,
                        stderr,
                        during_rollback=True,
                    )
            elif persisted_rules and system.command_exists("netfilter-persistent"):
                try:
                    system.runner.run(
                        ["netfilter-persistent", "save"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                except (WgEnvironmentError, ExecutionError) as exc:
                    _write_warn(
                        stderr,
                        f"netfilter-persistent save failed during rollback ({exc}); live "
                        "iptables rules were restored, but saved rules on disk may be stale.",
                    )

            if errors:
                raise ExecutionError(
                    f"Failed to rollback iptables firewall state: {'; '.join(errors)}",
                    exit_code=ExitCode.ROLLBACK_FAILED,
                )

        undo_action = UndoAction(
            name="firewall",
            description=f"Restore iptables/ip6tables ruleset for {iface}",
            undo_fn=_rollback,
            reversible=True,
        )

        def _mutate() -> None:
            nonlocal persisted_rules
            targets: list[tuple[str, str]] = [("iptables", "icmp")]
            if use_ip6:
                targets.append(("ip6tables", "ipv6-icmp"))

            for binary, icmp_proto in targets:
                if plan.enabling_from_inactive:
                    system.runner.run(
                        [binary, "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                    system.runner.run(
                        [
                            binary,
                            "-A",
                            "INPUT",
                            "-m",
                            "conntrack",
                            "--ctstate",
                            "RELATED,ESTABLISHED",
                            "-j",
                            "ACCEPT",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )
                    system.runner.run(
                        [binary, "-A", "INPUT", "-p", icmp_proto, "-j", "ACCEPT"],
                        check=True,
                        env=_LC_ALL_C,
                    )

                # Always insert at index 1 in reverse order (WG UDP first, SSH descending)
                # so SSH ports land at rules 1..K followed by WG UDP.
                system.runner.run(
                    [
                        binary,
                        "-I",
                        "INPUT",
                        "1",
                        "-p",
                        "udp",
                        "--dport",
                        str(wg_port),
                        "-j",
                        "ACCEPT",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )
                for ssh_port in reversed(sorted_ssh):
                    system.runner.run(
                        [
                            binary,
                            "-I",
                            "INPUT",
                            "1",
                            "-p",
                            "tcp",
                            "--dport",
                            str(ssh_port),
                            "-j",
                            "ACCEPT",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )

                system.runner.run(
                    [
                        binary,
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        iface,
                        "-o",
                        ext_nic,
                        "-j",
                        "ACCEPT",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )
                system.runner.run(
                    [
                        binary,
                        "-I",
                        "FORWARD",
                        "1",
                        "-i",
                        ext_nic,
                        "-o",
                        iface,
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "RELATED,ESTABLISHED",
                        "-j",
                        "ACCEPT",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )

                if plan.enabling_from_inactive:
                    # Apply DROP policies only AFTER SSH and established ACCEPT rules exist.
                    system.runner.run(
                        [binary, "-P", "INPUT", "DROP"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                    system.runner.run(
                        [binary, "-P", "FORWARD", "DROP"],
                        check=True,
                        env=_LC_ALL_C,
                    )

            if os_family == "rhel":
                init_targets: list[tuple[Path, str]] = [
                    (system.paths.iptables_init, "iptables")
                ]
                if use_ip6 and plan.ipv6_enabled:
                    init_targets.append((system.paths.ip6tables_init, "ip6tables"))
                for init_path, label in init_targets:
                    if _save_rhel_iptables_init(
                        system,
                        init_path,
                        label,
                        stderr,
                        during_rollback=False,
                    ):
                        persisted_init_scripts.append((init_path, label))
            elif system.command_exists("netfilter-persistent"):
                try:
                    system.runner.run(
                        ["netfilter-persistent", "save"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                    persisted_rules = True
                except (WgEnvironmentError, ExecutionError) as exc:
                    _write_warn(
                        stderr,
                        f"netfilter-persistent save failed ({exc}); iptables rules are active in "
                        "memory only and may not persist across reboot.",
                    )
            else:
                _write_warn(
                    stderr,
                    "netfilter-persistent not found; iptables rules are active in memory only "
                    "and may not persist across reboot.",
                )

        return FirewallManager._execute_with_undo_policy(
            undo_action=undo_action,
            snap_root=snap_root,
            mutate_fn=_mutate,
            register_undo=register_undo,
        )

    @staticmethod
    def _apply_firewalld(
        *,
        system: SystemAdapter,
        plan: FirewallPlan,
        snap_root: Path,
        sorted_ssh: list[int],
        wg_port: int,
        iface: str,
        ext_nic: str,
        register_undo: Callable[[UndoAction], None] | None,
        stderr: TextIO,
        system_mode: bool,
    ) -> UndoAction:
        iface_zone, fwd_policy = _derive_firewalld_names(iface)
        fwd_snapshot = _snapshot_firewalld_state(system.paths.firewalld_dir, snap_root)
        egress_zone, input_zones = _resolve_firewalld_zones(
            system,
            enabling_from_inactive=plan.enabling_from_inactive,
            ext_nic=ext_nic,
            iface_zone=iface_zone,
        )
        enable_attempted = False

        def _rollback() -> None:
            errors: list[str] = []
            if plan.enabling_from_inactive:
                if enable_attempted:
                    try:
                        system.runner.run(
                            ["systemctl", "disable", "--now", "firewalld"],
                            check=True,
                            env=_LC_ALL_C,
                        )
                    except BaseException as exc:
                        errors.append(str(exc))

                restored_existing_files, restore_errors = _restore_firewalld_state(
                    system.paths.firewalld_dir,
                    fwd_snapshot,
                )
                errors.extend(restore_errors)
                if restored_existing_files:
                    system.restore_selinux_context(
                        restored_existing_files,
                        recursive=False,
                        system_mode=system_mode,
                        stderr=stderr,
                    )
            else:
                restored_existing_files, restore_errors = _restore_firewalld_state(
                    system.paths.firewalld_dir,
                    fwd_snapshot,
                )
                errors.extend(restore_errors)
                if restored_existing_files:
                    system.restore_selinux_context(
                        restored_existing_files,
                        recursive=False,
                        system_mode=system_mode,
                        stderr=stderr,
                    )
                try:
                    system.runner.run(
                        ["firewall-cmd", "--reload"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                except BaseException as exc:
                    errors.append(str(exc))

            if errors:
                raise ExecutionError(
                    "Failed to roll back firewalld changes: " + "; ".join(errors),
                    exit_code=ExitCode.ROLLBACK_FAILED,
                )

        undo_action = UndoAction(
            name="firewall",
            description=f"Restore firewalld rules and state for {iface}",
            undo_fn=_rollback,
            reversible=True,
        )

        def _mutate() -> None:
            nonlocal enable_attempted
            base_cmd = (
                ["firewall-offline-cmd"]
                if plan.enabling_from_inactive
                else ["firewall-cmd", "--permanent"]
            )

            # Step M1: Top-priority SSH rich rules + WG UDP port on all target INPUT zones.
            wg_port_spec = f"{wg_port}/udp"
            for zone_name in input_zones:
                for ssh_port in sorted_ssh:
                    rich_rule = _build_firewalld_ssh_rich_rule(ssh_port)
                    if not _query_firewalld_bool(
                        system,
                        base_cmd,
                        [f"--zone={zone_name}", f"--query-rich-rule={rich_rule}"],
                    ):
                        system.runner.run(
                            [
                                *base_cmd,
                                f"--zone={zone_name}",
                                f"--add-rich-rule={rich_rule}",
                            ],
                            check=True,
                            env=_LC_ALL_C,
                        )

                if not _query_firewalld_bool(
                    system,
                    base_cmd,
                    [f"--zone={zone_name}", f"--query-port={wg_port_spec}"],
                ):
                    system.runner.run(
                        [
                            *base_cmd,
                            f"--zone={zone_name}",
                            f"--add-port={wg_port_spec}",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )

            # Step M2: Dedicated zone for WG interface (idempotent on init --force).
            zones_res = system.runner.run(
                [*base_cmd, "--get-zones"],
                check=True,
                env=_LC_ALL_C,
            )
            existing_zones = _parse_firewalld_name_list(zones_res.stdout)
            zone_existed = iface_zone in existing_zones
            if not zone_existed:
                system.runner.run(
                    [*base_cmd, f"--new-zone={iface_zone}"],
                    check=True,
                    env=_LC_ALL_C,
                )

            if not (
                zone_existed
                and _query_firewalld_bool(
                    system,
                    base_cmd,
                    [f"--zone={iface_zone}", f"--query-interface={iface}"],
                )
            ):
                bound_zone = _get_firewalld_zone_of_interface(system, base_cmd, iface)
                if bound_zone == iface_zone:
                    pass
                elif bound_zone is not None:
                    system.runner.run(
                        [
                            *base_cmd,
                            f"--zone={iface_zone}",
                            f"--change-interface={iface}",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )
                else:
                    system.runner.run(
                        [
                            *base_cmd,
                            f"--zone={iface_zone}",
                            f"--add-interface={iface}",
                        ],
                        check=True,
                        env=_LC_ALL_C,
                    )

            # Step M3: Dedicated forwarding policy (<iface_zone> -> <egress_zone>, target=ACCEPT).
            policies_res = system.runner.run(
                [*base_cmd, "--get-policies"],
                check=True,
                env=_LC_ALL_C,
            )
            existing_policies = _parse_firewalld_name_list(policies_res.stdout)
            policy_existed = fwd_policy in existing_policies
            parsed_target: str | None = None
            if not policy_existed:
                system.runner.run(
                    [*base_cmd, f"--new-policy={fwd_policy}"],
                    check=True,
                    env=_LC_ALL_C,
                )
            else:
                info_res = system.runner.run(
                    [*base_cmd, f"--info-policy={fwd_policy}"],
                    check=False,
                    env=_LC_ALL_C,
                )
                if info_res.returncode == 0:
                    parsed_target, existing_ingress, existing_egress = (
                        _parse_firewalld_policy_info(info_res.stdout)
                    )
                    for direction, existing_policy_zones, target_zone in (
                        ("ingress", existing_ingress, iface_zone),
                        ("egress", existing_egress, egress_zone),
                    ):
                        for old_zone in existing_policy_zones:
                            if old_zone != target_zone:
                                system.runner.run(
                                    [
                                        *base_cmd,
                                        f"--policy={fwd_policy}",
                                        f"--remove-{direction}-zone={old_zone}",
                                    ],
                                    check=True,
                                    env=_LC_ALL_C,
                                )

            if not (
                policy_existed
                and _query_firewalld_bool(
                    system,
                    base_cmd,
                    [f"--policy={fwd_policy}", f"--query-ingress-zone={iface_zone}"],
                )
            ):
                system.runner.run(
                    [
                        *base_cmd,
                        f"--policy={fwd_policy}",
                        f"--add-ingress-zone={iface_zone}",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )

            if not (
                policy_existed
                and _query_firewalld_bool(
                    system,
                    base_cmd,
                    [f"--policy={fwd_policy}", f"--query-egress-zone={egress_zone}"],
                )
            ):
                system.runner.run(
                    [
                        *base_cmd,
                        f"--policy={fwd_policy}",
                        f"--add-egress-zone={egress_zone}",
                    ],
                    check=True,
                    env=_LC_ALL_C,
                )

            if parsed_target != "ACCEPT":
                system.runner.run(
                    [*base_cmd, f"--policy={fwd_policy}", "--set-target=ACCEPT"],
                    check=True,
                    env=_LC_ALL_C,
                )

            # Step M4: Best-effort SELinux restorecon on /etc/firewalld before daemon start/reload.
            system.restore_selinux_context(
                system.paths.firewalld_dir,
                recursive=True,
                system_mode=system_mode,
                stderr=stderr,
            )

            # Step M5: Activate or reload firewalld runtime state.
            if plan.enabling_from_inactive:
                enable_attempted = True
                system.runner.run(
                    ["systemctl", "enable", "--now", "firewalld"],
                    check=True,
                    env=_LC_ALL_C,
                )
            else:
                system.runner.run(
                    ["firewall-cmd", "--reload"],
                    check=True,
                    env=_LC_ALL_C,
                )

        return FirewallManager._execute_with_undo_policy(
            undo_action=undo_action,
            snap_root=snap_root,
            mutate_fn=_mutate,
            register_undo=register_undo,
        )
