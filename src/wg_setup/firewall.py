"""Host firewall backend detection, SSH-first rule planning, NAT templates, and rollback."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
import errno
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
from .system import CommandResult, SystemAdapter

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


@dataclass(frozen=True)
class _FileSnapshot:
    """Captured state and permissions of a host system configuration file."""

    target_path: Path
    existed: bool
    mode: int
    snapshot_path: Path | None = None


def _run_probe(
    system: SystemAdapter,
    args: Sequence[str],
    warnings: list[str],
) -> CommandResult | None:
    """Run a read-only probe with LC_ALL=C and check=False, degrading on WgEnvironmentError."""
    try:
        return system.runner.run(args, check=False, env=_LC_ALL_C)
    except WgEnvironmentError as exc:
        warnings.append(f"Firewall probe '{' '.join(args)}' unavailable: {exc}")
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
    except WgEnvironmentError as exc:
        if warnings is not None:
            warnings.append(f"Firewall probe 'systemctl is-enabled --quiet nftables' unavailable: {exc}")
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

    nft_service_active = False
    nft_service_enabled = False
    nft_ruleset_active = False
    if has_nft:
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

    nft_active = nft_service_active or nft_ruleset_active

    iptables_active = False
    if not ufw_active and not nft_active and has_iptables:
        iptables_active = _check_iptables_active(system, "iptables", warnings)
        if not iptables_active and ipv6_kernel_available and has_ip6tables:
            iptables_active = _check_iptables_active(system, "ip6tables", warnings)

    if ufw_active:
        active_backend = FirewallBackend.UFW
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

    if target_backend == FirewallBackend.NFTABLES:
        if has_nft:
            return ("nft", [])
        if iptables_ready:
            return (
                "iptables",
                [
                    "Target firewall is nftables, but 'nft' was not found; "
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
        table_name = f"wg_setup_{valid_iface}"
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
    include_forward = target_backend != FirewallBackend.UFW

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


def _ensure_parent_dir_without_chmod(parent: Path) -> None:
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
            os.mkdir(missing_dir, 0o755)
        except FileExistsError:
            lst = os.lstat(missing_dir)
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                raise ExecutionError(f"Refusing symlink or non-directory ancestor: {missing_dir}")
        except OSError as exc:
            raise ExecutionError(f"Failed to create directory {missing_dir}: {exc}") from exc


def _safe_read_system_file(path: Path) -> tuple[bool, str | None, int | None]:
    """Read a host system file via lstat + O_NOFOLLOW|O_NONBLOCK + fstat(S_ISREG)."""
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


def _atomic_replace_system_file(path: Path, content: str, *, mode: int = 0o644) -> None:
    """Atomically write/replace a host system file without modifying parent dir permissions."""
    _ensure_parent_dir_without_chmod(path.parent)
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
        encoded = content.encode("utf-8")
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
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
    target.write(f"[WARN] {message}\n")
    target.flush()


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
    ) -> FirewallPlan:
        """Build a FirewallPlan and enforce SSH lockout safety checks."""
        if not isinstance(state, FirewallState):
            raise ValidationError("Invalid FirewallState object.")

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
                )

            enabling_from_inactive = True
            if state.has_ufw:
                target_backend = FirewallBackend.UFW
            elif state.has_nft:
                target_backend = FirewallBackend.NFTABLES
            elif state.has_iptables:
                target_backend = FirewallBackend.IPTABLES
            else:
                raise WgEnvironmentError(
                    "Cannot enable firewall: none of 'ufw', 'nft', or 'iptables' is installed."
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
    ) -> list[str]:
        """Generate human-readable 7-bit ASCII preview lines for planned firewall operations."""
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

        if target_backend == FirewallBackend.NFTABLES:
            if enabling_from_inactive:
                preview.append("nft -c -f <temp_nftables_conf>")
                preview.append("Write /etc/nftables.conf (table inet wg_setup_filter)")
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
                    preview.append("nft -c -f <temp_nftables_conf> && update /etc/nftables.conf")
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
    ) -> UndoAction:
        """Snapshot host firewall state, apply rules, and register or self-run rollback."""
        if not isinstance(system, SystemAdapter):
            raise ValidationError("Invalid SystemAdapter instance.")
        if not isinstance(plan, FirewallPlan):
            raise ValidationError("Invalid FirewallPlan object.")

        valid_iface = validate_interface_name(plan.iface)
        valid_nic = validate_nic_name(plan.ext_nic)
        valid_wg_port = validate_port(plan.wg_port, "WireGuard port")
        sorted_ssh = _normalize_ssh_ports(plan.ssh_ports)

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

        snap_root = ensure_secure_dir(snapshot_dir, mode=0o700)
        target_stderr = stderr if stderr is not None else sys.stderr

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
    ) -> UndoAction:
        conf_snap, _ = _snapshot_system_file(
            system.paths.nftables_conf,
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

        def _rollback() -> None:
            errors: list[str] = []
            # Step 1: When enabling from inactive, disable/stop nftables BEFORE restoring
            # runtime ruleset so ExecStop flush does not wipe restored runtime tables.
            if plan.enabling_from_inactive:
                try:
                    system.runner.run(
                        ["systemctl", "disable", "--now", "nftables"],
                        check=True,
                        env=_LC_ALL_C,
                    )
                except BaseException as exc:
                    errors.append(str(exc))

            # Step 2: Restore /etc/nftables.conf or unlink if it did not previously exist.
            try:
                _restore_system_file(conf_snap)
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
                    system.paths.nftables_conf,
                    conf_text,
                    mode=conf_snap.mode,
                )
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
                    system.paths.nftables_conf,
                    persist_text,
                    mode=conf_snap.mode,
                )
            else:
                _write_warn(
                    stderr,
                    "nftables.service is not enabled; updated runtime ruleset without "
                    "modifying /etc/nftables.conf.",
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

            if persisted_rules and system.command_exists("netfilter-persistent"):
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

            if system.command_exists("netfilter-persistent"):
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
