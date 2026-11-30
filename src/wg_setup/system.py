"""System command runner abstraction, path overrides, and OS/runtime adapter."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
from typing import Any, Protocol, TextIO, runtime_checkable

from .models import (
    ExecutionError,
    REDACTED_VALUE,
    ValidationError,
    WgEnvironmentError,
    _has_control_char,
    validate_interface_name,
)

SUPPORTED_OS_VERSIONS: dict[str, frozenset[str]] = {
    "ubuntu": frozenset({"22.04", "24.04"}),
    "debian": frozenset({"12"}),
}

_PACKAGE_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9+.:-]*", re.ASCII)
_KEY_LINE_RE = re.compile(r"(?im)^(\s*(?:PrivateKey|PresharedKey)\s*=\s*).*$")
_INLINE_KEY_RE = re.compile(r"(?i)\b(PrivateKey|PresharedKey)\s*=\s*\S+")
_IP_LINK_FLAGS_RE = re.compile(r"<([^>]*)>")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")

_DEFAULT_READONLY_PREFIXES: tuple[tuple[str, ...], ...] = (
    ("wg", "show"),
    ("ip", "link", "show"),
    ("ip", "route", "show"),
    ("ip", "route", "list"),
    ("ip", "route", "get"),
    ("ip", "-4", "route", "show"),
    ("ip", "-6", "route", "show"),
    ("ip", "-4", "-o", "addr", "show"),
    ("ip", "-6", "-o", "addr", "show"),
    ("sysctl", "-n"),
    ("systemctl", "is-enabled"),
    ("systemctl", "is-active"),
    ("systemctl", "show"),
    ("ss",),
    ("ufw", "status"),
    ("ufw", "--version"),
    ("nft", "list"),
    ("nft", "-j", "list"),
    ("iptables-save",),
    ("ip6tables-save",),
    ("iptables", "-S"),
    ("ip6tables", "-S"),
)

_IPTABLES_MUTATION_FLAGS: frozenset[str] = frozenset(
    {
        "-A",
        "-I",
        "-D",
        "-F",
        "-P",
        "-X",
        "-Z",
        "-R",
        "-N",
        "-E",
        "--append",
        "--insert",
        "--delete",
        "--flush",
        "--policy",
        "--delete-chain",
        "--zero",
        "--replace",
        "--new-chain",
        "--rename-chain",
    }
)

_FORBIDDEN_READONLY_FLAGS: dict[str, frozenset[str]] = {
    "sysctl": frozenset({"-w", "--write", "-p", "--load", "--system", "-f", "--file"}),
    "ss": frozenset({"-K", "--kill", "-D", "--diag", "-F", "--filter"}),
    "iptables-save": frozenset({"-f", "--file", "-M", "--modprobe"}),
    "ip6tables-save": frozenset({"-f", "--file", "-M", "--modprobe"}),
    "iptables": _IPTABLES_MUTATION_FLAGS,
    "ip6tables": _IPTABLES_MUTATION_FLAGS,
}

__all__ = [
    "SUPPORTED_OS_VERSIONS",
    "SystemPaths",
    "CommandResult",
    "CommandRunner",
    "SubprocessCommandRunner",
    "DryRunRecord",
    "DryRunCommandRunner",
    "SystemAdapter",
]


@dataclass
class SystemPaths:
    """Overridable filesystem and device paths for host isolation and testing."""

    default_config_dir: Path = Path("/etc/wireguard")
    os_release: Path = Path("/etc/os-release")
    tun_device: Path = Path("/dev/net/tun")
    sysctl_conf_path: Path = Path("/etc/sysctl.d/99-wg-setup.conf")
    sshd_config: Path = Path("/etc/ssh/sshd_config")
    sshd_config_d: Path = Path("/etc/ssh/sshd_config.d")
    ssh_socket_units: tuple[Path, ...] = (
        Path("/etc/systemd/system/ssh.socket"),
        Path("/usr/lib/systemd/system/ssh.socket"),
        Path("/lib/systemd/system/ssh.socket"),
    )
    ssh_socket_d: Path = Path("/etc/systemd/system/ssh.socket.d")
    sockets_target_wants_ssh: Path = Path("/etc/systemd/system/sockets.target.wants/ssh.socket")
    nftables_conf: Path = Path("/etc/nftables.conf")
    ufw_user_rules: Path = Path("/etc/ufw/user.rules")
    ufw_user6_rules: Path = Path("/etc/ufw/user6.rules")
    ufw_default_conf: Path = Path("/etc/default/ufw")
    ipv6_disable_proc: Path = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")
    proc_if_inet6: Path = Path("/proc/net/if_inet6")

    @classmethod
    def under_root(cls, root: Path) -> SystemPaths:
        """Create a SystemPaths instance with all paths rooted under ``root``."""
        base = Path(root)
        return cls(
            default_config_dir=base / "etc/wireguard",
            os_release=base / "etc/os-release",
            tun_device=base / "dev/net/tun",
            sysctl_conf_path=base / "etc/sysctl.d/99-wg-setup.conf",
            sshd_config=base / "etc/ssh/sshd_config",
            sshd_config_d=base / "etc/ssh/sshd_config.d",
            ssh_socket_units=(
                base / "etc/systemd/system/ssh.socket",
                base / "usr/lib/systemd/system/ssh.socket",
                base / "lib/systemd/system/ssh.socket",
            ),
            ssh_socket_d=base / "etc/systemd/system/ssh.socket.d",
            sockets_target_wants_ssh=base / "etc/systemd/system/sockets.target.wants/ssh.socket",
            nftables_conf=base / "etc/nftables.conf",
            ufw_user_rules=base / "etc/ufw/user.rules",
            ufw_user6_rules=base / "etc/ufw/user6.rules",
            ufw_default_conf=base / "etc/default/ufw",
            ipv6_disable_proc=base / "proc/sys/net/ipv6/conf/all/disable_ipv6",
            proc_if_inet6=base / "proc/net/if_inet6",
        )


@dataclass(frozen=True)
class CommandResult:
    """Immutable result returned by a CommandRunner invocation."""

    args: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""


@runtime_checkable
class CommandRunner(Protocol):
    """Protocol abstracting external command execution and binary lookup."""

    def run(
        self,
        args: Sequence[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        env: Mapping[str, str] | None = None,
        redact_input: bool = False,
        stream_to_stderr: TextIO | None = None,
    ) -> CommandResult:
        """Execute or simulate a command and return a CommandResult."""
        ...

    def which(self, binary: str) -> str | None:
        """Locate an executable on PATH or return None if missing."""
        ...


def _validate_command_args(args: Sequence[str]) -> tuple[str, ...]:
    """Validate command argv is a non-empty sequence of control-char-free strings."""
    if isinstance(args, (str, bytes, bytearray)) or not isinstance(args, Sequence):
        raise ValidationError("Invalid command arguments: expected a non-empty sequence of strings.")
    args_tuple = tuple(args)
    if not args_tuple:
        raise ValidationError("Invalid command arguments: command list must not be empty.")
    for item in args_tuple:
        if not isinstance(item, str):
            raise ValidationError("Invalid command arguments: all arguments must be strings.")
        if _has_control_char(item):
            raise ValidationError(
                "Invalid command arguments: contains forbidden control characters."
            )
    return args_tuple


def _sanitize_ascii_detail(text: str) -> str:
    """Strip ANSI escape sequences and normalize text to printable 7-bit ASCII."""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    chunks: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            chunks.append(" ")
        elif 0x20 <= code < 0x7F:
            chunks.append(ch)
        else:
            chunks.append("?")
    return " ".join("".join(chunks).split())


def _extract_subprocess_error_detail(exc: subprocess.SubprocessError) -> str:
    """Extract error message and captured stdout/stderr details from SubprocessError."""
    parts: list[str] = []
    base_msg = str(exc).strip()
    if base_msg:
        parts.append(base_msg)
    for attr in ("stderr", "stdout"):
        raw_val = getattr(exc, attr, None)
        if isinstance(raw_val, bytes):
            text_val = raw_val.decode("utf-8", errors="replace").strip()
        elif isinstance(raw_val, str):
            text_val = raw_val.strip()
        else:
            text_val = ""
        if text_val:
            parts.append(f"{attr}: {text_val}")
    return "; ".join(parts)


def _redact_sensitive_output(text: str, input_text: str | None) -> str:
    """Redact PrivateKey/PresharedKey directives and sensitive stdin values from output."""
    if not text:
        return text

    result = _KEY_LINE_RE.sub(lambda match: f"{match.group(1)}{REDACTED_VALUE}", text)
    result = _INLINE_KEY_RE.sub(lambda match: f"{match.group(1)} = {REDACTED_VALUE}", result)

    if not input_text:
        return result

    stripped_input = input_text.strip()
    if not stripped_input:
        return result

    literal_tokens: list[str] = []
    boundary_tokens: list[str] = []
    seen_literals: set[str] = set()
    seen_boundaries: set[str] = set()

    def _add_literal(token: str) -> None:
        if len(token) >= 4 and token not in seen_literals:
            seen_literals.add(token)
            literal_tokens.append(token)

    def _add_boundary(token: str) -> None:
        if token and token not in seen_boundaries:
            seen_boundaries.add(token)
            boundary_tokens.append(token)

    if len(stripped_input) >= 4:
        if input_text != stripped_input and len(input_text) >= 4:
            _add_literal(input_text)
        _add_literal(stripped_input)
    else:
        _add_boundary(stripped_input)

    for raw_line in input_text.splitlines():
        line_stripped = raw_line.strip()
        if not line_stripped or line_stripped.startswith(("#", ";", "[")):
            continue
        _add_literal(line_stripped)
        if "=" in line_stripped:
            _, val = line_stripped.split("=", 1)
            val_stripped = val.strip()
            _add_literal(val_stripped)

    pattern_parts: list[str] = [
        re.escape(tok) for tok in sorted(literal_tokens, key=len, reverse=True)
    ]
    for tok in sorted(boundary_tokens, key=len, reverse=True):
        pattern_parts.append(rf"(?<!\w){re.escape(tok)}(?!\w)")

    if not pattern_parts:
        return result

    combined_re = re.compile("|".join(pattern_parts))
    return REDACTED_VALUE.join(
        combined_re.sub(lambda _match: REDACTED_VALUE, chunk)
        for chunk in result.split(REDACTED_VALUE)
    )


class SubprocessCommandRunner:
    """Real subprocess-backed CommandRunner with strict secret redaction."""

    def __init__(
        self,
        *,
        default_env: Mapping[str, str] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
        subprocess_run: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self._default_env: dict[str, str] = dict(default_env) if default_env is not None else {}
        self._which_fn: Callable[[str], str | None] = which_fn if which_fn is not None else shutil.which
        self._subprocess_run: Callable[..., subprocess.CompletedProcess[str]] = (
            subprocess_run if subprocess_run is not None else subprocess.run
        )

    def run(
        self,
        args: Sequence[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        env: Mapping[str, str] | None = None,
        redact_input: bool = False,
        stream_to_stderr: TextIO | None = None,
    ) -> CommandResult:
        """Execute command via subprocess without shell and optionally redact sensitive data."""
        args_tuple = _validate_command_args(args)
        merged_env = dict(os.environ)
        if self._default_env:
            merged_env.update(self._default_env)
        if env:
            merged_env.update(env)

        run_kwargs: dict[str, Any] = {
            "shell": False,
            "check": False,
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": merged_env,
        }
        if input_text is None:
            run_kwargs["stdin"] = subprocess.DEVNULL
            run_kwargs["input"] = None
        else:
            run_kwargs["input"] = input_text

        cmd_name = args_tuple[0]
        safe_cmd_name = _sanitize_ascii_detail(cmd_name) or "command"
        try:
            completed = self._subprocess_run(list(args_tuple), **run_kwargs)
        except FileNotFoundError as exc:
            raise WgEnvironmentError(f"Required command not found: {safe_cmd_name}.") from exc
        except subprocess.SubprocessError as exc:
            raw_err = _extract_subprocess_error_detail(exc)
            redacted = _redact_sensitive_output(raw_err, input_text) if redact_input else raw_err
            safe_err = _sanitize_ascii_detail(redacted)
            if redact_input and safe_err:
                safe_err = _redact_sensitive_output(safe_err, input_text)
            raise ExecutionError(
                f"Failed to execute command {safe_cmd_name}: {safe_err}"
            ) from (None if redact_input else exc)
        except (OSError, ValueError) as exc:
            raw_err = str(exc)
            redacted = _redact_sensitive_output(raw_err, input_text) if redact_input else raw_err
            safe_err = _sanitize_ascii_detail(redacted)
            if redact_input and safe_err:
                safe_err = _redact_sensitive_output(safe_err, input_text)
            raise ExecutionError(
                f"Failed to execute command {safe_cmd_name}: {safe_err}"
            ) from (None if redact_input else exc)

        raw_stdout = completed.stdout or ""
        raw_stderr = completed.stderr or ""
        returncode = completed.returncode

        if redact_input:
            stderr = _redact_sensitive_output(raw_stderr, input_text)
            stdout = _redact_sensitive_output(raw_stdout, input_text) if returncode != 0 else raw_stdout
        else:
            stdout = raw_stdout
            stderr = raw_stderr

        if stream_to_stderr is not None:
            if stdout:
                stream_to_stderr.write(stdout)
            if stderr:
                stream_to_stderr.write(stderr)
            stream_to_stderr.flush()

        result = CommandResult(
            args=args_tuple,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )
        if check and returncode != 0:
            detail = _sanitize_ascii_detail(stderr.strip())
            if redact_input and detail:
                detail = _redact_sensitive_output(detail, input_text)
            cmd_display = _sanitize_ascii_detail(shlex.join(args_tuple))
            if detail:
                raise ExecutionError(
                    f"Command '{cmd_display}' failed with exit code {returncode}: {detail}"
                )
            raise ExecutionError(
                f"Command '{cmd_display}' failed with exit code {returncode}."
            )
        return result

    def which(self, binary: str) -> str | None:
        """Locate an executable binary using the configured which function."""
        return self._which_fn(binary)


@dataclass(frozen=True)
class DryRunRecord:
    """Recorded invocation metadata captured by DryRunCommandRunner."""

    args: tuple[str, ...]
    input_text: str | None = None
    env: dict[str, str] | None = None
    redact_input: bool = False
    check: bool = True


class DryRunCommandRunner:
    """CommandRunner that delegates read-only probes and records mutating commands."""

    def __init__(
        self,
        read_delegate: CommandRunner | None = None,
        *,
        readonly_prefixes: Sequence[Sequence[str]] | None = None,
        which_map: Mapping[str, str | None] | None = None,
    ) -> None:
        self._read_delegate: CommandRunner | None = read_delegate
        if readonly_prefixes is None:
            self._readonly_prefixes: tuple[tuple[str, ...], ...] = _DEFAULT_READONLY_PREFIXES
        else:
            self._readonly_prefixes = tuple(tuple(prefix) for prefix in readonly_prefixes)
        self._which_map: dict[str, str | None] = dict(which_map) if which_map is not None else {}
        self.recorded_commands: list[str] = []
        self.recorded_calls: list[DryRunRecord] = []

    def _is_readonly_command(self, args_tuple: tuple[str, ...]) -> bool:
        binary = args_tuple[0]
        rest = args_tuple[1:]
        if binary == "sysctl":
            for arg in rest:
                if "=" in arg:
                    return False
                if (
                    arg.startswith("-")
                    and not arg.startswith("--")
                    and any(ch in "wpf" for ch in arg[1:])
                ):
                    return False
        elif binary == "ss":
            for arg in rest:
                if (
                    arg.startswith("-")
                    and not arg.startswith("--")
                    and any(ch in "KDF" for ch in arg[1:])
                ):
                    return False
        elif binary in ("iptables-save", "ip6tables-save"):
            for arg in rest:
                if arg.startswith(("-f", "--file", "-M", "--modprobe")):
                    return False
        elif binary == "nft":
            if any(";" in arg for arg in rest):
                return False

        forbidden = _FORBIDDEN_READONLY_FLAGS.get(binary)
        if forbidden is not None:
            for arg in rest:
                if arg in forbidden or any(
                    flag.startswith("--") and arg.startswith(f"{flag}=") for flag in forbidden
                ):
                    return False
        for prefix in self._readonly_prefixes:
            if prefix and len(args_tuple) >= len(prefix) and args_tuple[: len(prefix)] == prefix:
                return True
        return False

    def _can_delegate_with_input(self, args_tuple: tuple[str, ...]) -> bool:
        """Allow delegating pure key derivation ``wg pubkey`` when default/explicit prefixes permit."""
        if args_tuple != ("wg", "pubkey"):
            return False
        return (
            self._readonly_prefixes is _DEFAULT_READONLY_PREFIXES
            or ("wg", "pubkey") in self._readonly_prefixes
        )

    def run(
        self,
        args: Sequence[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        env: Mapping[str, str] | None = None,
        redact_input: bool = False,
        stream_to_stderr: TextIO | None = None,
    ) -> CommandResult:
        """Delegate read-only probes (and pure ``wg pubkey``), or record a dry-run simulation."""
        args_tuple = _validate_command_args(args)
        if self._read_delegate is not None and (
            (input_text is None and self._is_readonly_command(args_tuple))
            or (input_text is not None and self._can_delegate_with_input(args_tuple))
        ):
            cmd_name = args_tuple[0]
            if cmd_name in self._which_map and self._which_map[cmd_name] is None:
                safe_cmd = _sanitize_ascii_detail(cmd_name) or "command"
                raise WgEnvironmentError(f"Required command not found: {safe_cmd}.")
            return self._read_delegate.run(
                args_tuple,
                input_text=input_text,
                check=check,
                env=env,
                redact_input=redact_input,
                stream_to_stderr=stream_to_stderr,
            )

        self.recorded_commands.append(f"[DRY-RUN] {shlex.join(args_tuple)}")
        self.recorded_calls.append(
            DryRunRecord(
                args=args_tuple,
                input_text=None if redact_input else input_text,
                env=dict(env) if env is not None else None,
                redact_input=redact_input,
                check=check,
            )
        )
        return CommandResult(args=args_tuple, returncode=0, stdout="", stderr="")

    def which(self, binary: str) -> str | None:
        """Resolve binary via which_map override, read_delegate, or None."""
        if binary in self._which_map:
            return self._which_map[binary]
        if self._read_delegate is not None:
            return self._read_delegate.which(binary)
        return None


class SystemAdapter:
    """OS, kernel, device, package, sysctl, systemd, and WireGuard runtime adapter."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        paths: SystemPaths | None = None,
        *,
        geteuid: Callable[[], int] | None = None,
        stat_fn: Callable[[Path | str], os.stat_result] | None = None,
    ) -> None:
        self.runner: CommandRunner = runner if runner is not None else SubprocessCommandRunner()
        self.paths: SystemPaths = paths if paths is not None else SystemPaths()
        self._geteuid: Callable[[], int] = geteuid if geteuid is not None else os.geteuid
        self._stat_fn: Callable[[Path | str], os.stat_result] = stat_fn if stat_fn is not None else os.stat

    def is_root(self) -> bool:
        """Return True if the effective user ID is 0."""
        return self._geteuid() == 0

    def require_root(self) -> None:
        """Raise WgEnvironmentError (Exit 3) when not running as root."""
        if not self.is_root():
            raise WgEnvironmentError("Root privileges (sudo) are required for system operations.")

    def is_system_config_dir(self, config_dir: str | Path) -> bool:
        """Return True if config_dir matches the configured system WireGuard directory."""
        if isinstance(config_dir, str):
            if not config_dir or not config_dir.strip():
                raise ValidationError(
                    "Invalid config directory: must not be empty or whitespace only."
                )
            if _has_control_char(config_dir):
                raise ValidationError(
                    "Invalid config directory: contains forbidden control characters."
                )
            raw_path = Path(config_dir)
        elif isinstance(config_dir, Path):
            raw_str = str(config_dir)
            if not raw_str or not raw_str.strip() or _has_control_char(raw_str):
                raise ValidationError("Invalid config directory.")
            raw_path = config_dir
        else:
            raise ValidationError("Invalid config directory: expected a string or Path.")

        try:
            sys_targets = {
                Path(os.path.abspath(self.paths.default_config_dir)),
                self.paths.default_config_dir.resolve(strict=False),
            }
            cfg_abs = Path(os.path.abspath(raw_path))
            cfg_res = raw_path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ValidationError("Invalid config directory: path resolution failed.") from exc

        return cfg_abs in sys_targets or cfg_res in sys_targets

    @staticmethod
    def _read_fd_text(fd: int) -> str:
        """Read all bytes from an open file descriptor and decode as UTF-8."""
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _read_regular_text_allow_symlink(self, path: Path) -> str | None:
        """Read a regular file (following symlinks safely via stat+O_NONBLOCK) or return None."""
        try:
            st = self._stat_fn(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None

        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None

        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None
            return self._read_fd_text(fd)
        except OSError:
            return None
        finally:
            os.close(fd)

    def detect_os(self) -> tuple[str, str, bool]:
        """Parse os-release and return (os_id, version_id, is_supported)."""
        content = self._read_regular_text_allow_symlink(self.paths.os_release)
        if content is None:
            return ("", "", False)

        os_id = ""
        os_version = ""
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if key == "ID":
                os_id = val.strip().lower()
            elif key == "VERSION_ID":
                os_version = val.strip()

        supported = bool(os_id) and os_version in SUPPORTED_OS_VERSIONS.get(os_id, frozenset())
        return (os_id, os_version, supported)

    def require_supported_os(self) -> None:
        """Raise WgEnvironmentError (Exit 3) when the host OS is unsupported."""
        os_id, os_version, supported = self.detect_os()
        if not supported:
            safe_id = _sanitize_ascii_detail(os_id)
            safe_version = _sanitize_ascii_detail(os_version)
            if not safe_id:
                raise WgEnvironmentError(
                    "Unsupported or undetectable operating system. "
                    "Supported OS: Ubuntu 22.04, Ubuntu 24.04, Debian 12."
                )
            version_part = f" {safe_version}" if safe_version else ""
            raise WgEnvironmentError(
                f"Unsupported operating system: {safe_id}{version_part}. "
                "Supported OS: Ubuntu 22.04, Ubuntu 24.04, Debian 12."
            )

    def check_tun_device(self) -> bool:
        """Return True if /dev/net/tun exists and is a character device."""
        try:
            st = self._stat_fn(self.paths.tun_device)
        except OSError:
            return False
        return stat.S_ISCHR(st.st_mode)

    def require_tun_device(self) -> None:
        """Raise WgEnvironmentError (Exit 3) if /dev/net/tun is unavailable."""
        if not self.check_tun_device():
            raise WgEnvironmentError(
                "TUN device (/dev/net/tun) is missing or not a character device."
            )

    def is_ipv6_kernel_available(self) -> bool:
        """Return True when IPv6 networking is enabled in the kernel."""
        disable_text = self._read_regular_text_allow_symlink(self.paths.ipv6_disable_proc)
        if disable_text is not None:
            disable_val = disable_text.strip()
            if disable_val == "1":
                return False
            if disable_val == "0":
                inet6_text = self._read_regular_text_allow_symlink(self.paths.proc_if_inet6)
                if inet6_text is not None:
                    return bool(inet6_text.strip())
                return True

        inet6_text = self._read_regular_text_allow_symlink(self.paths.proc_if_inet6)
        if inet6_text is not None:
            return bool(inet6_text.strip())

        try:
            res = self.runner.run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"], check=False)
        except WgEnvironmentError:
            return False
        return res.returncode == 0 and res.stdout.strip() == "0"

    def command_exists(self, name: str) -> bool:
        """Return True if the specified executable binary exists on PATH."""
        if not isinstance(name, str) or not name or _has_control_char(name):
            return False
        return self.runner.which(name) is not None

    def is_interface_up(self, iface: str) -> bool:
        """Return True if the WireGuard interface is active (wg show primary, ip link fallback)."""
        valid_iface = validate_interface_name(iface)
        try:
            wg_res = self.runner.run(["wg", "show", valid_iface], check=False)
            if wg_res.returncode == 0:
                return True
        except WgEnvironmentError:
            pass

        try:
            ip_res = self.runner.run(["ip", "link", "show", valid_iface], check=False)
        except WgEnvironmentError:
            return False
        if ip_res.returncode != 0:
            return False

        flags_match = _IP_LINK_FLAGS_RE.search(ip_res.stdout)
        if flags_match is not None:
            flags = {flag.strip() for flag in flags_match.group(1).split(",") if flag.strip()}
            return "UP" in flags
        return False

    def _query_systemd_state(
        self,
        subcommand: str,
        iface: str,
        positive_states: frozenset[str],
    ) -> bool:
        """Run a read-only systemctl state probe for wg-quick@<iface>."""
        valid_iface = validate_interface_name(iface)
        try:
            res = self.runner.run(["systemctl", subcommand, f"wg-quick@{valid_iface}"], check=False)
        except WgEnvironmentError:
            return False
        if res.returncode != 0:
            return False
        state = res.stdout.strip().splitlines()[0].strip().lower() if res.stdout.strip() else ""
        return state in positive_states

    def is_service_enabled(self, iface: str) -> bool:
        """Return True if wg-quick@<iface> systemd unit is enabled."""
        return self._query_systemd_state(
            "is-enabled",
            iface,
            frozenset({"", "enabled", "enabled-runtime", "alias"}),
        )

    def is_service_active(self, iface: str) -> bool:
        """Return True if wg-quick@<iface> systemd unit is active."""
        return self._query_systemd_state(
            "is-active",
            iface,
            frozenset({"", "active", "reloading", "activating"}),
        )

    def install_packages(self, packages: Sequence[str], *, stderr: TextIO | None = None) -> None:
        """Install Debian/Ubuntu apt packages non-interactively, streaming output to stderr."""
        if isinstance(packages, (str, bytes, bytearray)) or not isinstance(packages, Sequence):
            raise ValidationError("Invalid package list: expected a sequence of package names.")

        unique_packages: list[str] = []
        seen: set[str] = set()
        for pkg in packages:
            if (
                not isinstance(pkg, str)
                or _has_control_char(pkg)
                or _PACKAGE_NAME_RE.fullmatch(pkg) is None
            ):
                raise ValidationError("Invalid package name.")
            if pkg not in seen:
                seen.add(pkg)
                unique_packages.append(pkg)

        if not unique_packages:
            return

        self.require_root()
        target_stderr = stderr if stderr is not None else sys.stderr
        apt_env = {"DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"}

        try:
            self.runner.run(
                ["apt-get", "update", "-qq"],
                check=True,
                env=apt_env,
                stream_to_stderr=target_stderr,
            )
            self.runner.run(
                ["apt-get", "install", "-y", "-qq", *unique_packages],
                check=True,
                env=apt_env,
                stream_to_stderr=target_stderr,
            )
        except WgEnvironmentError:
            raise
        except ExecutionError as exc:
            pkg_list = ", ".join(unique_packages)
            raise WgEnvironmentError(
                f"Failed to install required packages ({pkg_list}): {exc}"
            ) from exc

    def _safe_read_text(self, path: Path) -> str:
        """Read UTF-8 text from a regular file using lstat + O_NOFOLLOW|O_NONBLOCK + fstat."""
        try:
            lst = os.lstat(path)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise ExecutionError(f"Failed to inspect file {path}: {exc}") from exc

        if not stat.S_ISREG(lst.st_mode):
            raise ExecutionError(f"Refusing to read non-regular file: {path}")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
                raise ExecutionError(f"Refusing to read unsafe or non-regular file: {path}") from exc
            raise ExecutionError(f"Failed to open file for reading ({path}): {exc}") from exc

        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_ino != lst.st_ino or fst.st_dev != lst.st_dev:
                raise ExecutionError(f"Refusing to read non-regular or replaced file: {path}")
            return self._read_fd_text(fd)
        except OSError as exc:
            raise ExecutionError(f"Failed to read file {path}: {exc}") from exc
        finally:
            os.close(fd)

    def _safe_write_text(self, path: Path, content: str, *, mode: int = 0o644) -> None:
        """Write UTF-8 text to a regular file safely using lstat + O_NOFOLLOW|O_NONBLOCK + fstat."""
        try:
            lst = os.lstat(path)
        except FileNotFoundError:
            lst = None
        except OSError as exc:
            raise ExecutionError(f"Failed to inspect file {path}: {exc}") from exc
        if lst is not None and not stat.S_ISREG(lst.st_mode):
            raise ExecutionError(f"Refusing to write non-regular file: {path}")

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ExecutionError(f"Failed to prepare parent directory for {path}: {exc}") from exc

        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags, mode)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO):
                raise ExecutionError(f"Refusing to write unsafe or non-regular file: {path}") from exc
            raise ExecutionError(f"Failed to open file for writing ({path}): {exc}") from exc

        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ExecutionError(f"Refusing to write non-regular file: {path}")
            os.fchmod(fd, mode)
            os.ftruncate(fd, 0)
            encoded = content.encode("utf-8")
            written = 0
            while written < len(encoded):
                chunk_written = os.write(fd, memoryview(encoded)[written:])
                if chunk_written <= 0:
                    raise ExecutionError(f"Short write while writing file: {path}")
                written += chunk_written
            os.fsync(fd)
        except OSError as exc:
            raise ExecutionError(f"Failed to write file {path}: {exc}") from exc
        finally:
            os.close(fd)

    def _safe_unlink(self, path: Path) -> bool:
        """Remove a regular file safely after verifying lstat S_ISREG."""
        try:
            lst = os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise ExecutionError(f"Failed to inspect file for removal ({path}): {exc}") from exc
        if not stat.S_ISREG(lst.st_mode):
            raise ExecutionError(f"Refusing to unlink non-regular file: {path}")
        try:
            os.unlink(path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise ExecutionError(f"Failed to unlink file {path}: {exc}") from exc
        return True

    def apply_sysctl(self, enable_ipv6: bool) -> dict[str, Any]:
        """Snapshot sysctl file/runtime state, apply IP forwarding, and rollback on failure."""
        sysctl_path = self.paths.sysctl_conf_path
        try:
            previous_content: str | None = self._safe_read_text(sysctl_path)
            existed = True
        except FileNotFoundError:
            previous_content = None
            existed = False

        keys = ["net.ipv4.ip_forward"]
        if enable_ipv6:
            keys.append("net.ipv6.conf.all.forwarding")

        runtime_values: dict[str, str] = {}
        for key in keys:
            try:
                res = self.runner.run(["sysctl", "-n", key], check=False)
            except WgEnvironmentError:
                continue
            if res.returncode == 0:
                val = res.stdout.strip()
                if val and not _has_control_char(val):
                    runtime_values[key] = val

        snapshot: dict[str, Any] = {
            "path": str(sysctl_path),
            "existed": existed,
            "content": previous_content,
            "runtime_values": runtime_values,
            "enable_ipv6": enable_ipv6,
        }

        lines = [
            "# Managed by wg-setup",
            "net.ipv4.ip_forward = 1",
        ]
        if enable_ipv6:
            lines.append("net.ipv6.conf.all.forwarding = 1")
        new_content = "\n".join(lines) + "\n"

        self._safe_write_text(sysctl_path, new_content, mode=0o644)
        try:
            self.runner.run(["sysctl", "-p", str(sysctl_path)], check=True)
        except BaseException:
            self.restore_sysctl(snapshot)
            raise

        return snapshot

    def restore_sysctl(self, snapshot: dict[str, Any]) -> None:
        """Restore sysctl configuration file and kernel runtime forwarding values."""
        raw_path = snapshot.get("path")
        sysctl_path = Path(raw_path) if raw_path else self.paths.sysctl_conf_path

        if snapshot.get("existed"):
            previous_content = snapshot.get("content")
            restored_text = previous_content if isinstance(previous_content, str) else ""
            self._safe_write_text(
                sysctl_path,
                restored_text,
                mode=0o644,
            )
            self.runner.run(["sysctl", "-p", str(sysctl_path)], check=True)
            active_keys: set[str] = set()
            for raw_line in restored_text.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith(("#", ";")) or "=" not in stripped:
                    continue
                parsed_key = stripped.split("=", 1)[0].strip()
                if parsed_key:
                    active_keys.add(parsed_key)
            runtime_values = snapshot.get("runtime_values") or {}
            if isinstance(runtime_values, Mapping):
                for key, val in runtime_values.items():
                    if isinstance(key, str) and isinstance(val, str) and val != "":
                        if (
                            key not in active_keys
                            and not _has_control_char(key)
                            and not _has_control_char(val)
                        ):
                            self.runner.run(["sysctl", "-w", f"{key}={val}"], check=True)
            return

        self._safe_unlink(sysctl_path)
        self.runner.run(["sysctl", "--system"], check=True)
        runtime_values = snapshot.get("runtime_values") or {}
        if isinstance(runtime_values, Mapping):
            for key, val in runtime_values.items():
                if isinstance(key, str) and isinstance(val, str) and val != "":
                    if not _has_control_char(key) and not _has_control_char(val):
                        self.runner.run(["sysctl", "-w", f"{key}={val}"], check=True)

    def enable_and_start_service(self, iface: str) -> None:
        """Enable and start the wg-quick@<iface> systemd service."""
        valid_iface = validate_interface_name(iface)
        self.runner.run(["systemctl", "enable", "--now", f"wg-quick@{valid_iface}"], check=True)

    def stop_and_disable_service(self, iface: str) -> None:
        """Disable and stop the wg-quick@<iface> systemd service."""
        valid_iface = validate_interface_name(iface)
        self.runner.run(["systemctl", "disable", "--now", f"wg-quick@{valid_iface}"], check=True)

    def stop_interface(self, iface: str) -> None:
        """Stop an active WireGuard service or interface without disabling systemd unit."""
        valid_iface = validate_interface_name(iface)
        if self.is_service_active(valid_iface):
            self.runner.run(["systemctl", "stop", f"wg-quick@{valid_iface}"], check=True)
            return
        self.runner.run(["wg-quick", "down", valid_iface], check=True)

    def restore_service_state(
        self,
        iface: str,
        *,
        was_enabled: bool,
        was_up: bool,
    ) -> None:
        """Restore systemd enablement and interface active state for all 4 combinations."""
        valid_iface = validate_interface_name(iface)
        unit = f"wg-quick@{valid_iface}"

        if was_enabled and was_up:
            self.enable_and_start_service(valid_iface)
            return

        if was_enabled and not was_up:
            if self.is_service_active(valid_iface):
                self.runner.run(["systemctl", "stop", unit], check=True)
            elif self.is_interface_up(valid_iface):
                self.runner.run(["wg-quick", "down", valid_iface], check=True)
            # Never pass --now or start when the interface was previously down.
            self.runner.run(["systemctl", "enable", unit], check=True)
            return

        if not was_enabled and was_up:
            if self.is_service_enabled(valid_iface):
                self.runner.run(["systemctl", "disable", unit], check=True)
            if not self.is_interface_up(valid_iface):
                self.runner.run(["systemctl", "start", unit], check=True)
            return

        if self.is_service_enabled(valid_iface):
            self.stop_and_disable_service(valid_iface)
        elif self.is_service_active(valid_iface):
            self.runner.run(["systemctl", "stop", unit], check=True)
        if self.is_interface_up(valid_iface):
            self.runner.run(["wg-quick", "down", valid_iface], check=True)

    def run_wg_syncconf(self, iface: str, stripped_conf_path: str | Path) -> CommandResult:
        """Synchronize running WireGuard interface configuration via wg syncconf."""
        valid_iface = validate_interface_name(iface)
        if isinstance(stripped_conf_path, str):
            path_str = stripped_conf_path
        elif isinstance(stripped_conf_path, Path):
            path_str = str(stripped_conf_path)
        else:
            raise ValidationError("Invalid syncconf path: expected a string or Path.")

        if not path_str or not path_str.strip():
            raise ValidationError("Invalid syncconf path: must not be empty.")
        if _has_control_char(path_str):
            raise ValidationError(
                "Invalid syncconf path: contains forbidden control characters."
            )
        if path_str.endswith("/"):
            raise ValidationError("Invalid syncconf path: must not end with '/'.")
        if path_str.startswith("-"):
            raise ValidationError("Invalid syncconf path: must not start with '-'.")
        if os.path.basename(path_str) in ("", ".", ".."):
            raise ValidationError("Invalid syncconf path: must reference a regular file.")

        return self.runner.run(["wg", "syncconf", valid_iface, path_str], check=True)
