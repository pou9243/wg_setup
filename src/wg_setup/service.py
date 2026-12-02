"""Orchestration service, 6-stage pipelines, UndoStack rollback, and SIGINT deferral."""

from __future__ import annotations

import codecs
from collections.abc import Callable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
import errno
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import sys
import threading
from typing import TextIO, TypeVar

from .config import (
    _UNSET as _CONFIG_UNSET,
    build_client_config_from_server,
    load_client_config_file,
    load_server_config_file,
    mask_client_config,
    render_client_config,
    render_server_config,
    resolve_peer_allowed_ips,
    save_client_config_file,
    save_server_config_file,
    strip_wg_quick_directives,
)
from .crypto import (
    _validate_output_target_with_state,
    archive_config_dir,
    atomic_write_secure_file,
    derive_public_key,
    ensure_secure_dir,
    generate_preshared_key,
    generate_private_key,
    read_secure_file,
    redact_config_text,
    restore_config_snapshot,
    snapshot_config_dir,
    temp_secure_file,
)
from .firewall import (
    FirewallManager,
    FirewallPlan,
    FirewallState,
    build_nat_rules,
    detect_firewall_state,
    select_nat_tool,
)
from .models import (
    ClientConfig,
    ConflictError,
    DEFAULT_FULL_DNS,
    DEFAULT_INTERFACE,
    DEFAULT_IPV4_SUBNET,
    DEFAULT_IPV6_SUBNET,
    DEFAULT_KEEPALIVE,
    DEFAULT_PORT,
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    ExecutionError,
    ExecutionPlan,
    ExitCode,
    FirewallBackend,
    NOT_STORED_SECRET_VALUE,
    PeerConfig,
    PlanStep,
    PreflightResult,
    QrFormat,
    REDACTED_VALUE,
    SSHDetectionResult,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    UndoAction,
    UndoStatus,
    ValidationError,
    WgEnvironmentError,
    WgSetupError,
    format_endpoint_address,
    validate_allowed_ips_csv,
    validate_dns_csv,
    validate_endpoint,
    validate_interface_name,
    validate_ipv4_subnet,
    validate_ipv6_subnet,
    validate_keepalive,
    validate_peer_name,
    validate_port,
    validate_ssh_ports,
)
from .network import (
    _extract_unmanaged_raw_allowed_ips,
    allocate_peer_ips,
    check_subnet_route_conflict,
    detect_default_interface,
    detect_public_ip,
    detect_ssh_ports,
    get_server_addresses,
    merge_ssh_ports,
)
from .system import DryRunCommandRunner, SystemAdapter, get_os_family

_T = TypeVar("_T")

_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(PrivateKey|PresharedKey)[ \t]*=[ \t]*"
    rf"((?:{re.escape(NOT_STORED_SECRET_VALUE)}|{re.escape(DRY_RUN_KEY_PLACEHOLDER)})(?=$|[ \t\r\n])|[^\t \r\n]+)",
)


class _UnsetType:
    """Sentinel type distinguishing omitted optional overrides from explicit None."""

    def __repr__(self) -> str:
        return "UNSET"


UNSET = _UnsetType()

__all__ = [
    "UNSET",
    "WgRollbackSucceededError",
    "WgRollbackFailedError",
    "WgInterruptedError",
    "UndoCheckpoint",
    "UndoStack",
    "ExecutionContext",
    "StatusSummary",
    "get_status_summary",
    "format_execution_plan",
    "write_plan_summary",
    "InitOptions",
    "InitPlan",
    "InitResult",
    "preflight_init",
    "build_init_plan",
    "execute_init",
    "verify_init",
    "run_init",
    "PeerAddOptions",
    "PeerAddPreflight",
    "PeerAddPlan",
    "PeerAddResult",
    "preflight_peer_add",
    "build_peer_add_plan",
    "execute_peer_add",
    "verify_peer_add",
    "run_peer_add",
    "PeerRemoveOptions",
    "PeerRemovePreflight",
    "PeerRemovePlan",
    "PeerRemoveResult",
    "preflight_peer_remove",
    "build_peer_remove_plan",
    "execute_peer_remove",
    "verify_peer_remove",
    "run_peer_remove",
    "PeerListRow",
    "PeerListResult",
    "format_peer_list_table",
    "run_peer_list",
    "PeerShowPrepared",
    "prepare_peer_show",
    "render_peer_show",
    "run_peer_show",
    "PeerQrOptions",
    "PeerQrPrepared",
    "PeerQrResult",
    "resolve_qrencode_format",
    "preflight_peer_qr",
    "execute_peer_qr",
    "run_peer_qr",
]


def _to_ascii_7bit(text: str, *, single_line: bool = False) -> str:
    """Normalize text to pure printable 7-bit ASCII without control characters."""
    if not isinstance(text, str):
        text = str(text)
    chunks: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\r":
            if single_line:
                chunks.append(" ")
            continue
        if ch == "\n":
            chunks.append(" " if single_line else "\n")
            continue
        if ch == "\t":
            chunks.append(" " if single_line else "    ")
            continue
        if 0x20 <= code < 0x7F:
            chunks.append(ch)
        else:
            chunks.append("?")
    normalized = "".join(chunks)
    if single_line:
        return " ".join(normalized.split())
    return normalized


def _redact_inline_and_tracked(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Mask PrivateKey/PresharedKey directives and tracked raw secrets in text."""
    if not text:
        return text
    masked = redact_config_text(text)

    def _replace_inline(match: re.Match[str]) -> str:
        val = match.group(2)
        if val in (NOT_STORED_SECRET_VALUE, DRY_RUN_KEY_PLACEHOLDER):
            return match.group(0)
        return f"{match.group(1)} = {REDACTED_VALUE}"

    masked = _INLINE_SECRET_RE.sub(_replace_inline, masked)
    for secret in sorted(set(extra_secrets), key=len, reverse=True):
        if isinstance(secret, str) and len(secret) >= 8 and secret in masked:
            masked = masked.replace(secret, REDACTED_VALUE)
    return masked


def _sanitize_error_message(
    message: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Mask secrets and enforce single-line 7-bit ASCII for exceptions and checkpoints."""
    masked = _redact_inline_and_tracked(str(message), extra_secrets=extra_secrets)
    cleaned = _to_ascii_7bit(masked, single_line=True)
    return cleaned or "Error"


def _sanitize_multiline_ascii(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Mask secrets and enforce multi-line 7-bit ASCII for plan previews and stdout/stderr."""
    masked = _redact_inline_and_tracked(str(text), extra_secrets=extra_secrets)
    return _to_ascii_7bit(masked, single_line=False)


@dataclass(frozen=True)
class UndoCheckpoint:
    """Checkpoint result produced during UndoStack rollback execution."""

    name: str
    description: str
    status: UndoStatus
    error: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "description", _sanitize_error_message(self.description))
        if self.error is not None:
            object.__setattr__(self, "error", _sanitize_error_message(self.error))

    def format_line(self) -> str:
        """Render the 7-bit ASCII checkpoint line for stderr reporting."""
        if self.status == UndoStatus.ROLLED_BACK:
            return f"[ROLLED BACK] {self.description}"
        if self.status == UndoStatus.NOT_TOUCHED:
            return f"[NOT TOUCHED] {self.description}"
        detail = self.error or "Unknown rollback error"
        return f"[ROLLBACK FAILED] {self.description}: {detail}"


class WgRollbackSucceededError(ExecutionError):
    """Raised when an Execution/Verify error triggered a complete UndoStack rollback."""

    default_exit_code = ExitCode.ROLLBACK_OK

    def __init__(
        self,
        message: str,
        *,
        checkpoints: Sequence[UndoCheckpoint] = (),
        cause_error: BaseException | None = None,
        exit_code: ExitCode | None = None,
    ) -> None:
        safe_msg = _sanitize_error_message(message)
        super().__init__(safe_msg, exit_code=exit_code)
        self.checkpoints: tuple[UndoCheckpoint, ...] = tuple(checkpoints)
        self.cause_error: BaseException | None = cause_error


class WgRollbackFailedError(ExecutionError):
    """Raised when UndoStack rollback partially or completely failed (Exit 6)."""

    default_exit_code = ExitCode.ROLLBACK_FAILED

    def __init__(
        self,
        message: str,
        *,
        checkpoints: Sequence[UndoCheckpoint] = (),
        snapshot_dir: Path | None = None,
        archive_dir: Path | None = None,
        cause_error: BaseException | None = None,
        exit_code: ExitCode | None = None,
    ) -> None:
        safe_msg = _sanitize_error_message(message)
        super().__init__(safe_msg, exit_code=exit_code)
        self.checkpoints: tuple[UndoCheckpoint, ...] = tuple(checkpoints)
        self.snapshot_dir: Path | None = snapshot_dir
        self.archive_dir: Path | None = archive_dir
        self.cause_error: BaseException | None = cause_error


class WgInterruptedError(WgSetupError):
    """Raised on SIGINT interruption before mutations or after clean rollback (Exit 130)."""

    default_exit_code = ExitCode.SIGINT

    def __init__(
        self,
        message: str = "Operation interrupted by SIGINT.",
        *,
        checkpoints: Sequence[UndoCheckpoint] = (),
        exit_code: ExitCode | None = None,
    ) -> None:
        safe_msg = _sanitize_error_message(message)
        super().__init__(safe_msg, exit_code=exit_code)
        self.checkpoints: tuple[UndoCheckpoint, ...] = tuple(checkpoints)


class UndoStack:
    """LIFO compensating rollback stack with SIGINT deferral during recovery."""

    def __init__(self, *, secrets_to_redact: Sequence[str] = ()) -> None:
        self._actions: list[UndoAction] = []
        self._secrets: list[str] = list(secrets_to_redact)
        self.checkpoints: list[UndoCheckpoint] = []
        self.has_failures: bool = False
        self.sigint_deferred: bool = False

    def add_redacted_secret(self, secret: str) -> None:
        """Register an additional secret string to strip from rollback error messages."""
        if isinstance(secret, str) and len(secret) >= 8 and secret not in self._secrets:
            self._secrets.append(secret)

    @property
    def actions(self) -> tuple[UndoAction, ...]:
        """Return registered undo actions in insertion order."""
        return tuple(self._actions)

    @property
    def has_reversible_actions(self) -> bool:
        """Return True if at least one reversible undo hook has been pushed."""
        return any(action.reversible and action.undo_fn is not None for action in self._actions)

    def push(self, action: UndoAction) -> UndoAction:
        """Push an UndoAction onto the LIFO stack."""
        if not isinstance(action, UndoAction):
            raise ValidationError("Invalid UndoAction object.")
        self._actions.append(action)
        return action

    def record(
        self,
        name: str,
        description: str,
        undo_fn: Callable[[], None] | None = None,
        *,
        reversible: bool = True,
    ) -> UndoAction:
        """Construct and push a reversible or non-reversible UndoAction."""
        action = UndoAction(
            name=name,
            description=description,
            undo_fn=undo_fn,
            reversible=reversible and undo_fn is not None,
        )
        return self.push(action)

    def record_not_touched(self, name: str, description: str) -> UndoAction:
        """Record an irreversible or skipped step for [NOT TOUCHED] reporting."""
        return self.push(
            UndoAction(
                name=name,
                description=description,
                undo_fn=None,
                reversible=False,
            )
        )

    def rollback(self, stderr: TextIO | None = None) -> list[UndoCheckpoint]:
        """Execute all pushed undo hooks in LIFO order while deferring SIGINT."""
        target_stderr = stderr if stderr is not None else sys.stderr
        actions_to_run = list(reversed(self._actions))
        self._actions.clear()

        checkpoints: list[UndoCheckpoint] = []
        has_failures = False
        sigint_deferred = False

        is_main_thread = threading.current_thread() is threading.main_thread()
        installed_handler = False
        original_handler: object = None

        if is_main_thread:
            try:
                original_handler = signal.getsignal(signal.SIGINT)
                if original_handler != signal.SIG_IGN:

                    def _defer_sigint(_signum: int, _frame: object) -> None:
                        nonlocal sigint_deferred
                        sigint_deferred = True

                    signal.signal(signal.SIGINT, _defer_sigint)
                    installed_handler = True
            except ValueError:
                installed_handler = False

        try:
            for action in actions_to_run:
                if not action.reversible or action.undo_fn is None:
                    cp = UndoCheckpoint(
                        name=action.name,
                        description=action.description,
                        status=UndoStatus.NOT_TOUCHED,
                    )
                else:
                    try:
                        action.undo_fn()
                    except BaseException as rb_exc:
                        if isinstance(rb_exc, KeyboardInterrupt):
                            sigint_deferred = True
                        raw_msg = str(rb_exc) or type(rb_exc).__name__
                        safe_err = _sanitize_error_message(
                            raw_msg,
                            extra_secrets=self._secrets,
                        )
                        cp = UndoCheckpoint(
                            name=action.name,
                            description=action.description,
                            status=UndoStatus.ROLLBACK_FAILED,
                            error=safe_err,
                        )
                        has_failures = True
                    else:
                        cp = UndoCheckpoint(
                            name=action.name,
                            description=action.description,
                            status=UndoStatus.ROLLED_BACK,
                        )
                checkpoints.append(cp)
                target_stderr.write(cp.format_line() + "\n")
                target_stderr.flush()
        finally:
            if installed_handler:
                try:
                    signal.signal(signal.SIGINT, original_handler)  # type: ignore[arg-type]
                except ValueError:
                    pass

        self.checkpoints = checkpoints
        self.has_failures = has_failures
        self.sigint_deferred = sigint_deferred
        return checkpoints


@dataclass
class ExecutionContext:
    """Runtime execution context encapsulating mode flags, streams, and isolation boundaries."""

    config_dir: Path
    interface_name: str
    non_interactive: bool
    dry_run: bool
    explicit_output_only: bool
    implicit_output_only: bool
    system: SystemAdapter
    base_system: SystemAdapter
    stdout: TextIO
    stderr: TextIO
    env: dict[str, str]
    snapshot_base_dir: Path | None = None
    _implicit_notice_emitted: bool = field(default=False, repr=False)
    _tracked_secrets: list[str] = field(default_factory=list, repr=False)

    @classmethod
    def create(
        cls,
        config_dir: str | Path | None = None,
        interface_name: str = DEFAULT_INTERFACE,
        *,
        non_interactive: bool = False,
        dry_run: bool = False,
        output_only: bool = False,
        system: SystemAdapter | None = None,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        env: Mapping[str, str] | None = None,
        snapshot_base_dir: str | Path | None = None,
    ) -> ExecutionContext:
        """Create a validated ExecutionContext with implicit --output-only and --dry-run rules."""
        valid_iface = validate_interface_name(interface_name)
        base_sys = system if system is not None else SystemAdapter()
        if not isinstance(base_sys, SystemAdapter):
            raise ValidationError("Invalid SystemAdapter instance.")

        if config_dir is None:
            raw_target = Path(os.path.abspath(str(base_sys.paths.default_config_dir)))
        else:
            base_sys.is_system_config_dir(config_dir)
            raw_target = Path(os.path.abspath(str(config_dir)))

        is_sys = base_sys.is_system_config_dir(raw_target)
        implicit_output_only = not is_sys

        if dry_run:
            if isinstance(base_sys.runner, DryRunCommandRunner):
                effective_sys = base_sys
            else:
                dry_runner = DryRunCommandRunner(read_delegate=base_sys.runner)
                effective_sys = SystemAdapter(
                    runner=dry_runner,
                    paths=base_sys.paths,
                    geteuid=base_sys._geteuid,
                    stat_fn=base_sys._stat_fn,
                )
        else:
            effective_sys = base_sys

        resolved_snap_base: Path | None = None
        if snapshot_base_dir is not None:
            base_sys.is_system_config_dir(snapshot_base_dir)
            resolved_snap_base = Path(os.path.abspath(str(snapshot_base_dir)))

        return cls(
            config_dir=raw_target,
            interface_name=valid_iface,
            non_interactive=bool(non_interactive),
            dry_run=bool(dry_run),
            explicit_output_only=bool(output_only),
            implicit_output_only=implicit_output_only,
            system=effective_sys,
            base_system=base_sys,
            stdout=stdout if stdout is not None else sys.stdout,
            stderr=stderr if stderr is not None else sys.stderr,
            env=dict(os.environ) if env is None else dict(env),
            snapshot_base_dir=resolved_snap_base,
        )

    @property
    def output_only(self) -> bool:
        """Return True when either explicit or implicit --output-only mode is active."""
        return self.explicit_output_only or self.implicit_output_only

    @property
    def is_system_mode(self) -> bool:
        """Return True when host system mutations (sysctl/firewall/systemd/syncconf) apply."""
        return not self.output_only

    @property
    def config_path(self) -> Path:
        """Return the path to <config_dir>/<iface>.conf."""
        return self.config_dir / f"{self.interface_name}.conf"

    @property
    def clients_dir(self) -> Path:
        """Return the path to <config_dir>/clients."""
        return self.config_dir / "clients"

    @property
    def backups_dir(self) -> Path:
        """Return the path to <config_dir>/backups."""
        return self.config_dir / "backups"

    def client_config_path(self, peer_name: str) -> Path:
        """Return the validated path to <config_dir>/clients/<peer_name>.conf."""
        valid_name = validate_peer_name(peer_name)
        return self.clients_dir / f"{valid_name}.conf"

    def track_secret(self, secret: str | None) -> None:
        """Track a generated or parsed secret for defense-in-depth error redaction."""
        if isinstance(secret, str) and len(secret) >= 8 and secret not in self._tracked_secrets:
            self._tracked_secrets.append(secret)

    def write_stdout(self, text: str) -> None:
        """Write text to stdout and flush."""
        self.stdout.write(text)
        if not text.endswith("\n"):
            self.stdout.write("\n")
        self.stdout.flush()

    def write_stderr(self, line: str) -> None:
        """Write a sanitized 7-bit ASCII line to stderr and flush."""
        safe_line = _sanitize_multiline_ascii(line, extra_secrets=self._tracked_secrets)
        self.stderr.write(safe_line)
        if not safe_line.endswith("\n"):
            self.stderr.write("\n")
        self.stderr.flush()

    def emit_implicit_output_only_notice(self) -> bool:
        """Emit the one-time non-system --config-dir --output-only notice to stderr."""
        if (
            self.implicit_output_only
            and not self.dry_run
            and not self.explicit_output_only
            and not self._implicit_notice_emitted
        ):
            safe_path = _to_ascii_7bit(str(self.config_dir), single_line=True)
            self.write_stderr(
                f"[INFO] Non-system --config-dir '{safe_path}' specified; "
                "enabling --output-only mode (host sysctl, firewall, systemd, and interface sync skipped)."
            )
            self._implicit_notice_emitted = True
            return True
        return False


def _safe_unlink_regular(path: Path) -> bool:
    """Unlink a regular file safely after verifying lstat S_ISREG."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(lst.st_mode):
        raise ValidationError(f"Refusing to unlink symlink or non-regular file: {path}")
    os.unlink(path)
    return True


def _safe_remove_dir_tree(path: Path) -> None:
    """Recursively remove a temporary directory tree without following symlinks."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode):
        raise ExecutionError(f"Refusing to traverse symlink directory during cleanup: {path}")
    if not stat.S_ISDIR(lst.st_mode):
        raise ExecutionError(f"Refusing to remove non-directory path as tree: {path}")

    with os.scandir(path) as entries:
        for entry in entries:
            entry_path = Path(entry.path)
            if entry.is_symlink():
                raise ExecutionError(
                    f"Refusing symlink entry inside temporary directory: {entry_path}"
                )
            if entry.is_dir(follow_symlinks=False):
                _safe_remove_dir_tree(entry_path)
            elif entry.is_file(follow_symlinks=False):
                os.unlink(entry_path)
            else:
                raise ExecutionError(
                    f"Refusing special file inside temporary directory: {entry_path}"
                )
    os.rmdir(path)


def _inspect_regular_file_state(path: Path) -> bool:
    """Return True if path exists as regular file, False if missing, raise on symlink/special."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValidationError(f"Refusing unsafe path: {path}") from exc
        raise ExecutionError(f"Failed to inspect file {path}: {exc}") from exc
    if not stat.S_ISREG(lst.st_mode):
        raise ValidationError(f"Refusing symlink, directory, or non-regular file: {path}")
    return True


def _verify_dir_mode(path: Path, expected_mode: int = 0o700) -> None:
    """Verify path is a non-symlink directory with expected permissions."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError as exc:
        raise ExecutionError(f"Expected directory does not exist: {path}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise ExecutionError(f"Expected real directory at {path}.")
    actual_mode = stat.S_IMODE(lst.st_mode)
    if actual_mode != expected_mode:
        raise ExecutionError(
            f"Directory {path} has insecure permissions {oct(actual_mode)} (expected {oct(expected_mode)})."
        )


def _verify_file_mode(path: Path, expected_mode: int = 0o600) -> None:
    """Verify path is a non-symlink regular file with expected permissions."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError as exc:
        raise ExecutionError(f"Expected file does not exist: {path}") from exc
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ExecutionError(f"Expected regular file at {path}.")
    actual_mode = stat.S_IMODE(lst.st_mode)
    if actual_mode != expected_mode:
        raise ExecutionError(
            f"File {path} has insecure permissions {oct(actual_mode)} (expected {oct(expected_mode)})."
        )


def _clear_client_configs(clients_dir: Path) -> None:
    """Remove all existing *.conf regular files in clients_dir safely."""
    try:
        lst = os.lstat(clients_dir)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        raise ValidationError(f"Refusing symlink or non-directory clients directory: {clients_dir}")

    with os.scandir(clients_dir) as entries:
        for entry in entries:
            if not entry.name.endswith(".conf"):
                continue
            entry_path = Path(entry.path)
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                raise ValidationError(
                    f"Refusing non-regular entry in clients directory: {entry_path}"
                )
            os.unlink(entry_path)


def _sanitize_exception_preserving_type(
    exc: WgSetupError,
    *,
    extra_secrets: Sequence[str],
) -> WgSetupError:
    """Return exc with sanitized message if it leaks tracked secrets or non-ASCII text."""
    orig = str(exc)
    safe = _sanitize_error_message(orig, extra_secrets=extra_secrets)
    if safe == orig:
        return exc
    try:
        return type(exc)(safe, exit_code=exc.exit_code)
    except TypeError:
        return ExecutionError(safe, exit_code=exc.exit_code)


def _cleanup_empty_dir(directory: Path) -> None:
    """Remove directory via os.rmdir only if it exists as an empty non-symlink directory."""
    try:
        lst = os.lstat(directory)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        return
    try:
        with os.scandir(directory) as entries:
            if next(entries, None) is not None:
                return
        os.rmdir(directory)
    except OSError:
        return


def _emit_rollback_failed_guidance(
    ctx: ExecutionContext,
    tx_snapshot_dir: Path,
    archive_dir: Path | None,
) -> None:
    """Print preserved snapshot/archive recovery paths to stderr on ROLLBACK_FAILED."""
    ctx.write_stderr(
        "[ERR] Automatic rollback did not complete cleanly. Manual recovery may be required."
    )
    if tx_snapshot_dir.exists():
        ctx.write_stderr(
            f"[INFO] Preserved transaction snapshot for manual restore: {tx_snapshot_dir}"
        )
    if archive_dir is not None and archive_dir.exists():
        ctx.write_stderr(f"[INFO] Preserved configuration archive: {archive_dir}")


def _run_transaction(
    ctx: ExecutionContext,
    action_name: str,
    body: Callable[[UndoStack, Path], _T],
    *,
    config_dir_existed_before: bool,
    remove_empty_config_dir_on_rollback: bool = False,
    archive_dir_getter: Callable[[], Path | None] | None = None,
) -> tuple[_T, list[UndoCheckpoint]]:
    """Run an execute+verify body under UndoStack and tx_snapshot_dir lifecycle rules."""
    undo_stack = UndoStack(secrets_to_redact=ctx._tracked_secrets)
    snap_parent = ctx.snapshot_base_dir if ctx.snapshot_base_dir is not None else ctx.config_dir
    tx_snapshot_dir = snap_parent / f".wg-setup-tx-{secrets.token_hex(8)}"

    rollback_failed = False
    preserve_snapshot = False
    succeeded = False

    try:
        result = body(undo_stack, tx_snapshot_dir)
        succeeded = True
        return result, list(undo_stack.checkpoints)
    except KeyboardInterrupt as kb_exc:
        undo_stack._secrets = list(dict.fromkeys([*undo_stack._secrets, *ctx._tracked_secrets]))
        if not undo_stack.has_reversible_actions:
            raise WgInterruptedError(
                f"{action_name} interrupted by SIGINT before reversible changes.",
            ) from kb_exc

        checkpoints = undo_stack.rollback(stderr=ctx.stderr)
        archive_dir = archive_dir_getter() if archive_dir_getter is not None else None
        if undo_stack.has_failures:
            rollback_failed = True
            preserve_snapshot = True
            _emit_rollback_failed_guidance(ctx, tx_snapshot_dir, archive_dir)
            raise WgRollbackFailedError(
                f"{action_name} interrupted by SIGINT and rollback failed.",
                checkpoints=checkpoints,
                snapshot_dir=tx_snapshot_dir if tx_snapshot_dir.exists() else None,
                archive_dir=archive_dir,
                cause_error=kb_exc,
            ) from kb_exc
        raise WgInterruptedError(
            f"{action_name} interrupted by SIGINT and rolled back cleanly.",
            checkpoints=checkpoints,
        ) from kb_exc
    except BaseException as exc:
        undo_stack._secrets = list(dict.fromkeys([*undo_stack._secrets, *ctx._tracked_secrets]))
        if not undo_stack.has_reversible_actions:
            if isinstance(exc, WgSetupError):
                sanitized = _sanitize_exception_preserving_type(
                    exc,
                    extra_secrets=ctx._tracked_secrets,
                )
                if sanitized is exc:
                    raise
                raise sanitized from None
            if isinstance(exc, Exception):
                safe_msg = _sanitize_error_message(
                    str(exc) or type(exc).__name__,
                    extra_secrets=ctx._tracked_secrets,
                )
                raise ExecutionError(f"{action_name} failed: {safe_msg}") from exc
            raise

        checkpoints = undo_stack.rollback(stderr=ctx.stderr)
        archive_dir = archive_dir_getter() if archive_dir_getter is not None else None
        if undo_stack.has_failures:
            rollback_failed = True
            preserve_snapshot = True
            _emit_rollback_failed_guidance(ctx, tx_snapshot_dir, archive_dir)
            safe_cause = _sanitize_error_message(
                str(exc) or type(exc).__name__,
                extra_secrets=ctx._tracked_secrets,
            )
            raise WgRollbackFailedError(
                f"{action_name} failed ({safe_cause}) and automatic rollback failed.",
                checkpoints=checkpoints,
                snapshot_dir=tx_snapshot_dir if tx_snapshot_dir.exists() else None,
                archive_dir=archive_dir,
                cause_error=exc,
            ) from exc

        if undo_stack.sigint_deferred:
            raise WgInterruptedError(
                f"{action_name} interrupted by SIGINT during rollback; recovery completed.",
                checkpoints=checkpoints,
            ) from exc

        safe_cause = _sanitize_error_message(
            str(exc) or type(exc).__name__,
            extra_secrets=ctx._tracked_secrets,
        )
        raise WgRollbackSucceededError(
            f"{action_name} failed ({safe_cause}) and was rolled back cleanly.",
            checkpoints=checkpoints,
            cause_error=exc,
        ) from exc
    finally:
        if not preserve_snapshot and not rollback_failed:
            try:
                _safe_remove_dir_tree(tx_snapshot_dir)
            except (OSError, ExecutionError, ValidationError) as cleanup_exc:
                ctx.write_stderr(
                    f"[WARN] Failed to clean up temporary snapshot '{tx_snapshot_dir}': "
                    f"{_sanitize_error_message(str(cleanup_exc))}"
                )
            if (
                not succeeded
                and remove_empty_config_dir_on_rollback
                and not config_dir_existed_before
            ):
                _cleanup_empty_dir(ctx.config_dir)


def _sync_live_interface(ctx: ExecutionContext, server_text: str) -> None:
    """Strip wg-quick directives to a 0600 temp file and run wg syncconf."""
    stripped = strip_wg_quick_directives(server_text)
    safe_prefix = ctx.interface_name.replace("..", "_")
    with temp_secure_file(
        ctx.config_dir,
        f"{safe_prefix}.syncconf",
        stripped,
        suffix=".tmp",
        mode=0o600,
    ) as tmp_path:
        ctx.system.run_wg_syncconf(ctx.interface_name, tmp_path)


# ---------------------------------------------------------------------------
# Status summary & plan formatting
# ---------------------------------------------------------------------------


@dataclass
class StatusSummary:
    """Read-only environment, interface, firewall, SSH, and peer summary."""

    os_id: str
    os_version: str
    os_supported: bool
    interface_name: str
    config_dir: Path
    config_exists: bool
    interface_active: bool = False
    systemd_unit_enabled: bool = False
    firewall_backend: FirewallBackend = FirewallBackend.NONE
    ssh_ports: list[int] = field(default_factory=list)
    managed_peers: int = 0
    unmanaged_peers: int = 0
    output_only: bool = False
    implicit_output_only: bool = False
    dry_run: bool = False
    config_error: str | None = None
    warnings: list[str] = field(default_factory=list)


def get_status_summary(ctx: ExecutionContext) -> StatusSummary:
    """Collect read-only status details for banners and status display."""
    os_id, os_version, os_supported = ctx.system.detect_os()
    warnings: list[str] = []

    config_exists = False
    managed_peers = 0
    unmanaged_peers = 0
    config_error: str | None = None

    try:
        lst = os.lstat(ctx.config_path)
    except FileNotFoundError:
        config_exists = False
    except OSError as exc:
        config_exists = True
        config_error = _sanitize_error_message(str(exc))
        warnings.append(f"Unable to inspect {ctx.config_path}: {config_error}")
    else:
        config_exists = True
        if not stat.S_ISREG(lst.st_mode):
            config_error = "Server configuration path is not a regular file."
            warnings.append(config_error)
        else:
            try:
                server = load_server_config_file(
                    ctx.config_path,
                    interface_name=ctx.interface_name,
                )
            except WgSetupError as exc:
                config_error = _sanitize_error_message(str(exc))
                warnings.append(config_error)
            else:
                managed_peers = sum(1 for p in server.peers if p.managed)
                unmanaged_peers = sum(1 for p in server.peers if not p.managed)

    interface_active = False
    systemd_unit_enabled = False
    firewall_backend = FirewallBackend.NONE
    ssh_ports: list[int] = []

    if ctx.is_system_mode:
        interface_active = ctx.system.is_interface_up(ctx.interface_name)
        systemd_unit_enabled = ctx.system.is_service_enabled(ctx.interface_name)
        fw_state = detect_firewall_state(ctx.system)
        firewall_backend = fw_state.active_backend
        warnings.extend(_sanitize_error_message(w) for w in fw_state.warnings)
        ssh_res = detect_ssh_ports(ctx.system.runner, ctx.system.paths, environ=ctx.env)
        ssh_ports = list(ssh_res.ports)
        warnings.extend(_sanitize_error_message(w) for w in ssh_res.warnings)

    return StatusSummary(
        os_id=os_id,
        os_version=os_version,
        os_supported=os_supported,
        interface_name=ctx.interface_name,
        config_dir=ctx.config_dir,
        config_exists=config_exists,
        interface_active=interface_active,
        systemd_unit_enabled=systemd_unit_enabled,
        firewall_backend=firewall_backend,
        ssh_ports=ssh_ports,
        managed_peers=managed_peers,
        unmanaged_peers=unmanaged_peers,
        output_only=ctx.output_only,
        implicit_output_only=ctx.implicit_output_only,
        dry_run=ctx.dry_run,
        config_error=config_error,
        warnings=warnings,
    )


def format_execution_plan(plan: ExecutionPlan, detailed: bool = True) -> str:
    """Format an ExecutionPlan as masked 7-bit ASCII English text."""
    if not isinstance(plan, ExecutionPlan):
        raise ValidationError("Invalid ExecutionPlan object.")

    lines: list[str] = [f"[PLAN] Action: {_sanitize_error_message(plan.action)}"]
    if plan.summary_lines:
        lines.append("Summary:")
        for item in plan.summary_lines:
            lines.append(f"  - {_sanitize_error_message(item)}")

    if plan.dry_run_requirements:
        for req in plan.dry_run_requirements:
            lines.append(f"[DRY-RUN: requires {_sanitize_error_message(req)}]")

    if plan.warnings:
        for warn in plan.warnings:
            lines.append(f"[WARN] {_sanitize_error_message(warn)}")

    if plan.steps:
        lines.append("Steps:")
        for idx, step in enumerate(plan.steps, start=1):
            tag = "SKIP" if step.skipped else "STEP"
            lines.append(f"  {idx}. [{tag}] {_sanitize_error_message(step.description)}")
            if step.dry_run_note:
                lines.append(
                    f"     [DRY-RUN: requires {_sanitize_error_message(step.dry_run_note)}]"
                )
            if detailed:
                for change in step.file_changes:
                    lines.append(f"     file: {_sanitize_error_message(change)}")
                for cmd in step.commands:
                    lines.append(f"     cmd: {_sanitize_error_message(cmd)}")

    if detailed and plan.rendered_configs:
        lines.append("Rendered Config Previews (Secrets Masked):")
        for label, cfg_text in plan.rendered_configs.items():
            lines.append(f"--- {_sanitize_error_message(label)} ---")
            masked_cfg = _sanitize_multiline_ascii(cfg_text).rstrip("\n")
            if masked_cfg:
                lines.append(masked_cfg)

    return "\n".join(lines) + "\n"


def write_plan_summary(
    ctx: ExecutionContext,
    plan: ExecutionPlan,
    stream: TextIO | None = None,
    *,
    detailed: bool | None = None,
) -> None:
    """Write formatted ExecutionPlan to stream (defaults to stdout in dry-run, stderr otherwise)."""
    target = stream if stream is not None else (ctx.stdout if ctx.dry_run else ctx.stderr)
    use_detailed = ctx.dry_run if detailed is None else detailed
    rendered = format_execution_plan(plan, detailed=use_detailed)
    target.write(rendered)
    target.flush()


# ---------------------------------------------------------------------------
# Option normalization helpers
# ---------------------------------------------------------------------------


def _normalize_ssh_port_args(ssh_ports: Sequence[str] | Sequence[int]) -> list[int]:
    """Validate mixed int/str --ssh-port arguments into sorted unique TCP ports."""
    if isinstance(ssh_ports, (str, bytes, bytearray)) or not isinstance(ssh_ports, Sequence):
        raise ValidationError("Invalid ssh port list: expected a sequence of port values.")
    ports: set[int] = set()
    for item in ssh_ports:
        if isinstance(item, bool):
            raise ValidationError("Invalid ssh port: boolean value is not allowed.")
        if isinstance(item, int):
            ports.add(validate_port(item, "ssh port"))
        elif isinstance(item, str):
            ports.update(validate_ssh_ports([item]))
        else:
            raise ValidationError("Invalid ssh port: expected integer or port string.")
    return sorted(ports)


def _normalize_allowed_ips_arg(allowed_ips: Sequence[str] | str) -> list[str]:
    """Normalize an AllowedIPs string or sequence of strict CIDR strings."""
    if isinstance(allowed_ips, str):
        return validate_allowed_ips_csv(allowed_ips)
    if isinstance(allowed_ips, Sequence) and not isinstance(allowed_ips, (bytes, bytearray)):
        if len(allowed_ips) == 0:
            raise ValidationError("Invalid allowed IPs: must not be empty.")
        tokens: list[str] = []
        for item in allowed_ips:
            if not isinstance(item, str) or "," in item:
                raise ValidationError("Invalid allowed IPs: expected strict CIDR strings.")
            tokens.append(item)
        return validate_allowed_ips_csv(",".join(tokens))
    raise ValidationError("Invalid allowed IPs: expected a string or sequence of CIDR strings.")


def _normalize_dns_arg(dns: Sequence[str] | str | None) -> list[str] | None:
    """Normalize explicit DNS argument (string, sequence, or None for 'none')."""
    if dns is None:
        return None
    if isinstance(dns, str):
        return validate_dns_csv(dns)
    if isinstance(dns, Sequence) and not isinstance(dns, (bytes, bytearray)):
        if len(dns) == 0:
            raise ValidationError("Invalid DNS: must not be empty; pass None for 'none'.")
        tokens: list[str] = []
        for item in dns:
            if not isinstance(item, str) or "," in item:
                raise ValidationError("Invalid DNS: expected IP address strings.")
            tokens.append(item)
        return validate_dns_csv(",".join(tokens))
    raise ValidationError("Invalid DNS: expected a string, sequence of strings, or None.")


def _dedupe_preserve_order(items: Sequence[str]) -> list[str]:
    """Return list with duplicates removed while preserving first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


# ---------------------------------------------------------------------------
# init pipeline
# ---------------------------------------------------------------------------


@dataclass
class InitOptions:
    """Options controlling server initialization / re-initialization."""

    endpoint: str | None = None
    port: int | str = DEFAULT_PORT
    subnet: str = DEFAULT_IPV4_SUBNET
    enable_ipv6: bool = False
    ipv6_subnet: str = DEFAULT_IPV6_SUBNET
    tunnel_mode: TunnelMode | str = TunnelMode.FULL
    allowed_ips: Sequence[str] | str | None = None
    dns: Sequence[str] | str | None | _UnsetType = UNSET
    use_psk: bool = True
    keepalive: int | str = DEFAULT_KEEPALIVE
    store_client_key: bool = True
    ssh_ports: Sequence[str] | Sequence[int] = ()
    enable_firewall: bool = False
    auto_install_deps: bool = False
    force: bool = False


@dataclass
class InitPlan:
    """Resolved server initialization plan prior to confirmation and execution."""

    options: InitOptions
    preflight: PreflightResult
    execution_plan: ExecutionPlan
    server_config: ServerConfig
    firewall_plan: FirewallPlan | None
    nat_tool: str
    ext_nic: str
    endpoint: str
    ipv4_subnet: str
    ipv6_subnet: str | None
    resolved_allowed_ips: list[str]
    resolved_dns: list[str] | None
    resolved_ssh_ports: list[int]


@dataclass
class InitResult:
    """Result returned after init execution and verification."""

    config_path: Path
    server_config: ServerConfig
    server_public_key: str
    archive_dir: Path | None = None
    firewall_applied: bool = False
    sysctl_applied: bool = False
    service_started: bool = False
    verified: bool = False
    dry_run: bool = False
    checkpoints: list[UndoCheckpoint] = field(default_factory=list)


def _validate_init_options(
    options: InitOptions,
) -> tuple[
    int,
    str,
    str | None,
    TunnelMode,
    list[str],
    list[str] | None,
    int,
    list[int],
    str | None,
]:
    """Validate InitOptions fields and return normalized values."""
    if not isinstance(options, InitOptions):
        raise ValidationError("Invalid InitOptions object.")
    port = validate_port(options.port, "port")
    net4 = validate_ipv4_subnet(options.subnet)
    ipv4_cidr = str(net4)
    ipv6_cidr = str(validate_ipv6_subnet(options.ipv6_subnet)) if options.enable_ipv6 else None

    try:
        tunnel_mode = TunnelMode(options.tunnel_mode)
    except ValueError as exc:
        raise ValidationError("Invalid tunnel mode: expected 'full' or 'split'.") from exc

    if tunnel_mode == TunnelMode.FULL:
        if options.allowed_ips is not None:
            raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
        resolved_allowed_ips = ["0.0.0.0/0", "::/0"] if ipv6_cidr is not None else ["0.0.0.0/0"]
    else:
        base_subnets = [ipv4_cidr] + ([ipv6_cidr] if ipv6_cidr is not None else [])
        if options.allowed_ips is not None:
            custom_cidrs = _normalize_allowed_ips_arg(options.allowed_ips)
            resolved_allowed_ips = _dedupe_preserve_order(base_subnets + custom_cidrs)
        else:
            resolved_allowed_ips = base_subnets

    if isinstance(options.dns, _UnsetType):
        resolved_dns = [DEFAULT_FULL_DNS] if tunnel_mode == TunnelMode.FULL else None
    else:
        resolved_dns = _normalize_dns_arg(options.dns)

    keepalive = validate_keepalive(options.keepalive)
    cli_ssh_ports = _normalize_ssh_port_args(options.ssh_ports)
    endpoint = validate_endpoint(options.endpoint) if options.endpoint is not None else None

    if not isinstance(options.use_psk, bool):
        raise ValidationError("Invalid use_psk: expected boolean.")
    if not isinstance(options.store_client_key, bool):
        raise ValidationError("Invalid store_client_key: expected boolean.")
    if not isinstance(options.enable_firewall, bool):
        raise ValidationError("Invalid enable_firewall: expected boolean.")
    if not isinstance(options.auto_install_deps, bool):
        raise ValidationError("Invalid auto_install_deps: expected boolean.")
    if not isinstance(options.force, bool):
        raise ValidationError("Invalid force: expected boolean.")

    return (
        port,
        ipv4_cidr,
        ipv6_cidr,
        tunnel_mode,
        resolved_allowed_ips,
        resolved_dns,
        keepalive,
        cli_ssh_ports,
        endpoint,
    )


def _lstat_mode_if_non_symlink(path: Path) -> int | None:
    """Return st_mode when path exists and is not a symlink, otherwise None."""
    try:
        lst = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(lst.st_mode):
        return None
    return lst.st_mode


def _resolve_service_os_family(os_id: str) -> str:
    """Resolve an OS identifier to 'debian' or 'rhel', defaulting unknown to 'debian'."""
    family = get_os_family(os_id)
    return family if family != "unknown" else "debian"


def _format_install_packages_commands(os_id: str, packages: Sequence[str]) -> list[str]:
    """Format OS-aware package installation preview commands for ExecutionPlan."""
    pkg_list = " ".join(packages)
    if get_os_family(os_id) == "rhel":
        return [f"dnf install -y -q {pkg_list}"]
    return [
        "apt-get update -qq",
        f"apt-get install -y -qq {pkg_list}",
    ]


def _restore_wireguard_selinux_context(
    ctx: ExecutionContext,
    *,
    include_config_dir: bool = True,
    include_config_file: bool = True,
    include_clients_dir: bool = False,
    extra_files: Sequence[Path] = (),
) -> None:
    """Best-effort restorecon on existing non-symlink WireGuard paths in live system mode."""
    if not ctx.is_system_mode or ctx.dry_run:
        return

    targets: list[Path] = []
    seen: set[str] = set()

    def _append_if_match(path: Path, *, want_dir: bool) -> None:
        key = str(path)
        if key in seen:
            return
        st_mode = _lstat_mode_if_non_symlink(path)
        if st_mode is None:
            return
        if want_dir and stat.S_ISDIR(st_mode):
            seen.add(key)
            targets.append(path)
        elif not want_dir and stat.S_ISREG(st_mode):
            seen.add(key)
            targets.append(path)

    if include_config_dir:
        _append_if_match(ctx.config_dir, want_dir=True)
    if include_config_file:
        _append_if_match(ctx.config_path, want_dir=False)
    if include_clients_dir:
        _append_if_match(ctx.clients_dir, want_dir=True)
    for extra_path in extra_files:
        _append_if_match(extra_path, want_dir=False)

    if targets:
        ctx.system.restore_selinux_context(
            targets,
            recursive=False,
            system_mode=(ctx.is_system_mode and not ctx.dry_run),
            stderr=ctx.stderr,
        )


def _resolve_init_firewall_and_nat(
    ctx: ExecutionContext,
    fw_state: FirewallState,
    *,
    merged_ssh_ports: list[int],
    port: int,
    ext_nic: str,
    enable_ipv6: bool,
    enable_firewall: bool,
    os_family: str = "debian",
) -> tuple[FirewallPlan, str, list[str], list[str]]:
    """Compute FirewallPlan, NAT tool, warnings, and dry-run requirements for init."""
    warnings: list[str] = []
    dry_run_reqs: list[str] = []
    eff_os_family = (
        os_family if os_family in ("debian", "rhel") else _resolve_service_os_family(os_family)
    )

    if (
        enable_firewall
        and fw_state.active_backend == FirewallBackend.NONE
        and not (
            fw_state.has_ufw
            or fw_state.has_firewalld
            or fw_state.has_nft
            or fw_state.has_iptables
        )
    ):
        if ctx.dry_run:
            dry_run_reqs.append("firewall backend (ufw, firewalld, nftables, or iptables)")
            if not merged_ssh_ports:
                raise ConflictError(
                    "No SSH listening ports detected; refusing to modify firewall rules to prevent "
                    "SSH lockout. Specify --ssh-port explicitly."
                )
        else:
            raise WgEnvironmentError(
                "Cannot enable firewall: none of 'ufw', 'firewalld', 'nft', or 'iptables' is installed."
            )
        fw_plan = FirewallPlan(
            target_backend=FirewallBackend.NONE,
            enabling_from_inactive=True,
            modify_firewall=True,
            ssh_ports=merged_ssh_ports,
            wg_port=port,
            iface=ctx.interface_name,
            ext_nic=ext_nic,
            ipv6_enabled=enable_ipv6,
            commands_preview=[],
            warnings=[],
            os_family=eff_os_family,
        )
    else:
        fw_plan = FirewallManager.plan_rules(
            fw_state,
            merged_ssh_ports,
            port,
            ctx.interface_name,
            ext_nic,
            ipv6_enabled=enable_ipv6,
            enable_firewall=enable_firewall,
            os_family=eff_os_family,
            paths=ctx.system.paths,
        )
        warnings.extend(_sanitize_error_message(w) for w in fw_plan.warnings)

    if ctx.dry_run:
        try:
            nat_tool, nat_warnings = select_nat_tool(
                fw_plan.target_backend,
                fw_state.has_nft,
                fw_state.has_iptables,
                fw_state.has_ip6tables,
                ipv6_enabled=enable_ipv6,
                strict=True,
            )
        except WgEnvironmentError:
            nat_tool, nat_warnings = select_nat_tool(
                fw_plan.target_backend,
                fw_state.has_nft,
                fw_state.has_iptables,
                fw_state.has_ip6tables,
                ipv6_enabled=enable_ipv6,
                strict=False,
            )
            dry_run_reqs.append("NAT tool (iptables/ip6tables or nft)")
    else:
        nat_tool, nat_warnings = select_nat_tool(
            fw_plan.target_backend,
            fw_state.has_nft,
            fw_state.has_iptables,
            fw_state.has_ip6tables,
            ipv6_enabled=enable_ipv6,
            strict=True,
        )
    warnings.extend(_sanitize_error_message(w) for w in nat_warnings)

    return fw_plan, nat_tool, warnings, dry_run_reqs


def preflight_init(ctx: ExecutionContext, options: InitOptions) -> PreflightResult:
    """Validate options and probe environment/conflicts prior to building init plan."""
    ctx.emit_implicit_output_only_notice()
    port, ipv4_cidr, ipv6_cidr, _, _, _, keepalive, cli_ssh_ports, _ = _validate_init_options(
        options
    )
    del keepalive

    config_exists = _inspect_regular_file_state(ctx.config_path)
    if config_exists and not options.force:
        raise ConflictError(
            f"Server config '{ctx.config_path}' already exists. Use --force to overwrite."
        )

    wg_installed = ctx.system.command_exists("wg")
    wg_quick_installed = ctx.system.command_exists("wg-quick")
    qrencode_installed = ctx.system.command_exists("qrencode")
    missing_packages: list[str] = []
    if not (wg_installed and wg_quick_installed):
        missing_packages.append("wireguard-tools")

    os_id, os_version, os_supported = ctx.system.detect_os()
    is_root = ctx.system.is_root()
    tun_available = ctx.system.check_tun_device()
    ipv6_kernel_available = ctx.system.is_ipv6_kernel_available()

    warnings: list[str] = []
    dry_run_reqs: list[str] = []

    if ctx.output_only:
        if missing_packages:
            if ctx.dry_run:
                dry_run_reqs.append("wireguard-tools (wg, wg-quick)")
            else:
                raise WgEnvironmentError(
                    "Missing required command(s) (wg, wg-quick). "
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                )
        result = PreflightResult(
            is_root=is_root,
            os_id=os_id,
            os_version=os_version,
            os_supported=os_supported,
            tun_available=tun_available,
            ipv6_kernel_available=ipv6_kernel_available,
            wg_installed=wg_installed,
            wg_quick_installed=wg_quick_installed,
            qrencode_installed=qrencode_installed,
            missing_packages=missing_packages,
            config_exists=config_exists,
            interface_active=False,
            systemd_unit_enabled=False,
            external_nic="eth0",
            public_ip=None,
            firewall_backend=FirewallBackend.NONE,
            has_ufw=False,
            has_nft=False,
            has_iptables=False,
            has_ip6tables=False,
            has_firewalld=False,
            ssh_detection=SSHDetectionResult(),
            existing_routes=[],
            output_only=True,
            implicit_output_only=ctx.implicit_output_only,
            dry_run=ctx.dry_run,
            warnings=warnings,
        )
        result._dry_run_requirements = dry_run_reqs  # type: ignore[attr-defined]
        result._nat_tool = "iptables"  # type: ignore[attr-defined]
        return result

    if not ctx.dry_run:
        ctx.system.require_root()
        ctx.system.require_supported_os()
        ctx.system.require_tun_device()
        if missing_packages and not options.auto_install_deps:
            raise WgEnvironmentError(
                "Missing required package 'wireguard-tools' (wg, wg-quick). "
                "Install it or pass --auto-install-deps."
            )
    else:
        if not is_root:
            dry_run_reqs.append("root privileges (sudo)")
        if not os_supported:
            dry_run_reqs.append(
                "supported OS (Ubuntu 22.04/24.04, Debian 12, "
                "RHEL/Rocky/AlmaLinux/Oracle Linux/CentOS Stream 9/10, Fedora 40+)"
            )
        if not tun_available:
            dry_run_reqs.append("/dev/net/tun device")
        if missing_packages:
            dry_run_reqs.append("wireguard-tools (wg, wg-quick)")

    base_dry_run_reqs = list(dry_run_reqs)

    existing_routes = check_subnet_route_conflict(
        ctx.system.runner,
        ipv4_cidr,
        ipv6_cidr,
        ignore_interface=ctx.interface_name if options.force else None,
    )

    interface_active = ctx.system.is_interface_up(ctx.interface_name)
    systemd_unit_enabled = ctx.system.is_service_enabled(ctx.interface_name)

    ext_nic, nic_warnings = detect_default_interface(ctx.system.runner, fallback_eth0=True)
    assert ext_nic is not None
    warnings.extend(_sanitize_error_message(w) for w in nic_warnings)

    public_ip = detect_public_ip(ctx.system.runner, external_nic=ext_nic)

    fw_state = detect_firewall_state(ctx.system)
    warnings.extend(_sanitize_error_message(w) for w in fw_state.warnings)

    ssh_detection = detect_ssh_ports(ctx.system.runner, ctx.system.paths, environ=ctx.env)
    warnings.extend(_sanitize_error_message(w) for w in ssh_detection.warnings)

    base_warnings = list(warnings)
    if options.enable_ipv6 and not ipv6_kernel_available:
        warnings.append("IPv6 appears disabled in the host kernel; IPv6 forwarding may fail.")

    merged_ssh_ports = merge_ssh_ports(ssh_detection, cli_ssh_ports)
    fw_plan, nat_tool, fw_nat_warnings, fw_nat_dry_reqs = _resolve_init_firewall_and_nat(
        ctx,
        fw_state,
        merged_ssh_ports=merged_ssh_ports,
        port=port,
        ext_nic=ext_nic,
        enable_ipv6=options.enable_ipv6,
        enable_firewall=options.enable_firewall,
        os_family=_resolve_service_os_family(os_id),
    )
    warnings.extend(fw_nat_warnings)
    dry_run_reqs.extend(fw_nat_dry_reqs)
    warnings = _dedupe_preserve_order(warnings)
    dry_run_reqs = _dedupe_preserve_order(dry_run_reqs)

    result = PreflightResult(
        is_root=is_root,
        os_id=os_id,
        os_version=os_version,
        os_supported=os_supported,
        tun_available=tun_available,
        ipv6_kernel_available=ipv6_kernel_available,
        wg_installed=wg_installed,
        wg_quick_installed=wg_quick_installed,
        qrencode_installed=qrencode_installed,
        missing_packages=missing_packages,
        config_exists=config_exists,
        interface_active=interface_active,
        systemd_unit_enabled=systemd_unit_enabled,
        external_nic=ext_nic,
        public_ip=public_ip,
        firewall_backend=fw_state.active_backend,
        has_ufw=fw_state.has_ufw,
        has_nft=fw_state.has_nft,
        has_iptables=fw_state.has_iptables,
        has_ip6tables=fw_state.has_ip6tables,
        has_firewalld=fw_state.has_firewalld,
        ssh_detection=ssh_detection,
        existing_routes=existing_routes,
        output_only=False,
        implicit_output_only=ctx.implicit_output_only,
        dry_run=ctx.dry_run,
        warnings=warnings,
    )
    result._firewall_state = fw_state  # type: ignore[attr-defined]
    result._firewall_plan = fw_plan  # type: ignore[attr-defined]
    result._nat_tool = nat_tool  # type: ignore[attr-defined]
    result._dry_run_requirements = dry_run_reqs  # type: ignore[attr-defined]
    result._base_warnings = base_warnings  # type: ignore[attr-defined]
    result._base_dry_run_requirements = base_dry_run_reqs  # type: ignore[attr-defined]
    return result


def build_init_plan(
    ctx: ExecutionContext,
    options: InitOptions,
    preflight: PreflightResult,
) -> InitPlan:
    """Build a complete ExecutionPlan and preview ServerConfig for init."""
    (
        port,
        ipv4_cidr,
        ipv6_cidr,
        tunnel_mode,
        resolved_allowed_ips,
        resolved_dns,
        keepalive,
        cli_ssh_ports,
        explicit_endpoint,
    ) = _validate_init_options(options)

    endpoint = explicit_endpoint if explicit_endpoint is not None else preflight.public_ip
    if not endpoint:
        raise ValidationError(
            "Public IP could not be detected; specify --endpoint explicitly."
        )
    endpoint = validate_endpoint(endpoint)

    ext_nic = preflight.external_nic or "eth0"
    merged_ssh_ports = merge_ssh_ports(preflight.ssh_detection, cli_ssh_ports)

    fw_state: FirewallState | None = getattr(preflight, "_firewall_state", None)
    fw_plan: FirewallPlan | None = None
    eff_os_id = preflight.os_id or ctx.system.detect_os()[0]

    if ctx.is_system_mode:
        check_subnet_route_conflict(
            ctx.system.runner,
            ipv4_cidr,
            ipv6_cidr,
            ignore_interface=ctx.interface_name if options.force else None,
        )
        if fw_state is None:
            fw_state = FirewallState(
                active_backend=preflight.firewall_backend,
                has_ufw=preflight.has_ufw,
                has_nft=preflight.has_nft,
                has_iptables=preflight.has_iptables,
                has_ip6tables=preflight.has_ip6tables,
                ipv6_kernel_available=preflight.ipv6_kernel_available,
                ufw_active=(preflight.firewall_backend == FirewallBackend.UFW),
                has_firewalld=preflight.has_firewalld,
                firewalld_active=(preflight.firewall_backend == FirewallBackend.FIREWALLD),
            )
        fw_plan, nat_tool, fw_nat_warnings, fw_nat_dry_reqs = _resolve_init_firewall_and_nat(
            ctx,
            fw_state,
            merged_ssh_ports=merged_ssh_ports,
            port=port,
            ext_nic=ext_nic,
            enable_ipv6=options.enable_ipv6,
            enable_firewall=options.enable_firewall,
            os_family=_resolve_service_os_family(eff_os_id),
        )
        target_backend_for_nat = fw_plan.target_backend

        base_warnings = getattr(preflight, "_base_warnings", None)
        plan_warnings = list(base_warnings) if base_warnings is not None else list(preflight.warnings)
        if options.enable_ipv6 and not preflight.ipv6_kernel_available:
            plan_warnings.append(
                "IPv6 appears disabled in the host kernel; IPv6 forwarding may fail."
            )
        plan_warnings.extend(fw_nat_warnings)
        plan_warnings = _dedupe_preserve_order(plan_warnings)

        base_dry_reqs = getattr(preflight, "_base_dry_run_requirements", None)
        dry_run_reqs = (
            list(base_dry_reqs)
            if base_dry_reqs is not None
            else list(getattr(preflight, "_dry_run_requirements", []))
        )
        dry_run_reqs.extend(fw_nat_dry_reqs)
        dry_run_reqs = _dedupe_preserve_order(dry_run_reqs)
    else:
        fw_plan = None
        nat_tool = getattr(preflight, "_nat_tool", None) or "iptables"
        target_backend_for_nat = FirewallBackend.NONE
        plan_warnings = list(preflight.warnings)
        dry_run_reqs = list(getattr(preflight, "_dry_run_requirements", []))

    post_up, post_down = build_nat_rules(
        nat_tool,
        ctx.interface_name,
        ext_nic,
        ipv4_cidr,
        ipv6_cidr,
        target_backend=target_backend_for_nat,
    )
    server_addresses = get_server_addresses(ipv4_cidr, ipv6_cidr)

    preview_server = ServerConfig(
        interface_name=ctx.interface_name,
        addresses=server_addresses,
        listen_port=port,
        private_key=DRY_RUN_KEY_PLACEHOLDER,
        post_up=post_up,
        post_down=post_down,
        metadata=ServerMetadata(
            version=1,
            tunnel_mode=tunnel_mode,
            allowed_ips=list(resolved_allowed_ips),
            dns=list(resolved_dns) if resolved_dns is not None else None,
            endpoint=endpoint,
            client_dir=str(ctx.clients_dir),
            use_psk=options.use_psk,
            keepalive=keepalive,
            store_client_key=options.store_client_key,
            ipv6_subnet=ipv6_cidr,
        ),
    )

    steps: list[PlanStep] = []
    if preflight.missing_packages and ctx.is_system_mode and options.auto_install_deps:
        steps.append(
            PlanStep(
                step_id="install_deps",
                description=f"Install missing packages: {', '.join(preflight.missing_packages)}",
                commands=_format_install_packages_commands(
                    eff_os_id, preflight.missing_packages
                ),
                dry_run_note=(
                    f"install {', '.join(preflight.missing_packages)}" if ctx.dry_run else None
                ),
            )
        )

    if options.force and preflight.config_exists:
        steps.append(
            PlanStep(
                step_id="archive_existing",
                description=f"Archive existing {ctx.interface_name}.conf and clients/ to backups/",
                file_changes=[
                    f"Archive {ctx.config_path} and {ctx.clients_dir} -> "
                    f"{ctx.backups_dir}/{ctx.interface_name}-<timestamp>/ (0700/0600)"
                ],
            )
        )
        if ctx.is_system_mode and (preflight.interface_active or preflight.systemd_unit_enabled):
            stop_cmds: list[str] = []
            if preflight.systemd_unit_enabled:
                stop_cmds.append(f"systemctl disable --now wg-quick@{ctx.interface_name}")
            elif preflight.interface_active:
                stop_cmds.append(f"wg-quick down {ctx.interface_name}")
            steps.append(
                PlanStep(
                    step_id="stop_existing",
                    description=f"Stop/disable existing {ctx.interface_name} service before replacement",
                    commands=stop_cmds,
                )
            )

    steps.append(
        PlanStep(
            step_id="write_config",
            description=f"Generate server keypair and write {ctx.config_path} (0600)",
            commands=["wg genkey", "wg pubkey"],
            file_changes=[
                f"Ensure {ctx.config_dir} (0700) and {ctx.clients_dir} (0700)",
                f"Write {ctx.config_path} (0600)",
            ],
            dry_run_note=(
                "wireguard-tools (wg)" if (ctx.dry_run and not preflight.wg_installed) else None
            ),
        )
    )

    if ctx.is_system_mode:
        steps.append(
            PlanStep(
                step_id="sysctl",
                description="Enable IP forwarding in sysctl",
                commands=[f"sysctl -p {ctx.system.paths.sysctl_conf_path}"],
                file_changes=[f"Write {ctx.system.paths.sysctl_conf_path} (0644)"],
            )
        )
        assert fw_plan is not None
        ssh_display = ", ".join(str(p) for p in merged_ssh_ports) if merged_ssh_ports else "none"
        if fw_plan.modify_firewall:
            steps.append(
                PlanStep(
                    step_id="firewall",
                    description=(
                        f"Configure {fw_plan.target_backend.value} firewall rules "
                        f"(SSH ports {ssh_display}, UDP {port})"
                    ),
                    commands=list(fw_plan.commands_preview),
                )
            )
        else:
            steps.append(
                PlanStep(
                    step_id="firewall",
                    description="Leave host firewall unchanged (non-interference mode)",
                    skipped=True,
                )
            )
        steps.append(
            PlanStep(
                step_id="service_start",
                description=f"Enable and start wg-quick@{ctx.interface_name}",
                commands=[f"systemctl enable --now wg-quick@{ctx.interface_name}"],
            )
        )
    else:
        steps.append(
            PlanStep(
                step_id="sysctl",
                description="Skip sysctl IP forwarding (--output-only mode)",
                skipped=True,
            )
        )
        steps.append(
            PlanStep(
                step_id="firewall",
                description="Skip host firewall changes (--output-only mode)",
                skipped=True,
            )
        )
        steps.append(
            PlanStep(
                step_id="service_start",
                description="Skip systemd service enable/start (--output-only mode)",
                skipped=True,
            )
        )

    dns_summary = "none" if resolved_dns is None else ", ".join(resolved_dns)
    summary_lines = [
        f"Mode: {'output-only' if ctx.output_only else 'system'}"
        + (" (dry-run)" if ctx.dry_run else ""),
        f"Interface: {ctx.interface_name} (UDP port {port})",
        f"Config path: {ctx.config_path} (0600) under {ctx.config_dir} (0700)",
        f"Endpoint: {format_endpoint_address(endpoint, port)}",
        f"IPv4 subnet: {ipv4_cidr}"
        + (f", IPv6 subnet: {ipv6_cidr}" if ipv6_cidr else ""),
        f"Tunnel mode: {tunnel_mode.value} (AllowedIPs: {', '.join(resolved_allowed_ips)})",
        f"DNS: {dns_summary}, PSK: {'yes' if options.use_psk else 'no'}, "
        f"Keepalive: {keepalive}s, Store client keys: {'yes' if options.store_client_key else 'no'}",
        f"NAT template: {nat_tool} (ext NIC: {ext_nic})",
    ]
    if ctx.is_system_mode and fw_plan is not None:
        ssh_display = ", ".join(str(p) for p in merged_ssh_ports) if merged_ssh_ports else "none"
        summary_lines.append(
            f"Firewall: {fw_plan.target_backend.value} "
            f"({'modify' if fw_plan.modify_firewall else 'unchanged'}), SSH ports: {ssh_display}"
        )

    execution_plan = ExecutionPlan(
        action="init --force" if (options.force and preflight.config_exists) else "init",
        summary_lines=summary_lines,
        steps=steps,
        rendered_configs={
            str(ctx.config_path): render_server_config(preview_server, redact_secrets=True)
        },
        warnings=plan_warnings,
        dry_run_requirements=dry_run_reqs,
    )

    return InitPlan(
        options=options,
        preflight=preflight,
        execution_plan=execution_plan,
        server_config=preview_server,
        firewall_plan=fw_plan,
        nat_tool=nat_tool,
        ext_nic=ext_nic,
        endpoint=endpoint,
        ipv4_subnet=ipv4_cidr,
        ipv6_subnet=ipv6_cidr,
        resolved_allowed_ips=resolved_allowed_ips,
        resolved_dns=resolved_dns,
        resolved_ssh_ports=merged_ssh_ports,
    )


def verify_init(ctx: ExecutionContext, result: InitResult) -> InitResult:
    """Verify initialized files, 0700/0600 permissions, config parsing, and active interface."""
    _verify_dir_mode(ctx.config_dir, 0o700)
    if ctx.clients_dir.exists() or ctx.clients_dir.is_symlink():
        _verify_dir_mode(ctx.clients_dir, 0o700)
    _verify_file_mode(ctx.config_path, 0o600)
    load_server_config_file(
        ctx.config_path,
        interface_name=ctx.interface_name,
        require_metadata=True,
    )

    if ctx.is_system_mode:
        wg_res = ctx.system.runner.run(["wg", "show", ctx.interface_name], check=False)
        if wg_res.returncode != 0:
            raise ExecutionError(
                f"WireGuard interface '{ctx.interface_name}' verification failed "
                f"('wg show' exited with {wg_res.returncode})."
            )

    result.verified = True
    return result


def execute_init(
    ctx: ExecutionContext,
    options: InitOptions,
    preflight: PreflightResult,
    init_plan: InitPlan,
    *,
    run_verify: bool = True,
) -> InitResult:
    """Execute server initialization with Step 0..6 and LIFO UndoStack rollback."""
    if ctx.dry_run:
        return InitResult(
            config_path=ctx.config_path,
            server_config=copy.deepcopy(init_plan.server_config),
            server_public_key=DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
            archive_dir=None,
            firewall_applied=False,
            sysctl_applied=False,
            service_started=False,
            verified=False,
            dry_run=True,
            checkpoints=[],
        )

    config_dir_existed_before = ctx.config_dir.exists() or ctx.config_dir.is_symlink()
    archive_dir_ref: list[Path | None] = [None]

    def _body(undo_stack: UndoStack, tx_snapshot_dir: Path) -> InitResult:
        if preflight.missing_packages:
            if ctx.output_only or not options.auto_install_deps:
                raise WgEnvironmentError(
                    f"Missing required package(s): {', '.join(preflight.missing_packages)}."
                )
            ctx.system.install_packages(preflight.missing_packages, stderr=ctx.stderr)
            undo_stack.record_not_touched(
                "install_deps",
                f"Installed packages retained: {', '.join(preflight.missing_packages)}",
            )

        server_priv = generate_private_key(ctx.system.runner)
        ctx.track_secret(server_priv)
        undo_stack.add_redacted_secret(server_priv)
        server_pub = derive_public_key(ctx.system.runner, server_priv)

        final_server = copy.deepcopy(init_plan.server_config)
        final_server.private_key = server_priv

        if options.force and preflight.config_exists and ctx.is_system_mode:
            was_up = preflight.interface_active
            was_systemd_enabled = preflight.systemd_unit_enabled
        else:
            was_up = False
            was_systemd_enabled = False

        snapshot_config_dir(ctx.config_dir, tx_snapshot_dir, ctx.interface_name)

        if options.force and preflight.config_exists:
            archived = archive_config_dir(ctx.config_dir, ctx.interface_name)
            archive_dir_ref[0] = archived
            if ctx.is_system_mode and not ctx.dry_run:
                ctx.system.restore_selinux_context(
                    [ctx.backups_dir, archived],
                    recursive=True,
                    system_mode=(ctx.is_system_mode and not ctx.dry_run),
                    stderr=ctx.stderr,
                )
            undo_stack.record_not_touched(
                "archive_config",
                f"Archived existing configuration retained at {archived}",
            )
            ctx.write_stderr(f"[INFO] Archived existing config to {archived}")

        if ctx.is_system_mode and (was_up or was_systemd_enabled):
            undo_stack.record(
                "restore_service_state",
                f"Restore wg-quick@{ctx.interface_name} state (enabled={was_systemd_enabled}, up={was_up})",
                lambda: ctx.system.restore_service_state(
                    ctx.interface_name,
                    was_enabled=was_systemd_enabled,
                    was_up=was_up,
                ),
            )
            if was_systemd_enabled:
                ctx.system.stop_and_disable_service(ctx.interface_name)
            elif was_up:
                ctx.system.stop_interface(ctx.interface_name)
        elif options.force and preflight.config_exists and ctx.is_system_mode:
            undo_stack.record_not_touched(
                "restore_service_state",
                f"Previous wg-quick@{ctx.interface_name} was inactive and disabled",
            )

        def _undo_restore_files() -> None:
            restore_config_snapshot(tx_snapshot_dir, ctx.config_dir, ctx.interface_name)
            if config_dir_existed_before:
                restored_clients: list[Path] = []
                clients_mode = _lstat_mode_if_non_symlink(ctx.clients_dir)
                if clients_mode is not None and stat.S_ISDIR(clients_mode):
                    try:
                        entries = sorted(os.scandir(ctx.clients_dir), key=lambda e: e.name)
                    except OSError:
                        entries = []
                    for entry in entries:
                        if entry.name.endswith(".conf"):
                            candidate = Path(entry.path)
                            cand_mode = _lstat_mode_if_non_symlink(candidate)
                            if cand_mode is not None and stat.S_ISREG(cand_mode):
                                restored_clients.append(candidate)
                _restore_wireguard_selinux_context(
                    ctx,
                    include_config_dir=True,
                    include_config_file=True,
                    include_clients_dir=True,
                    extra_files=restored_clients,
                )

        undo_stack.record(
            "restore_files",
            f"Restore {ctx.config_path} and {ctx.clients_dir} from transaction snapshot",
            _undo_restore_files,
        )
        ensure_secure_dir(ctx.config_dir, mode=0o700)
        _clear_client_configs(ctx.clients_dir)
        ensure_secure_dir(ctx.clients_dir, mode=0o700)
        save_server_config_file(
            ctx.config_path,
            final_server,
            config_dir=ctx.config_dir,
            check_managed_dir=True,
            allow_overwrite=True,
        )
        _restore_wireguard_selinux_context(
            ctx,
            include_config_dir=True,
            include_config_file=True,
            include_clients_dir=True,
        )

        sysctl_applied = False
        if ctx.is_system_mode:
            sysctl_snap = ctx.system.apply_sysctl(options.enable_ipv6)
            sysctl_applied = True

            def _undo_sysctl() -> None:
                ctx.system.restore_sysctl(sysctl_snap)
                if sysctl_snap.get("existed"):
                    ctx.system.restore_selinux_context(
                        ctx.system.paths.sysctl_conf_path,
                        recursive=False,
                        system_mode=(ctx.is_system_mode and not ctx.dry_run),
                        stderr=ctx.stderr,
                    )

            undo_stack.record(
                "sysctl",
                f"Restore sysctl configuration ({ctx.system.paths.sysctl_conf_path})",
                _undo_sysctl,
            )
            ctx.system.restore_selinux_context(
                ctx.system.paths.sysctl_conf_path,
                recursive=False,
                system_mode=(ctx.is_system_mode and not ctx.dry_run),
                stderr=ctx.stderr,
            )
        else:
            undo_stack.record_not_touched(
                "sysctl",
                "Sysctl IP forwarding skipped (--output-only mode)",
            )

        firewall_applied = False
        if ctx.is_system_mode:
            assert init_plan.firewall_plan is not None
            fw_snap_dir = ensure_secure_dir(tx_snapshot_dir / "firewall", mode=0o700)
            fw_action = FirewallManager.apply_with_rollback(
                ctx.system,
                init_plan.firewall_plan,
                fw_snap_dir,
                register_undo=undo_stack.push,
                stderr=ctx.stderr,
                system_mode=(ctx.is_system_mode and not ctx.dry_run),
            )
            if fw_action.reversible:
                firewall_applied = True
            else:
                undo_stack.push(fw_action)
        else:
            undo_stack.record_not_touched(
                "firewall",
                "Host firewall changes skipped (--output-only mode)",
            )

        service_started = False
        if ctx.is_system_mode:
            step6_started = False

            def _undo_service_start() -> None:
                if step6_started:
                    ctx.system.stop_and_disable_service(ctx.interface_name)
                else:
                    ctx.system.restore_service_state(
                        ctx.interface_name,
                        was_enabled=False,
                        was_up=False,
                    )

            undo_stack.record(
                "service_start",
                f"Stop and disable wg-quick@{ctx.interface_name}",
                _undo_service_start,
            )
            ctx.system.enable_and_start_service(ctx.interface_name)
            step6_started = True
            service_started = True
        else:
            undo_stack.record_not_touched(
                "service_start",
                "Systemd service enable/start skipped (--output-only mode)",
            )

        result = InitResult(
            config_path=ctx.config_path,
            server_config=final_server,
            server_public_key=server_pub,
            archive_dir=archive_dir_ref[0],
            firewall_applied=firewall_applied,
            sysctl_applied=sysctl_applied,
            service_started=service_started,
            verified=False,
            dry_run=False,
            checkpoints=[],
        )

        if run_verify:
            verify_init(ctx, result)
        return result

    init_result, checkpoints = _run_transaction(
        ctx,
        "init",
        _body,
        config_dir_existed_before=config_dir_existed_before,
        remove_empty_config_dir_on_rollback=(not options.force),
        archive_dir_getter=lambda: archive_dir_ref[0],
    )
    init_result.checkpoints = checkpoints
    ctx.write_stderr(f"[OK] Initialized server configuration: {ctx.config_path}")
    return init_result


def run_init(ctx: ExecutionContext, options: InitOptions) -> InitResult:
    """Run the non-interactive / full init pipeline (Preflight -> BuildPlan -> Execute -> Verify)."""
    preflight = preflight_init(ctx, options)
    init_plan = build_init_plan(ctx, options, preflight)
    if ctx.dry_run:
        write_plan_summary(ctx, init_plan.execution_plan, stream=ctx.stdout, detailed=True)
        return execute_init(ctx, options, preflight, init_plan, run_verify=False)
    return execute_init(ctx, options, preflight, init_plan, run_verify=True)


# ---------------------------------------------------------------------------
# peer add pipeline
# ---------------------------------------------------------------------------


@dataclass
class PeerAddOptions:
    """Options controlling peer creation and client configuration delivery."""

    name: str
    tunnel_mode: TunnelMode | str | None = None
    allowed_ips: Sequence[str] | str | None = None
    dns: Sequence[str] | str | None | _UnsetType = UNSET
    keepalive: int | str | None = None
    use_psk: bool | None = None
    store_client_key: bool | None = None
    output_path: str | Path | None = None
    qr: bool = False
    qr_format: QrFormat | str = QrFormat.AUTO
    auto_install_deps: bool = False
    force: bool = False
    print_stdout: bool = False


@dataclass
class PeerAddPreflight:
    """Preflight discovery and resolved SSOT peer policy prior to BuildPlan."""

    env: PreflightResult
    peer_name: str
    server_config: ServerConfig
    allocated_ips: list[str]
    resolved_allowed_ips: list[str]
    resolved_dns: list[str] | None
    resolved_tunnel_mode: TunnelMode
    effective_use_psk: bool
    effective_keepalive: int
    effective_store_client_key: bool
    qrencode_type: str
    output_target: Path | None = None
    output_existed: bool = False
    orphan_client_config_exists: bool = False
    dry_run_requirements: list[str] = field(default_factory=list)


@dataclass
class PeerAddPlan:
    """Resolved plan and masked previews for peer add."""

    options: PeerAddOptions
    preflight: PeerAddPreflight
    execution_plan: ExecutionPlan
    server_config_preview: ServerConfig
    client_config_preview: ClientConfig
    server_public_key: str


@dataclass
class PeerAddResult:
    """Result returned after peer add execution and verification."""

    peer_name: str
    peer_config: PeerConfig
    client_config: ClientConfig
    config_path: Path
    client_config_path: Path | None = None
    output_path: Path | None = None
    syncconf_applied: bool = False
    qr_printed: bool = False
    verified: bool = False
    dry_run: bool = False
    checkpoints: list[UndoCheckpoint] = field(default_factory=list)


def _derive_server_pub_for_peer(
    ctx: ExecutionContext,
    server: ServerConfig,
    *,
    wg_installed: bool,
) -> tuple[str, bool]:
    """Derive server public key or return dry-run placeholder if wg is absent in dry-run."""
    if ctx.dry_run:
        can_delegate = wg_installed and not (
            isinstance(ctx.system.runner, DryRunCommandRunner)
            and ctx.system.runner._read_delegate is None
        )
        if not can_delegate:
            return DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER, True
        try:
            return derive_public_key(ctx.system.runner, server.private_key), False
        except WgEnvironmentError:
            return DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER, True

    return derive_public_key(ctx.system.runner, server.private_key), False


def _run_qrencode_pipe(
    ctx: ExecutionContext,
    client_config_text: str,
    qrencode_type: str,
) -> str:
    """Pipe client_config_text via stdin to qrencode and return rendered QR output."""
    res = ctx.system.runner.run(
        ["qrencode", "-t", qrencode_type],
        input_text=client_config_text,
        check=True,
        redact_input=True,
    )
    return res.stdout


def preflight_peer_add(ctx: ExecutionContext, options: PeerAddOptions) -> PeerAddPreflight:
    """Validate options, load SSOT <iface>.conf, allocate IPs, and probe dependencies."""
    if not isinstance(options, PeerAddOptions):
        raise ValidationError("Invalid PeerAddOptions object.")
    ctx.emit_implicit_output_only_notice()

    peer_name = validate_peer_name(options.name)

    if options.tunnel_mode is not None:
        try:
            explicit_mode: TunnelMode | None = TunnelMode(options.tunnel_mode)
        except ValueError as exc:
            raise ValidationError("Invalid tunnel mode: expected 'full' or 'split'.") from exc
    else:
        explicit_mode = None

    normalized_allowed_ips = (
        _normalize_allowed_ips_arg(options.allowed_ips)
        if options.allowed_ips is not None
        else None
    )
    if not isinstance(options.dns, _UnsetType):
        resolved_explicit_dns = _normalize_dns_arg(options.dns)
    else:
        resolved_explicit_dns = None

    explicit_keepalive = (
        validate_keepalive(options.keepalive) if options.keepalive is not None else None
    )
    if options.use_psk is not None and not isinstance(options.use_psk, bool):
        raise ValidationError("Invalid use_psk: expected boolean.")
    if options.store_client_key is not None and not isinstance(options.store_client_key, bool):
        raise ValidationError("Invalid store_client_key: expected boolean.")
    if not isinstance(options.qr, bool):
        raise ValidationError("Invalid qr: expected boolean.")
    if not isinstance(options.auto_install_deps, bool):
        raise ValidationError("Invalid auto_install_deps: expected boolean.")
    if not isinstance(options.force, bool):
        raise ValidationError("Invalid force: expected boolean.")
    if not isinstance(options.print_stdout, bool):
        raise ValidationError("Invalid print_stdout: expected boolean.")

    qrencode_type = resolve_qrencode_format(options.qr_format, stdout=ctx.stdout, env=ctx.env)

    output_target: Path | None = None
    output_existed = False
    if options.output_path is not None:
        output_target, output_existed = _validate_output_target_with_state(
            options.output_path,
            config_dir=ctx.config_dir,
            force=options.force,
        )

    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    ctx.track_secret(server.private_key)
    for existing in server.peers:
        ctx.track_secret(existing.preshared_key)

    if any(p.managed and p.name == peer_name for p in server.peers):
        raise ConflictError(f"Peer '{peer_name}' already exists in '{ctx.config_path}'.")

    effective_store_key = (
        server.metadata.store_client_key
        if options.store_client_key is None
        else options.store_client_key
    )

    if (
        ctx.non_interactive
        and not effective_store_key
        and not options.qr
        and output_target is None
        and not options.print_stdout
    ):
        raise ValidationError(
            "In --non-interactive mode with client key storage disabled, specify --qr or --output."
        )

    resolved_mode = (
        explicit_mode if explicit_mode is not None else TunnelMode(server.metadata.tunnel_mode)
    )
    resolved_allowed_ips = resolve_peer_allowed_ips(
        server,
        tunnel_mode=explicit_mode,
        allowed_ips=normalized_allowed_ips,
    )
    resolved_dns = (
        server.metadata.dns
        if isinstance(options.dns, _UnsetType)
        else resolved_explicit_dns
    )
    effective_use_psk = server.metadata.use_psk if options.use_psk is None else options.use_psk
    effective_keepalive = (
        server.metadata.keepalive if explicit_keepalive is None else explicit_keepalive
    )

    if server.metadata.endpoint == "":
        raise ConflictError("Server endpoint is missing in WG_SETUP_ENDPOINT metadata.")
    try:
        validate_endpoint(server.metadata.endpoint)
    except ValidationError as exc:
        raise ConflictError("Invalid WG_SETUP_ENDPOINT in server metadata.") from exc

    allocated_ips = allocate_peer_ips(server)

    orphan_client_path = ctx.client_config_path(peer_name)
    orphan_client_exists = _inspect_regular_file_state(orphan_client_path)
    warnings: list[str] = []
    if orphan_client_exists:
        if effective_store_key:
            warnings.append(
                f"Orphan client config '{orphan_client_path}' exists and will be replaced."
            )
        else:
            warnings.append(
                f"Orphan client config '{orphan_client_path}' exists and will be removed "
                "(--no-store-client-key)."
            )

    wg_installed = ctx.system.command_exists("wg")
    qrencode_installed = ctx.system.command_exists("qrencode")
    missing_packages: list[str] = []
    if not wg_installed:
        missing_packages.append("wireguard-tools")
    if options.qr and not qrencode_installed:
        missing_packages.append("qrencode")

    dry_run_reqs: list[str] = []
    interface_active = False

    if ctx.is_system_mode:
        if not ctx.dry_run:
            ctx.system.require_root()
            if missing_packages and not options.auto_install_deps:
                raise WgEnvironmentError(
                    f"Missing required package(s) ({', '.join(missing_packages)}). "
                    "Install them or pass --auto-install-deps."
                )
        else:
            if not ctx.system.is_root():
                dry_run_reqs.append("root privileges (sudo)")
            if not wg_installed:
                dry_run_reqs.append("wireguard-tools (wg)")
            if options.qr and not qrencode_installed:
                dry_run_reqs.append("qrencode")
        interface_active = ctx.system.is_interface_up(ctx.interface_name)
    else:
        if missing_packages:
            if ctx.dry_run:
                if not wg_installed:
                    dry_run_reqs.append("wireguard-tools (wg)")
                if options.qr and not qrencode_installed:
                    dry_run_reqs.append("qrencode")
            else:
                raise WgEnvironmentError(
                    f"Missing required package(s) ({', '.join(missing_packages)}). "
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                )

    os_id, os_version, os_supported = ctx.system.detect_os()

    env = PreflightResult(
        is_root=ctx.system.is_root(),
        os_id=os_id,
        os_version=os_version,
        os_supported=os_supported,
        wg_installed=wg_installed,
        qrencode_installed=qrencode_installed,
        missing_packages=missing_packages,
        config_exists=True,
        interface_active=interface_active,
        output_only=ctx.output_only,
        implicit_output_only=ctx.implicit_output_only,
        dry_run=ctx.dry_run,
        warnings=warnings,
    )

    return PeerAddPreflight(
        env=env,
        peer_name=peer_name,
        server_config=server,
        allocated_ips=allocated_ips,
        resolved_allowed_ips=resolved_allowed_ips,
        resolved_dns=list(resolved_dns) if resolved_dns is not None else None,
        resolved_tunnel_mode=resolved_mode,
        effective_use_psk=effective_use_psk,
        effective_keepalive=effective_keepalive,
        effective_store_client_key=effective_store_key,
        qrencode_type=qrencode_type,
        output_target=output_target,
        output_existed=output_existed,
        orphan_client_config_exists=orphan_client_exists,
        dry_run_requirements=dry_run_reqs,
    )


def build_peer_add_plan(
    ctx: ExecutionContext,
    options: PeerAddOptions,
    preflight: PeerAddPreflight,
) -> PeerAddPlan:
    """Build masked ServerConfig/ClientConfig previews and ExecutionPlan for peer add."""
    server_copy = copy.deepcopy(preflight.server_config)
    dry_reqs = list(preflight.dry_run_requirements)

    if preflight.env.wg_installed or ctx.dry_run:
        server_pub, used_placeholder = _derive_server_pub_for_peer(
            ctx,
            server_copy,
            wg_installed=preflight.env.wg_installed,
        )
        if used_placeholder and "wireguard-tools (wg)" not in dry_reqs:
            dry_reqs.append("wireguard-tools (wg)")
    else:
        server_pub = DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER

    preview_peer = PeerConfig(
        public_key=DRY_RUN_KEY_PLACEHOLDER,
        name=preflight.peer_name,
        managed=True,
        preshared_key=DRY_RUN_KEY_PLACEHOLDER if preflight.effective_use_psk else None,
        allowed_ips=list(preflight.allocated_ips),
        persistent_keepalive=preflight.effective_keepalive,
    )
    server_copy.peers.append(preview_peer)

    dns_arg: Sequence[str] | str | None | object = (
        _CONFIG_UNSET if isinstance(options.dns, _UnsetType) else preflight.resolved_dns
    )
    client_preview = build_client_config_from_server(
        server_copy,
        preview_peer,
        server_pub,
        client_private_key=DRY_RUN_KEY_PLACEHOLDER,
        tunnel_mode=options.tunnel_mode,
        allowed_ips=options.allowed_ips,
        dns=dns_arg,
        keepalive=preflight.effective_keepalive,
    )

    steps: list[PlanStep] = []
    if preflight.env.missing_packages and ctx.is_system_mode and options.auto_install_deps:
        eff_os_id = preflight.env.os_id or ctx.system.detect_os()[0]
        steps.append(
            PlanStep(
                step_id="install_deps",
                description=f"Install missing packages: {', '.join(preflight.env.missing_packages)}",
                commands=_format_install_packages_commands(
                    eff_os_id, preflight.env.missing_packages
                ),
                dry_run_note=(
                    f"install {', '.join(preflight.env.missing_packages)}" if ctx.dry_run else None
                ),
            )
        )

    keygen_cmds = ["wg genkey", "wg pubkey"]
    if preflight.effective_use_psk:
        keygen_cmds.append("wg genpsk")
    steps.append(
        PlanStep(
            step_id="generate_keys",
            description=f"Generate key material for peer '{preflight.peer_name}'",
            commands=keygen_cmds,
            dry_run_note=(
                "wireguard-tools (wg)"
                if (ctx.dry_run and not preflight.env.wg_installed)
                else None
            ),
        )
    )

    file_changes = [f"Update {ctx.config_path} (0600) with peer '{preflight.peer_name}'"]
    if preflight.effective_store_client_key:
        file_changes.append(f"Write {ctx.client_config_path(preflight.peer_name)} (0600)")
    elif preflight.orphan_client_config_exists:
        file_changes.append(
            f"Remove orphan {ctx.client_config_path(preflight.peer_name)}"
        )
    if preflight.output_target is not None:
        action_word = "Overwrite" if preflight.output_existed else "Write"
        file_changes.append(f"{action_word} {preflight.output_target} (0600)")

    steps.append(
        PlanStep(
            step_id="write_configs",
            description=f"Persist server and client configuration for '{preflight.peer_name}'",
            file_changes=file_changes,
        )
    )

    if ctx.is_system_mode and preflight.env.interface_active:
        steps.append(
            PlanStep(
                step_id="wg_syncconf",
                description=f"Synchronize running interface '{ctx.interface_name}' via wg syncconf",
                commands=[
                    f"wg syncconf {ctx.interface_name} "
                    f"{ctx.config_dir}/.{ctx.interface_name}.syncconf.<rand>.tmp"
                ],
            )
        )
    else:
        reason = "--output-only mode" if ctx.output_only else "interface is inactive"
        steps.append(
            PlanStep(
                step_id="wg_syncconf",
                description=f"Skip wg syncconf ({reason})",
                skipped=True,
            )
        )

    if options.qr:
        steps.append(
            PlanStep(
                step_id="qr_output",
                description=f"Render terminal QR code via qrencode (-t {preflight.qrencode_type})",
                commands=[f"qrencode -t {preflight.qrencode_type} (stdin pipe; secrets redacted)"],
                dry_run_note=(
                    "qrencode" if (ctx.dry_run and not preflight.env.qrencode_installed) else None
                ),
            )
        )

    rendered_configs: dict[str, str] = {
        str(ctx.config_path): render_server_config(server_copy, redact_secrets=True),
        f"client:{preflight.peer_name}": render_client_config(client_preview, redact_secrets=True),
    }

    dns_summary = "none" if preflight.resolved_dns is None else ", ".join(preflight.resolved_dns)
    summary_lines = [
        f"Peer: {preflight.peer_name}",
        f"Allocated IPs: {', '.join(preflight.allocated_ips)}",
        f"Tunnel mode: {preflight.resolved_tunnel_mode.value} "
        f"(AllowedIPs: {', '.join(preflight.resolved_allowed_ips)})",
        f"DNS: {dns_summary}, PSK: {'yes' if preflight.effective_use_psk else 'no'}, "
        f"Keepalive: {preflight.effective_keepalive}s",
        f"Store on server: {'yes' if preflight.effective_store_client_key else 'no'}"
        + (f", External output: {preflight.output_target}" if preflight.output_target else ""),
        f"Server PublicKey: {server_pub}",
    ]

    execution_plan = ExecutionPlan(
        action=f"peer add {preflight.peer_name}",
        summary_lines=summary_lines,
        steps=steps,
        rendered_configs=rendered_configs,
        warnings=list(preflight.env.warnings),
        dry_run_requirements=dry_reqs,
    )

    return PeerAddPlan(
        options=options,
        preflight=preflight,
        execution_plan=execution_plan,
        server_config_preview=server_copy,
        client_config_preview=client_preview,
        server_public_key=server_pub,
    )


def verify_peer_add(ctx: ExecutionContext, result: PeerAddResult) -> PeerAddResult:
    """Verify peer registration, 0600 file permissions, and active interface state."""
    _verify_dir_mode(ctx.config_dir, 0o700)
    _verify_file_mode(ctx.config_path, 0o600)
    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    if not any(p.managed and p.name == result.peer_name for p in server.peers):
        raise ExecutionError(
            f"Verification failed: peer '{result.peer_name}' not found in {ctx.config_path}."
        )

    if result.client_config_path is not None:
        _verify_dir_mode(ctx.clients_dir, 0o700)
        _verify_file_mode(result.client_config_path, 0o600)
        load_client_config_file(result.client_config_path)

    if result.output_path is not None:
        _verify_file_mode(result.output_path, 0o600)
        load_client_config_file(result.output_path)

    if ctx.is_system_mode and result.syncconf_applied:
        wg_res = ctx.system.runner.run(["wg", "show", ctx.interface_name], check=False)
        if wg_res.returncode != 0:
            raise ExecutionError(
                f"Interface '{ctx.interface_name}' verification failed after wg syncconf "
                f"('wg show' exited with {wg_res.returncode})."
            )

    result.verified = True
    return result


def _snapshot_external_file(
    target: Path,
    snap_dir: Path,
) -> tuple[bool, int | None, Path | None]:
    """Snapshot an existing regular external file inside snap_dir before --force overwrite."""
    existed = _inspect_regular_file_state(target)
    if not existed:
        return (False, None, None)
    st = os.lstat(target)
    orig_mode = stat.S_IMODE(st.st_mode)
    content = read_secure_file(target)
    snap_path = atomic_write_secure_file(
        snap_dir / "external_output.bak",
        content,
        mode=0o600,
        allow_overwrite=True,
        config_dir=snap_dir,
        check_managed_dir=True,
    )
    return (True, orig_mode, snap_path)


def _restore_external_file(
    target: Path,
    existed: bool,
    orig_mode: int | None,
    snap_path: Path | None,
) -> None:
    """Restore an overwritten external file or remove a newly created external file."""
    if not existed:
        _safe_unlink_regular(target)
        return
    if snap_path is None:
        raise ExecutionError(f"Missing backup snapshot for external file {target}")
    content = read_secure_file(snap_path)
    atomic_write_secure_file(
        target,
        content,
        mode=orig_mode if orig_mode is not None else 0o600,
        force=True,
        allow_overwrite=False,
    )


def execute_peer_add(
    ctx: ExecutionContext,
    options: PeerAddOptions,
    preflight: PeerAddPreflight,
    peer_plan: PeerAddPlan,
    *,
    run_verify: bool = True,
) -> PeerAddResult:
    """Execute peer addition transactionally with rollback on sync, verify, or delivery error."""
    if ctx.dry_run:
        return PeerAddResult(
            peer_name=preflight.peer_name,
            peer_config=copy.deepcopy(peer_plan.server_config_preview.peers[-1]),
            client_config=copy.deepcopy(peer_plan.client_config_preview),
            config_path=ctx.config_path,
            client_config_path=(
                ctx.client_config_path(preflight.peer_name)
                if preflight.effective_store_client_key
                else None
            ),
            output_path=preflight.output_target,
            syncconf_applied=False,
            qr_printed=False,
            verified=False,
            dry_run=True,
            checkpoints=[],
        )

    def _body(undo_stack: UndoStack, tx_snapshot_dir: Path) -> PeerAddResult:
        if preflight.env.missing_packages:
            if ctx.output_only or not options.auto_install_deps:
                raise WgEnvironmentError(
                    f"Missing required package(s): {', '.join(preflight.env.missing_packages)}."
                )
            ctx.system.install_packages(preflight.env.missing_packages, stderr=ctx.stderr)
            undo_stack.record_not_touched(
                "install_deps",
                f"Installed packages retained: {', '.join(preflight.env.missing_packages)}",
            )

        server_copy = copy.deepcopy(preflight.server_config)
        server_pub = derive_public_key(ctx.system.runner, server_copy.private_key)
        client_priv = generate_private_key(ctx.system.runner)
        ctx.track_secret(client_priv)
        undo_stack.add_redacted_secret(client_priv)
        client_pub = derive_public_key(ctx.system.runner, client_priv)

        psk: str | None = None
        if preflight.effective_use_psk:
            psk = generate_preshared_key(ctx.system.runner)
            ctx.track_secret(psk)
            undo_stack.add_redacted_secret(psk)

        new_peer = PeerConfig(
            public_key=client_pub,
            name=preflight.peer_name,
            managed=True,
            preshared_key=psk,
            allowed_ips=list(preflight.allocated_ips),
            persistent_keepalive=preflight.effective_keepalive,
        )
        server_copy.peers.append(new_peer)

        dns_arg: Sequence[str] | str | None | object = (
            _CONFIG_UNSET if isinstance(options.dns, _UnsetType) else preflight.resolved_dns
        )
        client_cfg = build_client_config_from_server(
            server_copy,
            new_peer,
            server_pub,
            client_private_key=client_priv,
            tunnel_mode=options.tunnel_mode,
            allowed_ips=options.allowed_ips,
            dns=dns_arg,
            keepalive=preflight.effective_keepalive,
        )
        client_text = render_client_config(client_cfg, redact_secrets=False)
        server_text = render_server_config(server_copy, redact_secrets=False)

        snapshot_config_dir(ctx.config_dir, tx_snapshot_dir, ctx.interface_name)
        ext_existed = False
        ext_mode: int | None = None
        ext_snap: Path | None = None
        if preflight.output_target is not None:
            ext_existed, ext_mode, ext_snap = _snapshot_external_file(
                preflight.output_target,
                tx_snapshot_dir,
            )

        syncconf_applied = False
        output_touched = False

        def _undo_peer_add() -> None:
            restore_config_snapshot(tx_snapshot_dir, ctx.config_dir, ctx.interface_name)
            _restore_wireguard_selinux_context(
                ctx,
                include_config_dir=True,
                include_config_file=True,
                include_clients_dir=True,
                extra_files=[ctx.client_config_path(preflight.peer_name)],
            )
            if preflight.output_target is not None and output_touched:
                _restore_external_file(
                    preflight.output_target,
                    ext_existed,
                    ext_mode,
                    ext_snap,
                )
            if syncconf_applied:
                restored_text = read_secure_file(ctx.config_path)
                _sync_live_interface(ctx, restored_text)

        undo_stack.record(
            "restore_peer_add",
            f"Restore config files and interface state prior to adding '{preflight.peer_name}'",
            _undo_peer_add,
        )

        ensure_secure_dir(ctx.config_dir, mode=0o700)
        save_server_config_file(
            ctx.config_path,
            server_copy,
            config_dir=ctx.config_dir,
            check_managed_dir=True,
            allow_overwrite=True,
        )

        stored_client_path: Path | None = None
        if preflight.effective_store_client_key:
            ensure_secure_dir(ctx.clients_dir, mode=0o700)
            stored_client_path = save_client_config_file(
                ctx.client_config_path(preflight.peer_name),
                client_cfg,
                allow_overwrite=True,
                config_dir=ctx.config_dir,
                check_managed_dir=True,
            )
        elif preflight.orphan_client_config_exists:
            _safe_unlink_regular(ctx.client_config_path(preflight.peer_name))

        written_output_path: Path | None = None
        if preflight.output_target is not None:
            if ext_existed:
                output_touched = True
            written_output_path = save_client_config_file(
                preflight.output_target,
                client_cfg,
                force=options.force,
                allow_overwrite=False,
                config_dir=ctx.config_dir,
                check_managed_dir=False,
            )
            output_touched = True

        _restore_wireguard_selinux_context(
            ctx,
            include_config_dir=True,
            include_config_file=True,
            include_clients_dir=(stored_client_path is not None),
            extra_files=([stored_client_path] if stored_client_path is not None else ()),
        )

        if ctx.is_system_mode and preflight.env.interface_active:
            _sync_live_interface(ctx, server_text)
            syncconf_applied = True
        else:
            reason = "--output-only mode" if ctx.output_only else "interface is down"
            ctx.write_stderr(
                f"[WARN] Interface '{ctx.interface_name}' not synchronized ({reason}); "
                f"updated {ctx.config_path} only."
            )
            undo_stack.record_not_touched(
                "wg_syncconf",
                f"Live interface '{ctx.interface_name}' not synchronized ({reason})",
            )

        result = PeerAddResult(
            peer_name=preflight.peer_name,
            peer_config=new_peer,
            client_config=client_cfg,
            config_path=ctx.config_path,
            client_config_path=stored_client_path,
            output_path=written_output_path,
            syncconf_applied=syncconf_applied,
            qr_printed=False,
            verified=False,
            dry_run=False,
            checkpoints=[],
        )

        if run_verify:
            verify_peer_add(ctx, result)

        if options.qr:
            qr_stdout = _run_qrencode_pipe(ctx, client_text, preflight.qrencode_type)
            ctx.write_stderr(
                "[WARN] QR encodes client PrivateKey; clear terminal after scanning."
            )
            ctx.write_stdout(qr_stdout)
            result.qr_printed = True

        if options.print_stdout:
            ctx.write_stdout(client_text)

        if stored_client_path is not None:
            ctx.write_stderr(f"[OK] Saved client configuration: {stored_client_path}")
        if written_output_path is not None:
            ctx.write_stderr(f"[OK] Wrote client configuration: {written_output_path}")

        return result

    add_result, checkpoints = _run_transaction(
        ctx,
        f"peer add {preflight.peer_name}",
        _body,
        config_dir_existed_before=True,
    )
    add_result.checkpoints = checkpoints
    return add_result


def run_peer_add(ctx: ExecutionContext, options: PeerAddOptions) -> PeerAddResult:
    """Run the non-interactive / full peer add pipeline."""
    preflight = preflight_peer_add(ctx, options)
    peer_plan = build_peer_add_plan(ctx, options, preflight)
    if ctx.dry_run:
        write_plan_summary(ctx, peer_plan.execution_plan, stream=ctx.stdout, detailed=True)
        return execute_peer_add(ctx, options, preflight, peer_plan, run_verify=False)
    return execute_peer_add(ctx, options, preflight, peer_plan, run_verify=True)


# ---------------------------------------------------------------------------
# peer remove pipeline
# ---------------------------------------------------------------------------


@dataclass
class PeerRemoveOptions:
    """Options controlling managed peer removal."""

    name: str
    yes: bool = False


@dataclass
class PeerRemovePreflight:
    """Preflight snapshot and target peer resolution for peer remove."""

    env: PreflightResult
    peer_name: str
    server_config: ServerConfig
    target_peer: PeerConfig
    client_config_path: Path
    client_config_exists: bool
    dry_run_requirements: list[str] = field(default_factory=list)


@dataclass
class PeerRemovePlan:
    """Resolved plan and masked preview for peer remove."""

    options: PeerRemoveOptions
    preflight: PeerRemovePreflight
    execution_plan: ExecutionPlan
    updated_server_config: ServerConfig


@dataclass
class PeerRemoveResult:
    """Result returned after peer removal and verification."""

    peer_name: str
    config_path: Path
    removed_client_config_path: Path | None = None
    syncconf_applied: bool = False
    verified: bool = False
    dry_run: bool = False
    checkpoints: list[UndoCheckpoint] = field(default_factory=list)


def preflight_peer_remove(ctx: ExecutionContext, options: PeerRemoveOptions) -> PeerRemovePreflight:
    """Validate peer name, --non-interactive --yes rule, and managed peer registration."""
    if not isinstance(options, PeerRemoveOptions):
        raise ValidationError("Invalid PeerRemoveOptions object.")
    ctx.emit_implicit_output_only_notice()

    peer_name = validate_peer_name(options.name)
    if not isinstance(options.yes, bool):
        raise ValidationError("Invalid yes flag: expected boolean.")
    if ctx.non_interactive and not options.yes:
        raise ValidationError("Non-interactive 'peer remove' requires --yes.")

    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    ctx.track_secret(server.private_key)
    for existing in server.peers:
        ctx.track_secret(existing.preshared_key)

    target_peer: PeerConfig | None = None
    for peer in server.peers:
        if peer.managed and peer.name == peer_name:
            target_peer = peer
            break

    if target_peer is None:
        raise ConflictError(
            f"Managed peer '{peer_name}' was not found in '{ctx.config_path}'."
        )

    client_path = ctx.client_config_path(peer_name)
    client_exists = _inspect_regular_file_state(client_path)

    wg_installed = ctx.system.command_exists("wg")
    interface_active = False
    dry_run_reqs: list[str] = []

    if ctx.is_system_mode:
        if not ctx.dry_run:
            ctx.system.require_root()
        else:
            if not ctx.system.is_root():
                dry_run_reqs.append("root privileges (sudo)")
        interface_active = ctx.system.is_interface_up(ctx.interface_name)
        if interface_active and not wg_installed:
            if ctx.dry_run:
                dry_run_reqs.append("wireguard-tools (wg)")
            else:
                raise WgEnvironmentError(
                    "Missing required command 'wg' to synchronize active interface."
                )

    env = PreflightResult(
        is_root=ctx.system.is_root(),
        wg_installed=wg_installed,
        config_exists=True,
        interface_active=interface_active,
        output_only=ctx.output_only,
        implicit_output_only=ctx.implicit_output_only,
        dry_run=ctx.dry_run,
    )

    return PeerRemovePreflight(
        env=env,
        peer_name=peer_name,
        server_config=server,
        target_peer=target_peer,
        client_config_path=client_path,
        client_config_exists=client_exists,
        dry_run_requirements=dry_run_reqs,
    )


def build_peer_remove_plan(
    ctx: ExecutionContext,
    options: PeerRemoveOptions,
    preflight: PeerRemovePreflight,
) -> PeerRemovePlan:
    """Build masked ExecutionPlan for removing a managed peer."""
    updated_server = copy.deepcopy(preflight.server_config)
    updated_server.peers = [
        p
        for p in updated_server.peers
        if not (p.managed and p.name == preflight.peer_name)
    ]

    steps: list[PlanStep] = [
        PlanStep(
            step_id="remove_peer_block",
            description=f"Remove managed peer '{preflight.peer_name}' from {ctx.config_path}",
            file_changes=[f"Update {ctx.config_path} (0600)"],
        )
    ]

    if preflight.client_config_exists:
        steps.append(
            PlanStep(
                step_id="remove_client_file",
                description=f"Delete stored client config {preflight.client_config_path}",
                file_changes=[f"Remove {preflight.client_config_path}"],
            )
        )
    else:
        steps.append(
            PlanStep(
                step_id="remove_client_file",
                description=f"No stored client config at {preflight.client_config_path}; skipping",
                skipped=True,
            )
        )

    if ctx.is_system_mode and preflight.env.interface_active:
        steps.append(
            PlanStep(
                step_id="wg_syncconf",
                description=f"Synchronize running interface '{ctx.interface_name}' via wg syncconf",
                commands=[
                    f"wg syncconf {ctx.interface_name} "
                    f"{ctx.config_dir}/.{ctx.interface_name}.syncconf.<rand>.tmp"
                ],
                dry_run_note=(
                    "wireguard-tools (wg)"
                    if (ctx.dry_run and not preflight.env.wg_installed)
                    else None
                ),
            )
        )
    else:
        reason = "--output-only mode" if ctx.output_only else "interface is inactive"
        steps.append(
            PlanStep(
                step_id="wg_syncconf",
                description=f"Skip wg syncconf ({reason})",
                skipped=True,
            )
        )

    execution_plan = ExecutionPlan(
        action=f"peer remove {preflight.peer_name}",
        summary_lines=[
            f"Remove peer: {preflight.peer_name}",
            f"Target server config: {ctx.config_path}",
            f"Stored client config present: {'yes' if preflight.client_config_exists else 'no'}",
            f"Live sync (wg syncconf): {'yes' if (ctx.is_system_mode and preflight.env.interface_active) else 'no'}",
        ],
        steps=steps,
        rendered_configs={
            str(ctx.config_path): render_server_config(updated_server, redact_secrets=True)
        },
        warnings=list(preflight.env.warnings),
        dry_run_requirements=list(preflight.dry_run_requirements),
    )

    return PeerRemovePlan(
        options=options,
        preflight=preflight,
        execution_plan=execution_plan,
        updated_server_config=updated_server,
    )


def verify_peer_remove(ctx: ExecutionContext, result: PeerRemoveResult) -> PeerRemoveResult:
    """Verify peer removal from <iface>.conf, client file removal, and active interface."""
    _verify_dir_mode(ctx.config_dir, 0o700)
    _verify_file_mode(ctx.config_path, 0o600)
    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    if any(p.managed and p.name == result.peer_name for p in server.peers):
        raise ExecutionError(
            f"Verification failed: peer '{result.peer_name}' still present in {ctx.config_path}."
        )

    client_path = ctx.client_config_path(result.peer_name)
    try:
        os.lstat(client_path)
    except FileNotFoundError:
        pass
    else:
        raise ExecutionError(
            f"Verification failed: client config '{client_path}' still exists."
        )

    if ctx.is_system_mode and result.syncconf_applied:
        wg_res = ctx.system.runner.run(["wg", "show", ctx.interface_name], check=False)
        if wg_res.returncode != 0:
            raise ExecutionError(
                f"Interface '{ctx.interface_name}' verification failed after wg syncconf "
                f"('wg show' exited with {wg_res.returncode})."
            )

    result.verified = True
    return result


def execute_peer_remove(
    ctx: ExecutionContext,
    options: PeerRemoveOptions,
    preflight: PeerRemovePreflight,
    remove_plan: PeerRemovePlan,
    *,
    run_verify: bool = True,
) -> PeerRemoveResult:
    """Execute managed peer removal transactionally with rollback support."""
    del options
    if ctx.dry_run:
        return PeerRemoveResult(
            peer_name=preflight.peer_name,
            config_path=ctx.config_path,
            removed_client_config_path=(
                preflight.client_config_path if preflight.client_config_exists else None
            ),
            syncconf_applied=False,
            verified=False,
            dry_run=True,
            checkpoints=[],
        )

    def _body(undo_stack: UndoStack, tx_snapshot_dir: Path) -> PeerRemoveResult:
        updated_server = copy.deepcopy(remove_plan.updated_server_config)
        updated_text = render_server_config(updated_server, redact_secrets=False)

        snapshot_config_dir(ctx.config_dir, tx_snapshot_dir, ctx.interface_name)
        syncconf_applied = False

        def _undo_peer_remove() -> None:
            restore_config_snapshot(tx_snapshot_dir, ctx.config_dir, ctx.interface_name)
            _restore_wireguard_selinux_context(
                ctx,
                include_config_dir=True,
                include_config_file=True,
                include_clients_dir=True,
                extra_files=[preflight.client_config_path],
            )
            if syncconf_applied:
                restored_text = read_secure_file(ctx.config_path)
                _sync_live_interface(ctx, restored_text)

        undo_stack.record(
            "restore_peer_remove",
            f"Restore peer '{preflight.peer_name}' and interface state from snapshot",
            _undo_peer_remove,
        )

        save_server_config_file(
            ctx.config_path,
            updated_server,
            config_dir=ctx.config_dir,
            check_managed_dir=True,
            allow_overwrite=True,
        )

        removed_client_path: Path | None = None
        if preflight.client_config_exists:
            if _safe_unlink_regular(preflight.client_config_path):
                removed_client_path = preflight.client_config_path

        _restore_wireguard_selinux_context(
            ctx,
            include_config_dir=True,
            include_config_file=True,
            include_clients_dir=False,
        )

        if ctx.is_system_mode and preflight.env.interface_active:
            _sync_live_interface(ctx, updated_text)
            syncconf_applied = True
        else:
            reason = "--output-only mode" if ctx.output_only else "interface is down"
            ctx.write_stderr(
                f"[WARN] Interface '{ctx.interface_name}' not synchronized ({reason}); "
                f"updated {ctx.config_path} only."
            )
            undo_stack.record_not_touched(
                "wg_syncconf",
                f"Live interface '{ctx.interface_name}' not synchronized ({reason})",
            )

        result = PeerRemoveResult(
            peer_name=preflight.peer_name,
            config_path=ctx.config_path,
            removed_client_config_path=removed_client_path,
            syncconf_applied=syncconf_applied,
            verified=False,
            dry_run=False,
            checkpoints=[],
        )

        if run_verify:
            verify_peer_remove(ctx, result)

        ctx.write_stderr(f"[OK] Removed peer '{preflight.peer_name}' from {ctx.config_path}")
        return result

    remove_result, checkpoints = _run_transaction(
        ctx,
        f"peer remove {preflight.peer_name}",
        _body,
        config_dir_existed_before=True,
    )
    remove_result.checkpoints = checkpoints
    return remove_result


def run_peer_remove(ctx: ExecutionContext, options: PeerRemoveOptions) -> PeerRemoveResult:
    """Run the non-interactive / full peer remove pipeline."""
    preflight = preflight_peer_remove(ctx, options)
    remove_plan = build_peer_remove_plan(ctx, options, preflight)
    if ctx.dry_run:
        write_plan_summary(ctx, remove_plan.execution_plan, stream=ctx.stdout, detailed=True)
        return execute_peer_remove(ctx, options, preflight, remove_plan, run_verify=False)
    return execute_peer_remove(ctx, options, preflight, remove_plan, run_verify=True)


# ---------------------------------------------------------------------------
# peer list / show / qr
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PeerListRow:
    """Single row in the peer list ASCII table."""

    name: str
    ip: str
    managed: bool
    key_stored: bool


@dataclass
class PeerListResult:
    """Structured result of peer list inspection."""

    rows: list[PeerListRow] = field(default_factory=list)
    unmanaged_count: int = 0
    orphan_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    rendered_table: str = ""


def format_peer_list_table(rows: Sequence[PeerListRow]) -> str:
    """Render pure 7-bit ASCII table with columns NAME | IP | MANAGED | KEY_STORED."""
    headers = ("NAME", "IP", "MANAGED", "KEY_STORED")
    str_rows = [
        (
            _to_ascii_7bit(row.name, single_line=True),
            _to_ascii_7bit(row.ip, single_line=True),
            "yes" if row.managed else "no",
            "yes" if row.key_stored else "no",
        )
        for row in rows
    ]

    widths = [len(h) for h in headers]
    for r in str_rows:
        for idx, val in enumerate(r):
            widths[idx] = max(widths[idx], len(val))

    def _fmt(cols: tuple[str, str, str, str]) -> str:
        return " | ".join(cols[i].ljust(widths[i]) for i in range(4))

    lines = [
        _fmt(headers),
        "-+-".join("-" * w for w in widths),
    ]
    for r in str_rows:
        lines.append(_fmt(r))
    return "\n".join(lines) + "\n"


def run_peer_list(ctx: ExecutionContext) -> PeerListResult:
    """List managed and unmanaged peers to stdout and emit warnings to stderr."""
    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    ctx.track_secret(server.private_key)

    client_conf_names: set[str] = set()
    unsafe_client_entries: list[str] = []
    if ctx.clients_dir.exists() or ctx.clients_dir.is_symlink():
        try:
            lst = os.lstat(ctx.clients_dir)
        except OSError as exc:
            unsafe_client_entries.append(_sanitize_error_message(str(exc)))
        else:
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                unsafe_client_entries.append(str(ctx.clients_dir))
            else:
                with os.scandir(ctx.clients_dir) as entries:
                    for entry in entries:
                        if not entry.name.endswith(".conf"):
                            continue
                        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                            unsafe_client_entries.append(entry.name)
                            continue
                        client_conf_names.add(entry.name)

    rows: list[PeerListRow] = []
    managed_names: set[str] = set()
    unmanaged_count = 0

    for peer in server.peers:
        if peer.managed:
            assert peer.name is not None
            managed_names.add(peer.name)
            has_key = f"{peer.name}.conf" in client_conf_names
            ip_display = ", ".join(peer.allowed_ips) if peer.allowed_ips else "-"
            rows.append(
                PeerListRow(
                    name=peer.name,
                    ip=ip_display,
                    managed=True,
                    key_stored=has_key,
                )
            )
        else:
            unmanaged_count += 1
            raw_tokens = _extract_unmanaged_raw_allowed_ips(peer)
            ips = raw_tokens if raw_tokens is not None else peer.allowed_ips
            ip_display = ", ".join(ips) if ips else "-"
            rows.append(
                PeerListRow(
                    name="(unmanaged)",
                    ip=ip_display,
                    managed=False,
                    key_stored=False,
                )
            )

    orphan_files = sorted(
        fname for fname in client_conf_names if fname[:-5] not in managed_names
    )

    warnings: list[str] = []
    if unmanaged_count > 0:
        warnings.append(
            f"Found {unmanaged_count} unmanaged peer(s) in {ctx.config_path}; "
            "unmanaged peers cannot be edited or removed by wg-setup."
        )
    if orphan_files:
        warnings.append(
            f"Found orphan client config(s) in {ctx.clients_dir} not registered in "
            f"{ctx.config_path}: {', '.join(orphan_files)}"
        )
    if unsafe_client_entries:
        warnings.append(
            f"Ignored unsafe non-regular client config entry/entries: "
            f"{', '.join(sorted(unsafe_client_entries))}"
        )

    for warn in warnings:
        ctx.write_stderr(f"[WARN] {warn}")

    table = format_peer_list_table(rows)
    ctx.write_stdout(table)

    return PeerListResult(
        rows=rows,
        unmanaged_count=unmanaged_count,
        orphan_files=orphan_files,
        warnings=warnings,
        rendered_table=table,
    )


@dataclass
class PeerShowPrepared:
    """Prepared peer configuration ready for masked or confirmed plaintext display."""

    peer_name: str
    key_stored: bool
    masked_text: str
    plaintext_text: str | None = field(default=None, repr=False)


def prepare_peer_show(
    ctx: ExecutionContext,
    name: str,
    *,
    reveal_secrets: bool = False,
) -> PeerShowPrepared:
    """Validate managed peer registration and prepare masked/plaintext client config."""
    peer_name = validate_peer_name(name)
    if not isinstance(reveal_secrets, bool):
        raise ValidationError("Invalid reveal_secrets flag: expected boolean.")

    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    ctx.track_secret(server.private_key)
    for existing in server.peers:
        ctx.track_secret(existing.preshared_key)

    target_peer: PeerConfig | None = None
    for peer in server.peers:
        if peer.managed and peer.name == peer_name:
            target_peer = peer
            break

    if target_peer is None:
        raise ConflictError(
            f"Managed peer '{peer_name}' was not found in '{ctx.config_path}'."
        )

    client_path = ctx.client_config_path(peer_name)
    key_stored = _inspect_regular_file_state(client_path)

    if key_stored:
        raw_text = load_client_config_file(client_path)
        masked = mask_client_config(raw_text)
        return PeerShowPrepared(
            peer_name=peer_name,
            key_stored=True,
            masked_text=masked,
            plaintext_text=raw_text,
        )

    if reveal_secrets:
        raise ConflictError(
            f"Client private key for peer '{peer_name}' is not stored on server."
        )

    wg_installed = ctx.system.command_exists("wg")
    if wg_installed:
        server_pub, _ = _derive_server_pub_for_peer(ctx, server, wg_installed=True)
    elif ctx.dry_run:
        server_pub = DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER
    else:
        raise WgEnvironmentError(
            "Required command 'wg' not found to derive server PublicKey for unstored peer metadata."
        )

    meta_client = build_client_config_from_server(
        server,
        target_peer,
        server_pub,
        client_private_key=None,
    )
    rendered_meta = render_client_config(meta_client, redact_secrets=True)
    return PeerShowPrepared(
        peer_name=peer_name,
        key_stored=False,
        masked_text=rendered_meta,
        plaintext_text=None,
    )


def render_peer_show(
    ctx: ExecutionContext,
    prepared: PeerShowPrepared,
    *,
    reveal_secrets: bool = False,
) -> str:
    """Write prepared peer config (masked by default or in dry-run) to stdout."""
    if not isinstance(prepared, PeerShowPrepared):
        raise ValidationError("Invalid PeerShowPrepared object.")

    if reveal_secrets and not ctx.dry_run:
        if not prepared.key_stored or prepared.plaintext_text is None:
            raise ConflictError(
                f"Client private key for peer '{prepared.peer_name}' is not stored on server."
            )
        output_text = prepared.plaintext_text
    else:
        output_text = prepared.masked_text

    ctx.write_stdout(output_text)
    return output_text


def run_peer_show(
    ctx: ExecutionContext,
    name: str,
    *,
    reveal_secrets: bool = False,
) -> str:
    """Resolve and print peer configuration (masked unless reveal_secrets=True)."""
    prepared = prepare_peer_show(ctx, name, reveal_secrets=reveal_secrets)
    return render_peer_show(ctx, prepared, reveal_secrets=reveal_secrets)


@dataclass
class PeerQrOptions:
    """Options controlling terminal QR rendering for a stored peer."""

    name: str
    qr_format: QrFormat | str = QrFormat.AUTO
    auto_install_deps: bool = False


@dataclass
class PeerQrPrepared:
    """Validated peer QR request and resolved qrencode output format."""

    peer_name: str
    client_config_path: Path
    client_config_text: str = field(repr=False)
    qrencode_type: str
    qrencode_installed: bool
    missing_packages: list[str] = field(default_factory=list)
    dry_run: bool = False
    auto_install_deps: bool = False


@dataclass
class PeerQrResult:
    """Result returned after QR rendering or dry-run preview."""

    peer_name: str
    qrencode_type: str
    qr_output: str = ""
    dry_run: bool = False


def resolve_qrencode_format(
    qr_format: QrFormat | str,
    *,
    stdout: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve 'auto'/'utf8'/'ascii' to qrencode '-t' type ('ansiutf8' or 'ASCII')."""
    try:
        fmt = QrFormat(qr_format)
    except ValueError as exc:
        raise ValidationError("Invalid QR format: expected 'auto', 'utf8', or 'ascii'.") from exc

    if fmt == QrFormat.UTF8:
        return "ansiutf8"
    if fmt == QrFormat.ASCII:
        return "ASCII"

    target_stdout = stdout if stdout is not None else sys.stdout
    raw_enc = getattr(target_stdout, "encoding", None) or ""
    is_utf8 = False
    if isinstance(raw_enc, str) and raw_enc.strip():
        try:
            is_utf8 = codecs.lookup(raw_enc).name == "utf-8"
        except LookupError:
            is_utf8 = "utf-8" in raw_enc.lower() or "utf8" in raw_enc.lower()

    env_map = os.environ if env is None else env
    term = str(env_map.get("TERM", "")).strip().lower()
    if is_utf8 and term != "dumb":
        return "ansiutf8"
    return "ASCII"


def preflight_peer_qr(ctx: ExecutionContext, options: PeerQrOptions) -> PeerQrPrepared:
    """Validate managed peer, stored client config, and qrencode availability."""
    if not isinstance(options, PeerQrOptions):
        raise ValidationError("Invalid PeerQrOptions object.")
    ctx.emit_implicit_output_only_notice()

    peer_name = validate_peer_name(options.name)
    if not isinstance(options.auto_install_deps, bool):
        raise ValidationError("Invalid auto_install_deps: expected boolean.")

    qrencode_type = resolve_qrencode_format(
        options.qr_format,
        stdout=ctx.stdout,
        env=ctx.env,
    )

    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    ctx.track_secret(server.private_key)
    if not any(p.managed and p.name == peer_name for p in server.peers):
        raise ConflictError(
            f"Managed peer '{peer_name}' was not found in '{ctx.config_path}'."
        )

    client_path = ctx.client_config_path(peer_name)
    if not _inspect_regular_file_state(client_path):
        raise ConflictError(
            f"Client configuration for peer '{peer_name}' is not stored on server."
        )

    client_text = load_client_config_file(client_path)
    qrencode_installed = ctx.system.command_exists("qrencode")
    missing_packages = [] if qrencode_installed else ["qrencode"]

    if not ctx.dry_run and missing_packages:
        if ctx.output_only or not options.auto_install_deps:
            raise WgEnvironmentError(
                "Missing required command 'qrencode'. "
                + (
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                    if ctx.output_only
                    else "Install 'qrencode' or pass --auto-install-deps."
                )
            )
        ctx.system.require_root()

    return PeerQrPrepared(
        peer_name=peer_name,
        client_config_path=client_path,
        client_config_text=client_text,
        qrencode_type=qrencode_type,
        qrencode_installed=qrencode_installed,
        missing_packages=missing_packages,
        dry_run=ctx.dry_run,
        auto_install_deps=options.auto_install_deps,
    )


def execute_peer_qr(
    ctx: ExecutionContext,
    prepared: PeerQrPrepared,
    options: PeerQrOptions | None = None,
) -> PeerQrResult:
    """Install qrencode if authorized, pipe client config via stdin, and emit QR to stdout."""
    if not isinstance(prepared, PeerQrPrepared):
        raise ValidationError("Invalid PeerQrPrepared object.")
    if options is not None:
        if not isinstance(options, PeerQrOptions):
            raise ValidationError("Invalid PeerQrOptions object.")
        if not isinstance(options.auto_install_deps, bool):
            raise ValidationError("Invalid auto_install_deps: expected boolean.")
    if not isinstance(prepared.auto_install_deps, bool):
        raise ValidationError("Invalid auto_install_deps: expected boolean.")

    if ctx.dry_run:
        lines = [
            f"[DRY-RUN] Action: peer qr {prepared.peer_name}",
            f"[DRY-RUN] Command: qrencode -t {prepared.qrencode_type} (stdin pipe; secrets redacted)",
        ]
        if not prepared.qrencode_installed:
            lines.append("[DRY-RUN: requires qrencode]")
        lines.append("--- Masked Client Configuration ---")
        lines.append(mask_client_config(prepared.client_config_text).rstrip("\n"))
        preview = "\n".join(lines) + "\n"
        ctx.write_stdout(preview)
        return PeerQrResult(
            peer_name=prepared.peer_name,
            qrencode_type=prepared.qrencode_type,
            qr_output="",
            dry_run=True,
        )

    if prepared.missing_packages:
        if ctx.output_only:
            raise WgEnvironmentError(
                "Missing required command 'qrencode'. "
                "Package installation is disabled in --output-only / non-system --config-dir mode."
            )
        allow_install = (
            options.auto_install_deps if options is not None else prepared.auto_install_deps
        )
        if not allow_install:
            raise WgEnvironmentError(
                "Required command 'qrencode' is not installed. "
                "Install 'qrencode' or pass --auto-install-deps."
            )
        ctx.system.require_root()
        ctx.system.install_packages(prepared.missing_packages, stderr=ctx.stderr)

    qr_output = _run_qrencode_pipe(ctx, prepared.client_config_text, prepared.qrencode_type)
    ctx.write_stderr("[WARN] QR encodes client PrivateKey; clear terminal after scanning.")
    ctx.write_stdout(qr_output)

    return PeerQrResult(
        peer_name=prepared.peer_name,
        qrencode_type=prepared.qrencode_type,
        qr_output=qr_output,
        dry_run=False,
    )


def run_peer_qr(ctx: ExecutionContext, options: PeerQrOptions) -> PeerQrResult:
    """Run the complete peer qr pipeline."""
    prepared = preflight_peer_qr(ctx, options)
    return execute_peer_qr(ctx, prepared, options)
