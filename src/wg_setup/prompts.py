"""Pure 7-bit ASCII English interactive prompts and standalone management menu."""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
import sys
from typing import TextIO, TypeVar

from .config import load_server_config_file
from .crypto import _validate_output_target_with_state
from .firewall import FirewallState, detect_firewall_state
from .models import (
    ConflictError,
    DEFAULT_FULL_DNS,
    DEFAULT_IPV4_SUBNET,
    DEFAULT_IPV6_SUBNET,
    DEFAULT_KEEPALIVE,
    DEFAULT_PORT,
    ExecutionError,
    ExecutionPlan,
    ExitCode,
    FirewallBackend,
    PeerConfig,
    QrFormat,
    SSHDetectionResult,
    ServerConfig,
    TunnelMode,
    ValidationError,
    WgEnvironmentError,
    validate_allowed_ips_csv,
    validate_dns_csv,
    validate_endpoint,
    validate_ipv4_subnet,
    validate_ipv6_subnet,
    validate_keepalive,
    validate_peer_name,
    validate_port,
    validate_ssh_ports,
)
from .network import (
    allocate_peer_ips,
    check_subnet_route_conflict,
    detect_default_interface,
    detect_public_ip,
    detect_ssh_ports,
    merge_ssh_ports,
)
from .service import (
    ExecutionContext,
    InitOptions,
    InitResult,
    PeerAddOptions,
    PeerAddResult,
    PeerQrOptions,
    PeerQrResult,
    PeerRemoveOptions,
    PeerRemoveResult,
    StatusSummary,
    UNSET,
    WgInterruptedError,
    WgRollbackFailedError,
    WgRollbackSucceededError,
    _UnsetType,
    _inspect_regular_file_state,
    _normalize_allowed_ips_arg,
    _normalize_dns_arg,
    _normalize_ssh_port_args,
    _redact_inline_and_tracked,
    _sanitize_error_message,
    _to_ascii_7bit,
    build_init_plan,
    build_peer_add_plan,
    build_peer_remove_plan,
    execute_init,
    execute_peer_add,
    execute_peer_qr,
    execute_peer_remove,
    format_execution_plan,
    get_status_summary,
    preflight_init,
    preflight_peer_add,
    preflight_peer_qr,
    preflight_peer_remove,
    prepare_peer_show,
    render_peer_show,
    resolve_qrencode_format,
    run_peer_list,
    run_peer_show,
    write_plan_summary,
)
from .system import get_os_family

_T = TypeVar("_T")

__all__ = [
    "PromptIO",
    "InitOverrides",
    "PeerAddOverrides",
    "format_status_banner",
    "confirm_yes_no",
    "confirm_plan",
    "confirm_non_tty_qr_output",
    "select_menu_option",
    "run_interactive_menu",
    "run_interactive_init",
    "run_interactive_peer_add",
    "run_interactive_peer_remove",
    "run_interactive_peer_show",
    "run_interactive_peer_qr",
]


@dataclass
class PromptIO:
    """Injectable stream and TTY abstraction for interactive prompts (stderr-only UI)."""

    stdin: TextIO = field(default_factory=lambda: sys.stdin)
    stdout: TextIO = field(default_factory=lambda: sys.stdout)
    stderr: TextIO = field(default_factory=lambda: sys.stderr)
    stdin_is_tty: bool | None = None
    stdout_is_tty: bool | None = None
    eof_seen: bool = False
    tracked_secrets: Collection[str] | Callable[[], Collection[str]] | None = None

    @classmethod
    def from_context(
        cls,
        ctx: ExecutionContext,
        *,
        stdin: TextIO | None = None,
        stdin_is_tty: bool | None = None,
        stdout_is_tty: bool | None = None,
    ) -> PromptIO:
        """Create a PromptIO bound to ctx.stdout and ctx.stderr."""
        return cls(
            stdin=stdin if stdin is not None else sys.stdin,
            stdout=ctx.stdout,
            stderr=ctx.stderr,
            stdin_is_tty=stdin_is_tty,
            stdout_is_tty=stdout_is_tty,
            tracked_secrets=lambda: ctx._tracked_secrets,
        )

    def _resolve_tracked_secrets(self) -> tuple[str, ...]:
        """Resolve static or dynamically tracked secrets into a tuple."""
        if self.tracked_secrets is None:
            return ()
        raw = self.tracked_secrets() if callable(self.tracked_secrets) else self.tracked_secrets
        return tuple(raw)

    @staticmethod
    def _probe_tty(stream: object) -> bool:
        isatty = getattr(stream, "isatty", None)
        if callable(isatty):
            try:
                return bool(isatty())
            except OSError:
                return False
        return False

    def is_stdin_tty(self) -> bool:
        """Return True if stdin is a TTY (respecting explicit override)."""
        if self.stdin_is_tty is not None:
            return bool(self.stdin_is_tty)
        return self._probe_tty(self.stdin)

    def is_stdout_tty(self) -> bool:
        """Return True if stdout is a TTY (respecting explicit override)."""
        if self.stdout_is_tty is not None:
            return bool(self.stdout_is_tty)
        return self._probe_tty(self.stdout)

    def write_err(self, text: str, *, newline: bool = True) -> None:
        """Mask secrets and emit pure 7-bit ASCII text to stderr only."""
        masked = _redact_inline_and_tracked(
            str(text),
            extra_secrets=self._resolve_tracked_secrets(),
        )
        safe = _to_ascii_7bit(masked, single_line=False)
        self.stderr.write(safe)
        if newline and not safe.endswith("\n"):
            self.stderr.write("\n")
        self.stderr.flush()

    def read_line(self, prompt: str = "") -> str | None:
        """Display prompt on stderr and read one line from stdin (None on EOF)."""
        self.eof_seen = False
        if prompt:
            self.write_err(prompt, newline=False)
        try:
            line = self.stdin.readline()
        except EOFError:
            self.eof_seen = True
            self.write_err("")
            return None
        if line == "":
            self.eof_seen = True
            self.write_err("")
            return None
        return line.rstrip("\r\n")


@dataclass
class InitOverrides:
    """Partial CLI overrides for interactive init (UNSET fields trigger prompts)."""

    endpoint: str | None | _UnsetType = UNSET
    port: int | str | _UnsetType = UNSET
    subnet: str | _UnsetType = UNSET
    enable_ipv6: bool | _UnsetType = UNSET
    ipv6_subnet: str | _UnsetType = UNSET
    tunnel_mode: TunnelMode | str | _UnsetType = UNSET
    allowed_ips: Sequence[str] | str | None | _UnsetType = UNSET
    dns: Sequence[str] | str | None | _UnsetType = UNSET
    use_psk: bool | _UnsetType = UNSET
    keepalive: int | str | _UnsetType = UNSET
    store_client_key: bool | _UnsetType = UNSET
    ssh_ports: Sequence[str] | Sequence[int] | _UnsetType = UNSET
    enable_firewall: bool | _UnsetType = UNSET
    auto_install_deps: bool | _UnsetType = UNSET
    force: bool | _UnsetType = UNSET


@dataclass
class PeerAddOverrides:
    """Partial CLI overrides for interactive peer add (UNSET fields trigger prompts)."""

    name: str | _UnsetType = UNSET
    tunnel_mode: TunnelMode | str | None | _UnsetType = UNSET
    allowed_ips: Sequence[str] | str | None | _UnsetType = UNSET
    dns: Sequence[str] | str | None | _UnsetType = UNSET
    keepalive: int | str | None | _UnsetType = UNSET
    use_psk: bool | None | _UnsetType = UNSET
    store_client_key: bool | None | _UnsetType = UNSET
    output_path: str | Path | None | _UnsetType = UNSET
    qr: bool | _UnsetType = UNSET
    qr_format: QrFormat | str | _UnsetType = UNSET
    auto_install_deps: bool | _UnsetType = UNSET
    force: bool | _UnsetType = UNSET
    print_stdout: bool | _UnsetType = UNSET


def _is_non_tty_qr_validation_error(exc: BaseException) -> bool:
    """Return True if exc is the non-TTY QR confirmation ValidationError."""
    if not isinstance(exc, ValidationError):
        return False
    return bool(getattr(exc, "_non_tty_qr_error", False))


def _resolve_io(ctx: ExecutionContext, io: PromptIO | None) -> PromptIO:
    """Return explicit PromptIO or construct one bound to ctx."""
    return io if io is not None else PromptIO.from_context(ctx)


def _ensure_interactive_context(ctx: ExecutionContext) -> None:
    """Guard interactive entrypoints against --non-interactive."""
    if ctx.non_interactive:
        raise ValidationError(
            "Interactive prompts cannot be used when --non-interactive is enabled."
        )


def _cancel_or_raise(io: PromptIO, message: str, *, from_menu: bool) -> None:
    """Emit [INFO] cancellation notice in menu mode, or raise ConflictError in direct mode."""
    safe = _sanitize_error_message(message, extra_secrets=io._resolve_tracked_secrets())
    if from_menu:
        io.write_err(f"[INFO] {safe}")
        return None
    raise ConflictError(safe)


def _validate_bool_flag(value: object, field_name: str) -> bool:
    """Validate that value is strictly a boolean."""
    if not isinstance(value, bool):
        raise ValidationError(f"Invalid {field_name}: expected boolean.")
    return value


def _package_manager_name(ctx: ExecutionContext, *, os_id: str | None = None) -> str:
    """Return host package manager name ('dnf' or 'apt-get') for dependency prompts."""
    resolved_id = os_id if os_id is not None else ctx.system.detect_os()[0]
    return "dnf" if get_os_family(resolved_id) == "rhel" else "apt-get"


def format_status_banner(
    summary: StatusSummary,
    *,
    tracked_secrets: Sequence[str] = (),
) -> str:
    """Render strictly 4 pure 7-bit ASCII lines summarizing host and server status."""
    os_name = _to_ascii_7bit(
        " ".join(part for part in (summary.os_id, summary.os_version) if part),
        single_line=True,
    )
    if not os_name:
        os_name = "unknown"
    os_support = "supported" if summary.os_supported else "unsupported"
    mode_parts = ["output-only" if summary.output_only else "system"]
    if summary.dry_run:
        mode_parts.append("dry-run")
    line1_raw = f"OS        : {os_name} ({os_support}) | Mode: {', '.join(mode_parts)}"
    line1 = _to_ascii_7bit(
        _redact_inline_and_tracked(line1_raw, extra_secrets=tracked_secrets),
        single_line=False,
    ).replace("\n", " ")

    iface = _to_ascii_7bit(summary.interface_name, single_line=True)
    cfg_dir = _to_ascii_7bit(str(summary.config_dir), single_line=True)
    cfg_state = "configured" if summary.config_exists else "not initialized"
    if summary.output_only:
        runtime_state = "skipped (output-only)"
    else:
        up_state = "up" if summary.interface_active else "down"
        svc_state = "enabled" if summary.systemd_unit_enabled else "disabled"
        runtime_state = f"{up_state}, systemd: {svc_state}"
    line2_raw = f"Interface : {iface} ({cfg_state}, {runtime_state}) | Dir: {cfg_dir}"
    line2 = _to_ascii_7bit(
        _redact_inline_and_tracked(line2_raw, extra_secrets=tracked_secrets),
        single_line=False,
    ).replace("\n", " ")

    if summary.output_only:
        fw_text = "skipped (output-only)"
        ssh_text = "skipped (output-only)"
    else:
        fw_text = _to_ascii_7bit(summary.firewall_backend.value, single_line=True)
        ssh_text = (
            ", ".join(str(p) for p in summary.ssh_ports)
            if summary.ssh_ports
            else "none detected"
        )
    line3_raw = f"Firewall  : {fw_text} | SSH ports: {ssh_text}"
    line3 = _to_ascii_7bit(
        _redact_inline_and_tracked(line3_raw, extra_secrets=tracked_secrets),
        single_line=False,
    ).replace("\n", " ")

    if summary.config_error is not None:
        safe_err = _sanitize_error_message(
            summary.config_error,
            extra_secrets=tracked_secrets,
        )
        line4_raw = f"Peers     : unavailable ({safe_err})"
    else:
        line4_raw = f"Peers     : {summary.managed_peers} managed, {summary.unmanaged_peers} unmanaged"
    line4 = _to_ascii_7bit(
        _redact_inline_and_tracked(line4_raw, extra_secrets=tracked_secrets),
        single_line=False,
    ).replace("\n", " ")

    return "\n".join((line1, line2, line3, line4))


def _write_banner_box(io: PromptIO, summary: StatusSummary, *, title: str) -> None:
    """Write a +---+ framed 7-bit ASCII header, 4-line status banner, and warnings to stderr."""
    tracked = io._resolve_tracked_secrets()
    safe_title = _to_ascii_7bit(title, single_line=True)
    inner_width = max(60, len(safe_title))
    bar = "+" + "-" * (inner_width + 2) + "+"
    io.write_err(bar)
    io.write_err(f"| {safe_title.ljust(inner_width)} |")
    io.write_err(bar)
    io.write_err(format_status_banner(summary, tracked_secrets=tracked))
    io.write_err(bar)
    for warn in summary.warnings:
        io.write_err(f"[WARN] {_sanitize_error_message(warn, extra_secrets=tracked)}")


def confirm_yes_no(
    io: PromptIO,
    prompt: str,
    *,
    default: bool | None = False,
) -> bool:
    """Prompt for yes/no confirmation on stderr; returns False on EOF."""
    while True:
        raw = io.read_line(prompt)
        if raw is None:
            return False
        choice = raw.strip().lower()
        if choice == "":
            if default is not None:
                return default
            io.write_err("[WARN] Invalid input. Enter 'y' or 'n'.")
            continue
        if choice in ("y", "yes"):
            return True
        if choice in ("n", "no"):
            return False
        io.write_err("[WARN] Invalid input. Enter 'y' or 'n'.")


def confirm_plan(io: PromptIO, plan: ExecutionPlan) -> bool:
    """Display summary plan on stderr and run [y] apply / [d] detailed preview / [N] cancel loop."""
    io.write_err(format_execution_plan(plan, detailed=False))
    while True:
        raw = io.read_line("Apply this plan? [y] apply / [d] detailed preview / [N] cancel: ")
        if raw is None:
            return False
        choice = raw.strip().lower()
        if choice in ("", "n", "no"):
            return False
        if choice in ("y", "yes"):
            return True
        if choice in ("d", "detail", "detailed"):
            io.write_err(format_execution_plan(plan, detailed=True))
            continue
        io.write_err("[WARN] Invalid input. Enter 'y', 'd', or 'n'.")


def confirm_non_tty_qr_output(
    io: PromptIO,
    *,
    non_interactive: bool = False,
) -> bool:
    """Guard non-TTY stdout QR emission; raises ValidationError (Exit 2) if stdin is also non-TTY."""
    if non_interactive or io.is_stdout_tty():
        return True
    if not io.is_stdin_tty():
        err = ValidationError(
            "Cannot confirm non-TTY stdout QR output when stdin is not a TTY; pass --non-interactive."
        )
        setattr(err, "_non_tty_qr_error", True)
        raise err
    return confirm_yes_no(
        io,
        "[WARN] stdout is not a TTY; QR encodes client PrivateKey. Proceed? [y/N]: ",
        default=False,
    )


def select_menu_option(
    io: PromptIO,
    title: str,
    options: Sequence[tuple[str, str]],
    *,
    prompt: str = "Select option: ",
    default_key: str | None = None,
) -> str | None:
    """Render numbered/keyed options to stderr and return selected canonical key or None on EOF."""
    if not options:
        raise ValidationError("Menu options must not be empty.")
    if title:
        io.write_err(title)
    for key, label in options:
        io.write_err(f"  [{key}] {label}")

    valid_keys = ", ".join(key for key, _ in options)
    while True:
        raw = io.read_line(prompt)
        if raw is None:
            return None
        choice = raw.strip()
        if choice == "" and default_key is not None:
            for key, _ in options:
                if key.lower() == default_key.lower():
                    return key
        for key, _ in options:
            if choice.lower() == key.lower():
                return key
        io.write_err(f"[WARN] Invalid selection. Choose one of: {valid_keys}.")


def _prompt_with_validator(
    io: PromptIO,
    prompt: str,
    validator: Callable[[str], _T],
    *,
    default_input: str | None = None,
) -> tuple[bool, _T | None]:
    """Read input until validator succeeds or EOF occurs; returns (ok, value)."""
    while True:
        raw = io.read_line(prompt)
        if raw is None:
            return (False, None)
        candidate = raw.strip()
        if candidate == "" and default_input is not None:
            candidate = default_input
        try:
            return (True, validator(candidate))
        except (ValidationError, ConflictError) as exc:
            io.write_err(
                f"[WARN] {_sanitize_error_message(str(exc), extra_secrets=io._resolve_tracked_secrets())}"
            )


def _prompt_select_managed_peer(
    io: PromptIO,
    managed_peers: Sequence[PeerConfig],
    *,
    title: str,
    cancel_label: str = "Cancel",
) -> str | None:
    """Prompt user to pick a managed peer from a numbered menu (returns None on cancel/EOF)."""
    options: list[tuple[str, str]] = []
    index_to_name: dict[str, str] = {}
    for idx, peer in enumerate(managed_peers, start=1):
        assert peer.name is not None
        key = str(idx)
        ips = ", ".join(peer.allowed_ips) if peer.allowed_ips else "-"
        options.append((key, f"{peer.name} ({ips})"))
        index_to_name[key] = peer.name
    options.append(("0", cancel_label))

    choice = select_menu_option(
        io,
        title,
        options,
        prompt=f"Select peer [0-{len(managed_peers)}]: ",
    )
    if choice is None or choice == "0":
        return None
    return index_to_name[choice]


def _load_managed_peers(ctx: ExecutionContext) -> tuple[ServerConfig, list[PeerConfig]]:
    """Load server SSOT config, track secrets, and return (server, managed_peers)."""
    server = load_server_config_file(ctx.config_path, interface_name=ctx.interface_name)
    ctx.track_secret(server.private_key)
    for existing in server.peers:
        ctx.track_secret(existing.preshared_key)
    managed = [p for p in server.peers if p.managed and p.name]
    return server, managed


# ---------------------------------------------------------------------------
# Interactive init flow
# ---------------------------------------------------------------------------


def _validate_init_overrides(ov: InitOverrides) -> tuple[bool, bool]:
    """Validate non-UNSET fields of InitOverrides upfront and return (auto_install_deps, force)."""
    if not isinstance(ov, InitOverrides):
        raise ValidationError("Invalid InitOverrides object.")

    if ov.endpoint is not UNSET and ov.endpoint is not None:
        validate_endpoint(ov.endpoint)
    if ov.port is not UNSET:
        validate_port(ov.port, "port")
    if ov.subnet is not UNSET:
        validate_ipv4_subnet(ov.subnet)
    if ov.enable_ipv6 is not UNSET:
        _validate_bool_flag(ov.enable_ipv6, "enable_ipv6")
    if ov.ipv6_subnet is not UNSET:
        validate_ipv6_subnet(ov.ipv6_subnet)
    if ov.tunnel_mode is not UNSET:
        try:
            tm = TunnelMode(ov.tunnel_mode)
        except ValueError as exc:
            raise ValidationError("Invalid tunnel mode: expected 'full' or 'split'.") from exc
        if tm == TunnelMode.FULL and ov.allowed_ips is not UNSET and ov.allowed_ips is not None:
            raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
    if ov.allowed_ips is not UNSET and ov.allowed_ips is not None:
        _normalize_allowed_ips_arg(ov.allowed_ips)
    if ov.dns is not UNSET:
        _normalize_dns_arg(ov.dns)
    if ov.use_psk is not UNSET:
        _validate_bool_flag(ov.use_psk, "use_psk")
    if ov.keepalive is not UNSET:
        validate_keepalive(ov.keepalive)
    if ov.store_client_key is not UNSET:
        _validate_bool_flag(ov.store_client_key, "store_client_key")
    if ov.ssh_ports is not UNSET:
        _normalize_ssh_port_args(ov.ssh_ports)
    if ov.enable_firewall is not UNSET:
        _validate_bool_flag(ov.enable_firewall, "enable_firewall")

    auto_install = (
        False
        if ov.auto_install_deps is UNSET
        else _validate_bool_flag(ov.auto_install_deps, "auto_install_deps")
    )
    force = False if ov.force is UNSET else _validate_bool_flag(ov.force, "force")
    return auto_install, force


def _collect_init_endpoint_and_port(
    io: PromptIO,
    ov: InitOverrides,
    public_ip: str | None,
    *,
    from_menu: bool,
) -> tuple[bool, str, int]:
    """Collect endpoint and UDP listen port for interactive init."""
    if ov.endpoint is not UNSET and ov.endpoint is not None:
        endpoint = validate_endpoint(ov.endpoint)
    else:
        if public_ip is not None:
            ok, val = _prompt_with_validator(
                io,
                f"Server public IP or hostname [{public_ip}]: ",
                validate_endpoint,
                default_input=public_ip,
            )
        else:
            io.write_err("[INFO] Could not auto-detect a public IP address.")
            ok, val = _prompt_with_validator(
                io,
                "Server public IP or hostname (required): ",
                validate_endpoint,
                default_input=None,
            )
        if not ok or val is None:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, "", DEFAULT_PORT)
        endpoint = val

    if ov.port is not UNSET:
        port = validate_port(ov.port, "port")
    else:
        ok, pval = _prompt_with_validator(
            io,
            f"WireGuard UDP listen port [{DEFAULT_PORT}]: ",
            lambda s: validate_port(s, "port"),
            default_input=str(DEFAULT_PORT),
        )
        if not ok or pval is None:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, "", DEFAULT_PORT)
        port = pval

    return (True, endpoint, port)


def _collect_init_subnets(
    ctx: ExecutionContext,
    io: PromptIO,
    ov: InitOverrides,
    *,
    force: bool,
    ipv6_kernel_available: bool,
    from_menu: bool,
) -> tuple[bool, str, bool, str]:
    """Collect IPv4/IPv6 subnets with immediate host route conflict checking."""
    ignore_iface = ctx.interface_name if force else None

    if ov.subnet is not UNSET:
        ipv4_subnet = str(validate_ipv4_subnet(ov.subnet))
        if ctx.is_system_mode:
            check_subnet_route_conflict(
                ctx.system.runner,
                ipv4_subnet,
                None,
                ignore_interface=ignore_iface,
            )
    else:
        def _validate_v4_no_conflict(cand: str) -> str:
            net4 = str(validate_ipv4_subnet(cand))
            if ctx.is_system_mode:
                check_subnet_route_conflict(
                    ctx.system.runner,
                    net4,
                    None,
                    ignore_interface=ignore_iface,
                )
            return net4

        ok, v4_val = _prompt_with_validator(
            io,
            f"VPN IPv4 subnet [{DEFAULT_IPV4_SUBNET}]: ",
            _validate_v4_no_conflict,
            default_input=DEFAULT_IPV4_SUBNET,
        )
        if not ok or v4_val is None:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, DEFAULT_IPV4_SUBNET, False, DEFAULT_IPV6_SUBNET)
        ipv4_subnet = v4_val

    if ov.enable_ipv6 is not UNSET:
        enable_ipv6 = bool(ov.enable_ipv6)
    else:
        enable_ipv6 = confirm_yes_no(io, "Enable IPv6 VPN subnet? [y/N]: ", default=False)
        if io.eof_seen:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, ipv4_subnet, False, DEFAULT_IPV6_SUBNET)

    ipv6_subnet = DEFAULT_IPV6_SUBNET
    if enable_ipv6:
        if not ipv6_kernel_available:
            io.write_err(
                "[WARN] IPv6 appears disabled in the host kernel; IPv6 forwarding may fail."
            )
        if ov.ipv6_subnet is not UNSET:
            ipv6_subnet = str(validate_ipv6_subnet(ov.ipv6_subnet))
            if ctx.is_system_mode:
                check_subnet_route_conflict(
                    ctx.system.runner,
                    ipv4_subnet,
                    ipv6_subnet,
                    ignore_interface=ignore_iface,
                )
        else:
            def _validate_v6_no_conflict(cand: str) -> str:
                net6 = str(validate_ipv6_subnet(cand))
                if ctx.is_system_mode:
                    check_subnet_route_conflict(
                        ctx.system.runner,
                        ipv4_subnet,
                        net6,
                        ignore_interface=ignore_iface,
                    )
                return net6

            ok, v6_val = _prompt_with_validator(
                io,
                f"VPN IPv6 subnet [{DEFAULT_IPV6_SUBNET}]: ",
                _validate_v6_no_conflict,
                default_input=DEFAULT_IPV6_SUBNET,
            )
            if not ok or v6_val is None:
                _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
                return (False, ipv4_subnet, enable_ipv6, DEFAULT_IPV6_SUBNET)
            ipv6_subnet = v6_val

    return (True, ipv4_subnet, enable_ipv6, ipv6_subnet)


def _collect_init_tunnel_and_dns(
    io: PromptIO,
    ov: InitOverrides,
    *,
    ipv4_subnet: str,
    enable_ipv6: bool,
    ipv6_subnet: str,
    from_menu: bool,
) -> tuple[bool, TunnelMode, Sequence[str] | str | None, Sequence[str] | str | None]:
    """Collect tunnel mode, split AllowedIPs, and client DNS policy."""
    if ov.tunnel_mode is not UNSET:
        tunnel_mode = TunnelMode(ov.tunnel_mode)
    else:
        full_label = (
            "Full Tunnel (0.0.0.0/0, ::/0) [default]"
            if enable_ipv6
            else "Full Tunnel (0.0.0.0/0) [default]"
        )
        choice = select_menu_option(
            io,
            "Select client tunneling mode:",
            [
                ("1", full_label),
                ("2", "Split Tunnel (VPN subnet + custom CIDRs)"),
            ],
            prompt="Tunnel mode [1-2] (default 1): ",
            default_key="1",
        )
        if choice is None:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, TunnelMode.FULL, None, [DEFAULT_FULL_DNS])
        tunnel_mode = TunnelMode.FULL if choice == "1" else TunnelMode.SPLIT

    if tunnel_mode == TunnelMode.FULL:
        if ov.allowed_ips is not UNSET and ov.allowed_ips is not None:
            raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
        allowed_ips: Sequence[str] | str | None = None
    elif ov.allowed_ips is not UNSET:
        allowed_ips = ov.allowed_ips
    else:
        base_disp = f"{ipv4_subnet}, {ipv6_subnet}" if enable_ipv6 else ipv4_subnet

        def _parse_optional_allowed(cand: str) -> list[str] | None:
            if cand == "":
                return None
            return validate_allowed_ips_csv(cand)

        ok, aips_val = _prompt_with_validator(
            io,
            f"Additional AllowedIPs CIDRs for split tunnel (Enter for [{base_disp}] only): ",
            _parse_optional_allowed,
            default_input="",
        )
        if not ok:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, tunnel_mode, None, None)
        allowed_ips = aips_val

    if ov.dns is not UNSET:
        dns = ov.dns
    else:
        default_dns = DEFAULT_FULL_DNS if tunnel_mode == TunnelMode.FULL else "none"
        ok, dns_val = _prompt_with_validator(
            io,
            f"Client DNS servers (comma-separated IPs or 'none') [{default_dns}]: ",
            validate_dns_csv,
            default_input=default_dns,
        )
        if not ok:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, tunnel_mode, allowed_ips, None)
        dns = dns_val

    return (True, tunnel_mode, allowed_ips, dns)


def _collect_init_security_preset(
    io: PromptIO,
    ov: InitOverrides,
    *,
    from_menu: bool,
) -> tuple[bool, bool, int, bool]:
    """Collect PSK, Keepalive, and client key storage via 1-line preset or 3-question expansion."""
    all_unset = (
        ov.use_psk is UNSET
        and ov.keepalive is UNSET
        and ov.store_client_key is UNSET
    )
    if all_unset:
        use_defaults = confirm_yes_no(
            io,
            "Use standard security defaults (per-peer PSK, Keepalive 25s, store client keys 0600)? [Y/n]: ",
            default=True,
        )
        if io.eof_seen:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, True, DEFAULT_KEEPALIVE, True)
        if use_defaults:
            return (True, True, DEFAULT_KEEPALIVE, True)

    if ov.use_psk is not UNSET:
        use_psk = bool(ov.use_psk)
    else:
        use_psk = confirm_yes_no(io, "Use per-peer PresharedKey? [Y/n]: ", default=True)
        if io.eof_seen:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, True, DEFAULT_KEEPALIVE, True)

    if ov.keepalive is not UNSET:
        keepalive = validate_keepalive(ov.keepalive)
    else:
        ok, kval = _prompt_with_validator(
            io,
            f"PersistentKeepalive seconds [{DEFAULT_KEEPALIVE}]: ",
            validate_keepalive,
            default_input=str(DEFAULT_KEEPALIVE),
        )
        if not ok or kval is None:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, use_psk, DEFAULT_KEEPALIVE, True)
        keepalive = kval

    if ov.store_client_key is not UNSET:
        store_client_key = bool(ov.store_client_key)
    else:
        store_client_key = confirm_yes_no(
            io,
            "Store client configs (0600) on server? [Y/n]: ",
            default=True,
        )
        if io.eof_seen:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, use_psk, keepalive, True)

    return (True, use_psk, keepalive, store_client_key)


def _collect_init_firewall_and_ssh(
    ctx: ExecutionContext,
    io: PromptIO,
    ov: InitOverrides,
    fw_state: FirewallState | None,
    ssh_detection: SSHDetectionResult,
    *,
    from_menu: bool,
) -> tuple[bool, bool, tuple[str | int, ...]]:
    """Collect firewall enable choice and manual SSH ports when needed (system mode only)."""
    cli_ssh_ports: tuple[str | int, ...] = (
        () if ov.ssh_ports is UNSET else tuple(ov.ssh_ports)
    )
    if ctx.output_only:
        enable_fw = False if ov.enable_firewall is UNSET else bool(ov.enable_firewall)
        return (True, enable_fw, cli_ssh_ports)

    assert fw_state is not None
    if fw_state.active_backend != FirewallBackend.NONE:
        io.write_err(
            f"[INFO] Active firewall detected: {fw_state.active_backend.value}."
        )
        enable_fw = False if ov.enable_firewall is UNSET else bool(ov.enable_firewall)
        modifying_fw = True
    else:
        if ov.enable_firewall is not UNSET:
            enable_fw = bool(ov.enable_firewall)
        else:
            io.write_err("[INFO] No active firewall detected.")
            fw_choice = select_menu_option(
                io,
                "Firewall setup:",
                [
                    ("1", "Leave firewall unchanged [default]"),
                    ("2", "Register SSH+WG rules and enable firewall"),
                ],
                prompt="Select option [1-2] (default 1): ",
                default_key="1",
            )
            if fw_choice is None:
                _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
                return (False, False, cli_ssh_ports)
            enable_fw = fw_choice == "2"
        modifying_fw = enable_fw

    merged_ssh = merge_ssh_ports(ssh_detection, cli_ssh_ports)
    if merged_ssh:
        io.write_err(
            "[INFO] Detected SSH ports to protect: "
            + ", ".join(str(p) for p in merged_ssh)
        )
        return (True, enable_fw, cli_ssh_ports)

    if modifying_fw:
        raw_conn = _to_ascii_7bit(ctx.env.get("SSH_CONNECTION", ""), single_line=True)
        hint = raw_conn if raw_conn else "(not set)"
        io.write_err(
            f"[WARN] No SSH listening ports were detected. SSH_CONNECTION hint: {hint}"
        )

        def _validate_manual_ssh(cand: str) -> list[int]:
            if cand == "":
                raise ValidationError(
                    "At least one SSH port is required to prevent SSH lockout."
                )
            ports = validate_ssh_ports([cand])
            if not ports:
                raise ValidationError("Enter at least one valid SSH port (1-65535).")
            return ports

        ok, manual_ports = _prompt_with_validator(
            io,
            "Enter SSH port(s) to allow before modifying firewall (e.g. 22 or 22,2222): ",
            _validate_manual_ssh,
            default_input=None,
        )
        if not ok or manual_ports is None:
            _cancel_or_raise(io, "Initialization cancelled by user.", from_menu=from_menu)
            return (False, enable_fw, cli_ssh_ports)
        return (True, enable_fw, tuple(str(p) for p in manual_ports))

    io.write_err(
        "[WARN] No SSH listening ports detected; firewall is inactive and will remain unchanged."
    )
    return (True, enable_fw, cli_ssh_ports)


def run_interactive_init(
    ctx: ExecutionContext,
    overrides: InitOverrides | None = None,
    *,
    io: PromptIO | None = None,
    from_menu: bool = False,
    reinit_from_menu: bool = False,
) -> InitResult | None:
    """Run interactive server initialization (and optional chained first peer)."""
    _ensure_interactive_context(ctx)
    io_obj = _resolve_io(ctx, io)
    ov = overrides if overrides is not None else InitOverrides()
    ctx.emit_implicit_output_only_notice()

    auto_install_deps, force_val = _validate_init_overrides(ov)
    if reinit_from_menu and ov.force is UNSET:
        force_val = True

    if ctx.is_system_mode and not ctx.dry_run:
        ctx.system.require_root()
        ctx.system.require_supported_os()
        ctx.system.require_tun_device()

    config_exists = _inspect_regular_file_state(ctx.config_path)
    if config_exists and not reinit_from_menu and force_val is not True:
        io_obj.write_err(f"[WARN] Existing server config found at {ctx.config_path}.")
        choice = select_menu_option(
            io_obj,
            "Choose how to proceed:",
            [
                ("1", "Cancel (recommended; use 'peer add' to add clients)"),
                ("2", "Archive existing config & clients/ to backups/ and re-initialize"),
            ],
            prompt="Select option [1-2] (default 1): ",
            default_key="1",
        )
        if choice is None or choice == "1":
            _cancel_or_raise(
                io_obj,
                f"Initialization cancelled; existing config '{ctx.config_path}' preserved.",
                from_menu=from_menu,
            )
            return None
        io_obj.write_err(
            "[WARN] Existing config and clients/ will be archived to backups/ before replacement."
        )
        force_val = True

    wg_installed = ctx.system.command_exists("wg")
    wg_quick_installed = ctx.system.command_exists("wg-quick")
    missing_wg = not (wg_installed and wg_quick_installed)

    if not ctx.dry_run:
        if ctx.output_only:
            if missing_wg:
                raise WgEnvironmentError(
                    "Missing required command(s) (wg, wg-quick). "
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                )
        elif missing_wg and not auto_install_deps:
            pkg_mgr = _package_manager_name(ctx)
            install_ok = confirm_yes_no(
                io_obj,
                f"Required package 'wireguard-tools' (wg, wg-quick) is missing. Install via {pkg_mgr}? [Y/n]: ",
                default=True,
            )
            if install_ok:
                auto_install_deps = True
            else:
                if from_menu:
                    io_obj.write_err(
                        "[INFO] Initialization cancelled; 'wireguard-tools' is required."
                    )
                    return None
                raise WgEnvironmentError(
                    "Missing required package 'wireguard-tools' (wg, wg-quick)."
                )

    if ctx.is_system_mode:
        ext_nic, nic_warnings = detect_default_interface(ctx.system.runner, fallback_eth0=True)
        for warn in nic_warnings:
            io_obj.write_err(f"[WARN] {warn}")
        public_ip = detect_public_ip(ctx.system.runner, external_nic=ext_nic)
        fw_state: FirewallState | None = detect_firewall_state(ctx.system)
        ssh_detection = detect_ssh_ports(ctx.system.runner, ctx.system.paths, environ=ctx.env)
    else:
        public_ip = None
        fw_state = None
        ssh_detection = SSHDetectionResult()
    ipv6_kernel_available = ctx.system.is_ipv6_kernel_available()

    ok, endpoint, port = _collect_init_endpoint_and_port(
        io_obj, ov, public_ip, from_menu=from_menu
    )
    if not ok:
        return None

    ok, ipv4_subnet, enable_ipv6, ipv6_subnet = _collect_init_subnets(
        ctx,
        io_obj,
        ov,
        force=force_val,
        ipv6_kernel_available=ipv6_kernel_available,
        from_menu=from_menu,
    )
    if not ok:
        return None

    ok, tunnel_mode, allowed_ips, dns = _collect_init_tunnel_and_dns(
        io_obj,
        ov,
        ipv4_subnet=ipv4_subnet,
        enable_ipv6=enable_ipv6,
        ipv6_subnet=ipv6_subnet,
        from_menu=from_menu,
    )
    if not ok:
        return None

    ok, use_psk, keepalive, store_client_key = _collect_init_security_preset(
        io_obj, ov, from_menu=from_menu
    )
    if not ok:
        return None

    ok, enable_firewall, ssh_ports_opt = _collect_init_firewall_and_ssh(
        ctx, io_obj, ov, fw_state, ssh_detection, from_menu=from_menu
    )
    if not ok:
        return None

    options = InitOptions(
        endpoint=endpoint,
        port=port,
        subnet=ipv4_subnet,
        enable_ipv6=enable_ipv6,
        ipv6_subnet=ipv6_subnet,
        tunnel_mode=tunnel_mode,
        allowed_ips=allowed_ips,
        dns=dns,
        use_psk=use_psk,
        keepalive=keepalive,
        store_client_key=store_client_key,
        ssh_ports=ssh_ports_opt,
        enable_firewall=enable_firewall,
        auto_install_deps=auto_install_deps,
        force=force_val,
    )

    preflight = preflight_init(ctx, options)
    init_plan = build_init_plan(ctx, options, preflight)

    if ctx.dry_run:
        write_plan_summary(ctx, init_plan.execution_plan, stream=ctx.stdout, detailed=True)
        return execute_init(ctx, options, preflight, init_plan, run_verify=False)

    if not confirm_plan(io_obj, init_plan.execution_plan):
        _cancel_or_raise(
            io_obj,
            "Initialization cancelled; no changes were made.",
            from_menu=from_menu,
        )
        return None

    init_result = execute_init(ctx, options, preflight, init_plan, run_verify=True)

    add_first = confirm_yes_no(
        io_obj,
        "Server initialized. Add your first peer now? [Y/n]: ",
        default=True,
    )
    if not add_first:
        io_obj.write_err(
            "[INFO] Skipping first peer creation. Run 'wg-setup peer add <name>' anytime."
        )
        return init_result

    try:
        peer_res = run_interactive_peer_add(ctx, io=io_obj, from_menu=True)
    except (WgRollbackFailedError, KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        io_obj.write_err("[INFO] Server initialization remains intact.")
        raise

    if peer_res is None:
        io_obj.write_err("[INFO] First peer setup skipped. Server initialization remains intact.")
    return init_result


# ---------------------------------------------------------------------------
# Interactive peer add flow
# ---------------------------------------------------------------------------


def _validate_peer_add_overrides(
    ctx: ExecutionContext,
    ov: PeerAddOverrides,
) -> tuple[bool, bool, str]:
    """Validate non-UNSET fields of PeerAddOverrides and return (auto_install, force, qr_format)."""
    if not isinstance(ov, PeerAddOverrides):
        raise ValidationError("Invalid PeerAddOverrides object.")

    if ov.name is not UNSET:
        validate_peer_name(ov.name)
    tmode_val: TunnelMode | None = None
    if ov.tunnel_mode is not UNSET and ov.tunnel_mode is not None:
        try:
            tmode_val = TunnelMode(ov.tunnel_mode)
        except ValueError as exc:
            raise ValidationError("Invalid tunnel mode: expected 'full' or 'split'.") from exc
    if ov.allowed_ips is not UNSET and ov.allowed_ips is not None:
        _normalize_allowed_ips_arg(ov.allowed_ips)
        if tmode_val == TunnelMode.FULL:
            raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
    if ov.dns is not UNSET:
        _normalize_dns_arg(ov.dns)
    if ov.keepalive is not UNSET and ov.keepalive is not None:
        validate_keepalive(ov.keepalive)
    if ov.use_psk is not UNSET and ov.use_psk is not None:
        _validate_bool_flag(ov.use_psk, "use_psk")
    if ov.store_client_key is not UNSET and ov.store_client_key is not None:
        _validate_bool_flag(ov.store_client_key, "store_client_key")
    if ov.qr is not UNSET:
        _validate_bool_flag(ov.qr, "qr")
    if ov.print_stdout is not UNSET:
        _validate_bool_flag(ov.print_stdout, "print_stdout")

    qr_fmt = QrFormat.AUTO if ov.qr_format is UNSET else ov.qr_format
    resolve_qrencode_format(qr_fmt, stdout=ctx.stdout, env=ctx.env)

    auto_install = (
        False
        if ov.auto_install_deps is UNSET
        else _validate_bool_flag(ov.auto_install_deps, "auto_install_deps")
    )
    force = False if ov.force is UNSET else _validate_bool_flag(ov.force, "force")

    if ov.output_path is not UNSET and ov.output_path is not None:
        _validate_output_target_with_state(
            ov.output_path,
            config_dir=ctx.config_dir,
            force=force,
        )

    return auto_install, force, str(qr_fmt)


def _collect_peer_name(
    ctx: ExecutionContext,
    io: PromptIO,
    ov: PeerAddOverrides,
    server: ServerConfig,
    *,
    from_menu: bool,
) -> tuple[bool, str]:
    """Validate or interactively prompt a unique peer name."""
    existing_names = {p.name for p in server.peers if p.managed and p.name}
    if ov.name is not UNSET:
        name = validate_peer_name(ov.name)
        if name in existing_names:
            raise ConflictError(f"Peer '{name}' already exists in '{ctx.config_path}'.")
        return (True, name)

    def _validate_unique_name(cand: str) -> str:
        valid = validate_peer_name(cand)
        if valid in existing_names:
            raise ConflictError(f"Peer '{valid}' already exists. Enter a different name.")
        return valid

    ok, val = _prompt_with_validator(
        io,
        "Peer name (1-32 chars, letters/digits/_/-): ",
        _validate_unique_name,
        default_input=None,
    )
    if not ok or val is None:
        _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
        return (False, "")
    return (True, val)


def _collect_peer_policy_overrides(
    io: PromptIO,
    ov: PeerAddOverrides,
    server: ServerConfig,
    *,
    from_menu: bool,
) -> tuple[bool, TunnelMode | None, Sequence[str] | str | None, Sequence[str] | str | None | _UnsetType]:
    """Collect optional per-peer tunnel/AllowedIPs/DNS overrides from server SSOT defaults."""
    all_unset = ov.tunnel_mode is UNSET and ov.allowed_ips is UNSET and ov.dns is UNSET
    if not all_unset:
        tmode: TunnelMode | None = (
            None
            if (ov.tunnel_mode is UNSET or ov.tunnel_mode is None)
            else TunnelMode(ov.tunnel_mode)
        )
        aips = None if ov.allowed_ips is UNSET else ov.allowed_ips
        eff_mode = tmode if tmode is not None else TunnelMode(server.metadata.tunnel_mode)
        if eff_mode == TunnelMode.FULL and aips is not None:
            raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
        return (True, tmode, aips, ov.dns)

    dns_disp = "none" if server.metadata.dns is None else ", ".join(server.metadata.dns)
    io.write_err(
        f"[INFO] Server defaults -> Tunnel: {server.metadata.tunnel_mode.value}, "
        f"AllowedIPs: {', '.join(server.metadata.allowed_ips)}, DNS: {dns_disp}"
    )
    use_default = confirm_yes_no(
        io,
        "Use server default tunneling/DNS policy? [Y/n]: ",
        default=True,
    )
    if io.eof_seen:
        _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
        return (False, None, None, UNSET)
    if use_default:
        return (True, None, None, UNSET)

    default_tm = "1" if server.metadata.tunnel_mode == TunnelMode.FULL else "2"
    tm_choice = select_menu_option(
        io,
        "Select peer tunnel mode:",
        [
            ("1", "Full Tunnel"),
            ("2", "Split Tunnel"),
        ],
        prompt=f"Tunnel mode [1-2] (default {default_tm}): ",
        default_key=default_tm,
    )
    if tm_choice is None:
        _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
        return (False, None, None, UNSET)
    tmode = TunnelMode.FULL if tm_choice == "1" else TunnelMode.SPLIT

    aips = None
    if tmode == TunnelMode.SPLIT:
        def _parse_split_aips(cand: str) -> list[str] | None:
            if cand == "":
                return None
            return validate_allowed_ips_csv(cand)

        ok, aips_val = _prompt_with_validator(
            io,
            "Additional AllowedIPs CIDRs for split tunnel (Enter for server/subnet default): ",
            _parse_split_aips,
            default_input="",
        )
        if not ok:
            _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
            return (False, tmode, None, UNSET)
        aips = aips_val

    def _parse_override_dns(cand: str) -> list[str] | None | _UnsetType:
        if cand == "":
            return UNSET
        return validate_dns_csv(cand)

    ok, dns_val = _prompt_with_validator(
        io,
        f"Peer DNS servers (comma-separated IPs or 'none') [{dns_disp}]: ",
        _parse_override_dns,
        default_input="",
    )
    if not ok:
        _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
        return (False, tmode, aips, UNSET)

    return (True, tmode, aips, dns_val)


def _prompt_onetime_output_path(
    ctx: ExecutionContext,
    io: PromptIO,
    *,
    force: bool,
    from_menu: bool,
) -> tuple[bool, str | None, bool]:
    """Prompt for a safe external --output file path and optional overwrite confirmation."""
    while True:
        raw = io.read_line("Output file path (0600, parent directory must exist): ")
        if raw is None:
            _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
            return (False, None, force)
        cand = raw.strip()
        try:
            _validate_output_target_with_state(cand, config_dir=ctx.config_dir, force=force)
            return (True, cand, force)
        except ConflictError as exc:
            try:
                _validate_output_target_with_state(cand, config_dir=ctx.config_dir, force=True)
            except (ValidationError, ConflictError):
                io.write_err(
                    f"[WARN] {_sanitize_error_message(str(exc), extra_secrets=io._resolve_tracked_secrets())}"
                )
                continue
            overwrite = confirm_yes_no(
                io,
                "Target file already exists. Overwrite it? [y/N]: ",
                default=False,
            )
            if io.eof_seen:
                _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
                return (False, None, force)
            if overwrite:
                return (True, cand, True)
        except ValidationError as exc:
            io.write_err(
                f"[WARN] {_sanitize_error_message(str(exc), extra_secrets=io._resolve_tracked_secrets())}"
            )


def _resolve_missing_qrencode_for_saved_qr(
    ctx: ExecutionContext,
    io: PromptIO,
    *,
    auto_install_deps: bool,
    from_menu: bool,
) -> tuple[bool, bool, bool]:
    """Handle missing qrencode when saving on server + QR; returns (ok, qr, auto_install_deps)."""
    io.write_err("[WARN] Command 'qrencode' is not installed.")
    if ctx.is_system_mode:
        if auto_install_deps:
            return (True, True, True)
        pkg_mgr = _package_manager_name(ctx)
        choice = select_menu_option(
            io,
            "Choose how to handle missing 'qrencode':",
            [
                ("1", f"Install qrencode via {pkg_mgr}"),
                ("2", "Switch to file-only save (0600)"),
                ("3", "Abort"),
            ],
            prompt="Select option [1-3]: ",
        )
        if choice == "1":
            return (True, True, True)
        if choice == "2":
            return (True, False, auto_install_deps)
        _cancel_or_raise(io, "Peer creation aborted by user (qrencode missing).", from_menu=from_menu)
        return (False, False, auto_install_deps)

    choice = select_menu_option(
        io,
        "Choose an alternative (package installation is disabled in --output-only mode):",
        [
            ("1", "Switch to file-only save (0600)"),
            ("2", "Abort"),
        ],
        prompt="Select option [1-2]: ",
    )
    if choice == "1":
        return (True, False, auto_install_deps)
    _cancel_or_raise(io, "Peer creation aborted by user (qrencode missing).", from_menu=from_menu)
    return (False, False, auto_install_deps)


def _resolve_missing_qrencode_for_onetime(
    ctx: ExecutionContext,
    io: PromptIO,
    *,
    auto_install_deps: bool,
    force: bool,
    from_menu: bool,
) -> tuple[bool, bool, str | None, bool, bool, bool]:
    """Handle missing qrencode for one-time QR delivery without storing keys on server."""
    io.write_err("[WARN] Command 'qrencode' is not installed.")
    if ctx.is_system_mode:
        pkg_mgr = _package_manager_name(ctx)
        alt = select_menu_option(
            io,
            "Choose how to handle missing 'qrencode':",
            [
                ("1", f"Install qrencode via {pkg_mgr}"),
                ("2", "Switch to one-time file (--output <path>, 0600)"),
                ("3", "Switch to one-time plaintext to stdout"),
                ("4", "Abort"),
            ],
            prompt="Select option [1-4]: ",
        )
        if alt == "1":
            return (True, True, None, False, True, force)
        sub_choice = "b" if alt == "2" else ("c" if alt == "3" else None)
    else:
        alt = select_menu_option(
            io,
            "Choose an alternative (package installation is disabled in --output-only mode):",
            [
                ("1", "Switch to one-time file (--output <path>, 0600)"),
                ("2", "Switch to one-time plaintext to stdout"),
                ("3", "Abort"),
            ],
            prompt="Select option [1-3]: ",
        )
        sub_choice = "b" if alt == "1" else ("c" if alt == "2" else None)

    if sub_choice is None:
        _cancel_or_raise(
            io,
            "Peer creation aborted by user (qrencode missing).",
            from_menu=from_menu,
        )
        return (False, False, None, False, auto_install_deps, force)

    if sub_choice == "b":
        ok, out_path, force = _prompt_onetime_output_path(
            ctx, io, force=force, from_menu=from_menu
        )
        if not ok:
            return (False, False, None, False, auto_install_deps, force)
        return (True, False, out_path, False, auto_install_deps, force)

    proceed = confirm_yes_no(
        io,
        "[WARN] Client PrivateKey will be printed in plaintext to stdout. Proceed? [y/N]: ",
        default=False,
    )
    if not proceed:
        _cancel_or_raise(io, "One-time plaintext output cancelled by user.", from_menu=from_menu)
        return (False, False, None, False, auto_install_deps, force)
    return (True, False, None, True, auto_install_deps, force)


def _prompt_onetime_delivery(
    ctx: ExecutionContext,
    io: PromptIO,
    *,
    qrencode_installed: bool,
    auto_install_deps: bool,
    force: bool,
    from_menu: bool,
) -> tuple[bool, bool, str | None, bool, bool, bool]:
    """Run [a] QR / [b] file / [c] stdout one-time delivery sub-menu."""
    sub = select_menu_option(
        io,
        "Select one-time delivery method:",
        [
            ("a", "One-time QR code (terminal)"),
            ("b", "One-time file (--output <path>, 0600)"),
            ("c", "One-time plaintext to stdout"),
        ],
        prompt="Select method [a/b/c]: ",
    )
    if sub is None:
        _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
        return (False, False, None, False, auto_install_deps, force)

    if sub == "a":
        if qrencode_installed or ctx.dry_run or (ctx.is_system_mode and auto_install_deps):
            return (True, True, None, False, auto_install_deps, force)
        return _resolve_missing_qrencode_for_onetime(
            ctx,
            io,
            auto_install_deps=auto_install_deps,
            force=force,
            from_menu=from_menu,
        )

    if sub == "b":
        ok, out_path, force = _prompt_onetime_output_path(
            ctx, io, force=force, from_menu=from_menu
        )
        if not ok:
            return (False, False, None, False, auto_install_deps, force)
        return (True, False, out_path, False, auto_install_deps, force)

    # sub == "c"
    proceed = confirm_yes_no(
        io,
        "[WARN] Client PrivateKey will be printed in plaintext to stdout. Proceed? [y/N]: ",
        default=False,
    )
    if not proceed:
        _cancel_or_raise(io, "One-time plaintext output cancelled by user.", from_menu=from_menu)
        return (False, False, None, False, auto_install_deps, force)
    return (True, False, None, True, auto_install_deps, force)


def _collect_peer_delivery(
    ctx: ExecutionContext,
    io: PromptIO,
    ov: PeerAddOverrides,
    *,
    default_store_client_key: bool = True,
    qrencode_installed: bool,
    auto_install_deps: bool,
    force: bool,
    from_menu: bool,
) -> tuple[bool, bool | None, str | Path | None, bool, bool, bool, bool]:
    """Collect storage mode and QR/output/stdout delivery options."""
    explicit_out = None if ov.output_path is UNSET else ov.output_path
    explicit_qr = ov.qr is True
    explicit_stdout = ov.print_stdout is True
    has_explicit_delivery = explicit_qr or (explicit_out is not None) or explicit_stdout
    inferred_onetime = (
        (ov.store_client_key is UNSET or ov.store_client_key is None)
        and (not default_store_client_key)
        and has_explicit_delivery
    )

    if ov.store_client_key is False or inferred_onetime:
        store_key: bool | None = False
        io.write_err(
            "[WARN] Client PrivateKey will NOT be saved on the server. "
            "Save or scan it now; it cannot be recovered later."
        )
        if has_explicit_delivery:
            qr = explicit_qr
            out_path = explicit_out
            print_stdout = explicit_stdout
            if qr and not qrencode_installed and not ctx.dry_run:
                if ctx.output_only and auto_install_deps:
                    raise WgEnvironmentError(
                        "Missing required command 'qrencode'. "
                        "Package installation is disabled in --output-only / non-system --config-dir mode."
                    )
                if not auto_install_deps:
                    ok, qr, alt_out, alt_stdout, auto_install_deps, force = (
                        _resolve_missing_qrencode_for_onetime(
                            ctx,
                            io,
                            auto_install_deps=auto_install_deps,
                            force=force,
                            from_menu=from_menu,
                        )
                    )
                    if not ok:
                        return (False, store_key, out_path, False, print_stdout, auto_install_deps, force)
                    if alt_out is not None:
                        out_path = alt_out
                    if alt_stdout:
                        print_stdout = True
            return (True, store_key, out_path, qr, print_stdout, auto_install_deps, force)

        ok, qr, out_path, print_stdout, auto_install_deps, force = _prompt_onetime_delivery(
            ctx,
            io,
            qrencode_installed=qrencode_installed,
            auto_install_deps=auto_install_deps,
            force=force,
            from_menu=from_menu,
        )
        return (ok, store_key, out_path, qr, print_stdout, auto_install_deps, force)

    if ov.store_client_key is True:
        store_key = True
        if ov.qr is not UNSET:
            qr = bool(ov.qr)
        elif explicit_out is not None or explicit_stdout:
            qr = False
        else:
            qr = confirm_yes_no(io, "Print terminal QR code for this peer? [Y/n]: ", default=True)
            if io.eof_seen:
                _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
                return (False, store_key, explicit_out, False, explicit_stdout, auto_install_deps, force)
        if qr and not qrencode_installed and not ctx.dry_run:
            if explicit_qr and ctx.output_only and auto_install_deps:
                raise WgEnvironmentError(
                    "Missing required command 'qrencode'. "
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                )
            ok, qr, auto_install_deps = _resolve_missing_qrencode_for_saved_qr(
                ctx, io, auto_install_deps=auto_install_deps, from_menu=from_menu
            )
            if not ok:
                return (False, store_key, explicit_out, False, explicit_stdout, auto_install_deps, force)
        return (True, store_key, explicit_out, qr, explicit_stdout, auto_install_deps, force)

    # ov.store_client_key is UNSET or None (and default_store_client_key is True or no explicit delivery)
    if explicit_qr:
        qr = True
        if not qrencode_installed and not ctx.dry_run:
            if ctx.output_only and auto_install_deps:
                raise WgEnvironmentError(
                    "Missing required command 'qrencode'. "
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                )
            ok, qr, auto_install_deps = _resolve_missing_qrencode_for_saved_qr(
                ctx, io, auto_install_deps=auto_install_deps, from_menu=from_menu
            )
            if not ok:
                return (False, None, explicit_out, False, explicit_stdout, auto_install_deps, force)
        return (True, None, explicit_out, qr, explicit_stdout, auto_install_deps, force)

    if explicit_stdout:
        return (True, None, explicit_out, False, True, auto_install_deps, force)

    if ov.qr is False and explicit_out is not None:
        return (True, None, explicit_out, False, False, auto_install_deps, force)

    choice = select_menu_option(
        io,
        "Select key storage and delivery method:",
        [
            ("1", "Save on server (0600) + print terminal QR [default]"),
            ("2", "Save on server (0600) only (no terminal output)"),
            ("3", "One-time output only (do NOT store client key on server)"),
        ],
        prompt="Select option [1-3] (default 1): ",
        default_key="1",
    )
    if choice is None:
        _cancel_or_raise(io, "Peer creation cancelled by user.", from_menu=from_menu)
        return (False, None, explicit_out, False, False, auto_install_deps, force)

    if choice == "1":
        qr = True
        if not qrencode_installed and not ctx.dry_run:
            ok, qr, auto_install_deps = _resolve_missing_qrencode_for_saved_qr(
                ctx, io, auto_install_deps=auto_install_deps, from_menu=from_menu
            )
            if not ok:
                return (False, True, explicit_out, False, False, auto_install_deps, force)
        return (True, True, explicit_out, qr, False, auto_install_deps, force)

    if choice == "2":
        return (True, True, explicit_out, False, False, auto_install_deps, force)

    # choice == "3"
    io.write_err(
        "[WARN] Client PrivateKey will NOT be saved on the server. "
        "Save or scan it now; it cannot be recovered later."
    )
    if explicit_out is not None:
        return (True, False, explicit_out, False, False, auto_install_deps, force)

    ok, qr, out_path, print_stdout, auto_install_deps, force = _prompt_onetime_delivery(
        ctx,
        io,
        qrencode_installed=qrencode_installed,
        auto_install_deps=auto_install_deps,
        force=force,
        from_menu=from_menu,
    )
    return (ok, False, out_path, qr, print_stdout, auto_install_deps, force)


def run_interactive_peer_add(
    ctx: ExecutionContext,
    overrides: PeerAddOverrides | None = None,
    *,
    io: PromptIO | None = None,
    from_menu: bool = False,
) -> PeerAddResult | None:
    """Run interactive peer addition with SSOT inheritance, qrencode fallback, and QR/plan guards."""
    _ensure_interactive_context(ctx)
    io_obj = _resolve_io(ctx, io)
    ov = overrides if overrides is not None else PeerAddOverrides()
    ctx.emit_implicit_output_only_notice()

    auto_install_deps, force_val, qr_format_val = _validate_peer_add_overrides(ctx, ov)

    server, _ = _load_managed_peers(ctx)
    if (
        (ov.tunnel_mode is UNSET or ov.tunnel_mode is None)
        and TunnelMode(server.metadata.tunnel_mode) == TunnelMode.FULL
        and ov.allowed_ips is not UNSET
        and ov.allowed_ips is not None
    ):
        raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
    if server.metadata.endpoint == "":
        raise ConflictError("Server endpoint is missing in WG_SETUP_ENDPOINT metadata.")
    try:
        validate_endpoint(server.metadata.endpoint)
    except ValidationError as exc:
        raise ConflictError("Invalid WG_SETUP_ENDPOINT in server metadata.") from exc
    allocate_peer_ips(server)

    wg_installed = ctx.system.command_exists("wg")
    qrencode_installed = ctx.system.command_exists("qrencode")

    if not ctx.dry_run:
        if ctx.output_only:
            if not wg_installed:
                raise WgEnvironmentError(
                    "Missing required command(s) (wireguard-tools). "
                    "Package installation is disabled in --output-only / non-system --config-dir mode."
                )
        else:
            ctx.system.require_root()
            if not wg_installed and not auto_install_deps:
                pkg_mgr = _package_manager_name(ctx)
                install_wg = confirm_yes_no(
                    io_obj,
                    f"Required package 'wireguard-tools' (wg) is missing. Install via {pkg_mgr}? [Y/n]: ",
                    default=True,
                )
                if install_wg:
                    auto_install_deps = True
                else:
                    if from_menu:
                        io_obj.write_err("[INFO] Cancelled; 'wireguard-tools' is required.")
                        return None
                    raise WgEnvironmentError("Missing required command 'wg'.")

    ok, peer_name = _collect_peer_name(ctx, io_obj, ov, server, from_menu=from_menu)
    if not ok:
        return None

    ok, tunnel_mode, allowed_ips, dns = _collect_peer_policy_overrides(
        io_obj, ov, server, from_menu=from_menu
    )
    if not ok:
        return None

    ok, store_key, output_path, qr, print_stdout, auto_install_deps, force_val = (
        _collect_peer_delivery(
            ctx,
            io_obj,
            ov,
            default_store_client_key=server.metadata.store_client_key,
            qrencode_installed=qrencode_installed,
            auto_install_deps=auto_install_deps,
            force=force_val,
            from_menu=from_menu,
        )
    )
    if not ok:
        return None

    keepalive = None if ov.keepalive is UNSET else ov.keepalive
    use_psk = None if ov.use_psk is UNSET else ov.use_psk

    options = PeerAddOptions(
        name=peer_name,
        tunnel_mode=tunnel_mode,
        allowed_ips=allowed_ips,
        dns=dns,
        keepalive=keepalive,
        use_psk=use_psk,
        store_client_key=store_key,
        output_path=output_path,
        qr=qr,
        qr_format=qr_format_val,
        auto_install_deps=auto_install_deps,
        force=force_val,
        print_stdout=print_stdout,
    )

    preflight = preflight_peer_add(ctx, options)
    peer_plan = build_peer_add_plan(ctx, options, preflight)

    if ctx.dry_run:
        write_plan_summary(ctx, peer_plan.execution_plan, stream=ctx.stdout, detailed=True)
        return execute_peer_add(ctx, options, preflight, peer_plan, run_verify=False)

    if options.qr and not io_obj.is_stdout_tty() and not io_obj.is_stdin_tty():
        confirm_non_tty_qr_output(io_obj, non_interactive=ctx.non_interactive)

    if not confirm_plan(io_obj, peer_plan.execution_plan):
        _cancel_or_raise(
            io_obj,
            "Peer creation cancelled; no changes were made.",
            from_menu=from_menu,
        )
        return None

    if options.qr:
        if not confirm_non_tty_qr_output(io_obj, non_interactive=ctx.non_interactive):
            _cancel_or_raise(
                io_obj,
                "QR output to non-TTY stdout cancelled; no files were created.",
                from_menu=from_menu,
            )
            return None

    return execute_peer_add(ctx, options, preflight, peer_plan, run_verify=True)


# ---------------------------------------------------------------------------
# Interactive peer remove / show / qr flows
# ---------------------------------------------------------------------------


def run_interactive_peer_remove(
    ctx: ExecutionContext,
    name: str | None = None,
    *,
    yes: bool = False,
    io: PromptIO | None = None,
    from_menu: bool = False,
) -> PeerRemoveResult | None:
    """Run interactive managed peer selection and [y/d/N] confirmed removal."""
    _ensure_interactive_context(ctx)
    io_obj = _resolve_io(ctx, io)
    ctx.emit_implicit_output_only_notice()
    _validate_bool_flag(yes, "yes")

    if name is None:
        _, managed = _load_managed_peers(ctx)
        if not managed:
            if from_menu:
                io_obj.write_err("[INFO] No managed peers found.")
                return None
            raise ConflictError(f"No managed peers found in '{ctx.config_path}'.")
        selected = _prompt_select_managed_peer(
            io_obj,
            managed,
            title="Select managed peer to remove:",
            cancel_label="Back" if from_menu else "Cancel",
        )
        if selected is None:
            _cancel_or_raise(io_obj, "Peer removal cancelled.", from_menu=from_menu)
            return None
        target_name = selected
    else:
        target_name = validate_peer_name(name)

    options = PeerRemoveOptions(name=target_name, yes=yes)
    preflight = preflight_peer_remove(ctx, options)
    remove_plan = build_peer_remove_plan(ctx, options, preflight)

    if ctx.dry_run:
        write_plan_summary(ctx, remove_plan.execution_plan, stream=ctx.stdout, detailed=True)
        return execute_peer_remove(ctx, options, preflight, remove_plan, run_verify=False)

    if not yes:
        if not confirm_plan(io_obj, remove_plan.execution_plan):
            _cancel_or_raise(
                io_obj,
                "Peer removal cancelled; no changes were made.",
                from_menu=from_menu,
            )
            return None

    return execute_peer_remove(ctx, options, preflight, remove_plan, run_verify=True)


def run_interactive_peer_show(
    ctx: ExecutionContext,
    name: str | None = None,
    *,
    reveal_secrets: bool = False,
    io: PromptIO | None = None,
    from_menu: bool = False,
) -> str | None:
    """Run interactive peer selection and masked/confirmed-plaintext configuration display."""
    _ensure_interactive_context(ctx)
    io_obj = _resolve_io(ctx, io)
    _validate_bool_flag(reveal_secrets, "reveal_secrets")

    if name is None:
        _, managed = _load_managed_peers(ctx)
        if not managed:
            if from_menu:
                io_obj.write_err("[INFO] No managed peers found.")
                return None
            raise ConflictError(f"No managed peers found in '{ctx.config_path}'.")
        selected = _prompt_select_managed_peer(
            io_obj,
            managed,
            title="Select managed peer to inspect:",
            cancel_label="Back" if from_menu else "Cancel",
        )
        if selected is None:
            _cancel_or_raise(io_obj, "Peer show cancelled.", from_menu=from_menu)
            return None
        target_name = selected
    else:
        target_name = validate_peer_name(name)

    prepared = prepare_peer_show(ctx, target_name, reveal_secrets=reveal_secrets)
    if reveal_secrets and not ctx.dry_run:
        proceed = confirm_yes_no(
            io_obj,
            "Display plaintext PrivateKey on terminal (remains in scrollback)? [y/N]: ",
            default=False,
        )
        if not proceed:
            _cancel_or_raise(
                io_obj,
                "Plaintext secret display cancelled.",
                from_menu=from_menu,
            )
            return None

    return render_peer_show(ctx, prepared, reveal_secrets=reveal_secrets)


def run_interactive_peer_qr(
    ctx: ExecutionContext,
    name: str | None = None,
    *,
    qr_format: QrFormat | str = QrFormat.AUTO,
    auto_install_deps: bool = False,
    io: PromptIO | None = None,
    from_menu: bool = False,
) -> PeerQrResult | None:
    """Run interactive peer QR printing with system-only apt-get/dnf prompt and non-TTY stdout guard."""
    _ensure_interactive_context(ctx)
    io_obj = _resolve_io(ctx, io)
    ctx.emit_implicit_output_only_notice()
    _validate_bool_flag(auto_install_deps, "auto_install_deps")
    resolve_qrencode_format(qr_format, stdout=ctx.stdout, env=ctx.env)

    if name is None:
        _, managed = _load_managed_peers(ctx)
        if not managed:
            if from_menu:
                io_obj.write_err("[INFO] No managed peers found.")
                return None
            raise ConflictError(f"No managed peers found in '{ctx.config_path}'.")
        selected = _prompt_select_managed_peer(
            io_obj,
            managed,
            title="Select managed peer for QR code:",
            cancel_label="Back" if from_menu else "Cancel",
        )
        if selected is None:
            _cancel_or_raise(io_obj, "QR output cancelled.", from_menu=from_menu)
            return None
        target_name = selected
    else:
        target_name = validate_peer_name(name)

    server, _ = _load_managed_peers(ctx)
    if not any(p.managed and p.name == target_name for p in server.peers):
        raise ConflictError(
            f"Managed peer '{target_name}' was not found in '{ctx.config_path}'."
        )
    client_path = ctx.client_config_path(target_name)
    if not _inspect_regular_file_state(client_path):
        raise ConflictError(
            f"Client configuration for peer '{target_name}' is not stored on server."
        )

    qrencode_installed = ctx.system.command_exists("qrencode")
    if not ctx.dry_run and not qrencode_installed:
        if ctx.output_only:
            raise WgEnvironmentError(
                "Missing required command 'qrencode'. "
                "Package installation is disabled in --output-only / non-system --config-dir mode."
            )
        if not io_obj.is_stdout_tty() and not io_obj.is_stdin_tty():
            confirm_non_tty_qr_output(io_obj, non_interactive=ctx.non_interactive)
        ctx.system.require_root()
        if not auto_install_deps:
            pkg_mgr = _package_manager_name(ctx)
            install_ok = confirm_yes_no(
                io_obj,
                f"Required package 'qrencode' is missing. Install via {pkg_mgr}? [Y/n]: ",
                default=True,
            )
            if install_ok:
                auto_install_deps = True
            else:
                if from_menu:
                    io_obj.write_err("[INFO] Cancelled; 'qrencode' is required for QR output.")
                    return None
                raise WgEnvironmentError("Missing required command 'qrencode'.")

    options = PeerQrOptions(
        name=target_name,
        qr_format=qr_format,
        auto_install_deps=auto_install_deps,
    )
    prepared = preflight_peer_qr(ctx, options)

    if not ctx.dry_run:
        if not confirm_non_tty_qr_output(io_obj, non_interactive=ctx.non_interactive):
            _cancel_or_raise(io_obj, "QR output cancelled.", from_menu=from_menu)
            return None

    return execute_peer_qr(ctx, prepared, options)


# ---------------------------------------------------------------------------
# Standalone interactive management menu
# ---------------------------------------------------------------------------


def _run_menu_show_or_qr(ctx: ExecutionContext, io: PromptIO) -> None:
    """Handle menu option '4. Show / QR peer'."""
    _, managed = _load_managed_peers(ctx)
    if not managed:
        io.write_err("[INFO] No managed peers found.")
        return

    peer_name = _prompt_select_managed_peer(
        io,
        managed,
        title="Select peer to show or print QR:",
        cancel_label="Back",
    )
    if peer_name is None:
        return

    sub = select_menu_option(
        io,
        f"+--- Peer '{peer_name}' ---+",
        [
            ("1", "Print QR code"),
            ("2", "Show masked config"),
            ("3", "Reveal plaintext secrets"),
            ("0", "Back"),
        ],
        prompt="Select action [0-3]: ",
    )
    if sub is None or sub == "0":
        return
    if sub == "1":
        run_interactive_peer_qr(ctx, name=peer_name, io=io, from_menu=True)
    elif sub == "2":
        run_peer_show(ctx, peer_name, reveal_secrets=False)
    elif sub == "3":
        run_interactive_peer_show(
            ctx,
            name=peer_name,
            reveal_secrets=True,
            io=io,
            from_menu=True,
        )


def run_interactive_menu(
    ctx: ExecutionContext,
    io: PromptIO | None = None,
) -> ExitCode:
    """Run the standalone wg-setup interactive management menu (TTY interactive only)."""
    _ensure_interactive_context(ctx)
    io_obj = _resolve_io(ctx, io)
    ctx.emit_implicit_output_only_notice()

    summary = get_status_summary(ctx)
    banner_printed = False

    if not summary.config_exists:
        _write_banner_box(
            io_obj,
            summary,
            title=f"WireGuard Setup & Peer Management ({ctx.interface_name})",
        )
        banner_printed = True

        start_init = confirm_yes_no(
            io_obj,
            "Server config not found. Start initial setup (init)? [Y/n]: ",
            default=True,
        )
        if not start_init:
            io_obj.write_err("[INFO] Initial setup skipped.")
            return ExitCode.OK

        try:
            init_res = run_interactive_init(ctx, io=io_obj, from_menu=True)
        except (KeyboardInterrupt, WgInterruptedError, WgRollbackFailedError):
            raise
        except ValidationError as exc:
            if _is_non_tty_qr_validation_error(exc):
                raise
            io_obj.write_err(
                f"[ERR] {_sanitize_error_message(str(exc), extra_secrets=ctx._tracked_secrets)}"
            )
            post_summary = get_status_summary(ctx)
            if not post_summary.config_exists:
                return exc.exit_code
            if io_obj.eof_seen:
                return ExitCode.OK
            summary = post_summary
            banner_printed = False
        except (ConflictError, WgEnvironmentError, WgRollbackSucceededError, ExecutionError) as exc:
            io_obj.write_err(
                f"[ERR] {_sanitize_error_message(str(exc), extra_secrets=ctx._tracked_secrets)}"
            )
            post_summary = get_status_summary(ctx)
            if not post_summary.config_exists:
                return exc.exit_code
            if io_obj.eof_seen:
                return ExitCode.OK
            summary = post_summary
            banner_printed = False
        else:
            if init_res is None or ctx.dry_run or io_obj.eof_seen:
                return ExitCode.OK
            summary = get_status_summary(ctx)
            banner_printed = False

    while True:
        if not banner_printed:
            summary = get_status_summary(ctx)
            _write_banner_box(
                io_obj,
                summary,
                title=f"WireGuard Setup & Peer Management ({ctx.interface_name})",
            )
        banner_printed = False

        choice = select_menu_option(
            io_obj,
            "+--- Main Menu ---+",
            [
                ("1", "Add peer"),
                ("2", "Remove peer"),
                ("3", "List peers"),
                ("4", "Show / QR peer"),
                ("5", "Re-initialize server"),
                ("0", "Exit"),
            ],
            prompt="Select option [0-5]: ",
        )
        if choice is None or choice == "0":
            return ExitCode.OK

        try:
            if choice == "1":
                run_interactive_peer_add(ctx, io=io_obj, from_menu=True)
            elif choice == "2":
                run_interactive_peer_remove(ctx, io=io_obj, from_menu=True)
            elif choice == "3":
                run_peer_list(ctx)
            elif choice == "4":
                _run_menu_show_or_qr(ctx, io_obj)
            elif choice == "5":
                io_obj.write_err(
                    "[WARN] Existing config and clients/ will be archived to backups/ before replacement."
                )
                run_interactive_init(
                    ctx,
                    overrides=InitOverrides(force=True),
                    io=io_obj,
                    from_menu=True,
                    reinit_from_menu=True,
                )
        except (KeyboardInterrupt, WgInterruptedError, WgRollbackFailedError):
            raise
        except ValidationError as exc:
            if _is_non_tty_qr_validation_error(exc):
                raise
            io_obj.write_err(
                f"[ERR] {_sanitize_error_message(str(exc), extra_secrets=ctx._tracked_secrets)}"
            )
        except (ConflictError, WgEnvironmentError, WgRollbackSucceededError, ExecutionError) as exc:
            io_obj.write_err(
                f"[ERR] {_sanitize_error_message(str(exc), extra_secrets=ctx._tracked_secrets)}"
            )

        if io_obj.eof_seen:
            return ExitCode.OK
