"""CLI parser, stream/TTY guards, subcommand dispatch, and exit-code mapping."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import os
import sys
from typing import Any, NoReturn, TextIO

from .models import (
    DEFAULT_INTERFACE,
    DEFAULT_IPV4_SUBNET,
    DEFAULT_IPV6_SUBNET,
    DEFAULT_KEEPALIVE,
    DEFAULT_PORT,
    ExitCode,
    QrFormat,
    TunnelMode,
    ValidationError,
    WgSetupError,
    _has_control_char,
    validate_allowed_ips_csv,
    validate_dns_csv,
    validate_endpoint,
    validate_interface_name,
    validate_ipv4_subnet,
    validate_ipv6_subnet,
    validate_keepalive,
    validate_output_path_syntax,
    validate_peer_name,
    validate_port,
    validate_ssh_ports,
)
from .prompts import (
    InitOverrides,
    PeerAddOverrides,
    PromptIO,
    confirm_non_tty_qr_output,
    run_interactive_init,
    run_interactive_menu,
    run_interactive_peer_add,
    run_interactive_peer_qr,
    run_interactive_peer_remove,
    run_interactive_peer_show,
)
from .service import (
    ExecutionContext,
    InitOptions,
    PeerAddOptions,
    PeerQrOptions,
    PeerRemoveOptions,
    UNSET,
    _UnsetType,
    _redact_inline_and_tracked,
    _sanitize_error_message,
    _to_ascii_7bit,
    resolve_qrencode_format,
    run_init,
    run_peer_add,
    run_peer_list,
    run_peer_qr,
    run_peer_remove,
    run_peer_show,
)
from .system import SystemAdapter

__all__ = [
    "build_parser",
    "main",
]


@dataclass
class _StreamTarget:
    """Mutable stream target shared across root and subcommand parsers."""

    stdout: TextIO | None = None
    stderr: TextIO | None = None

    def resolve_stdout(self) -> TextIO:
        """Return configured stdout or current sys.stdout."""
        return self.stdout if self.stdout is not None else sys.stdout

    def resolve_stderr(self) -> TextIO:
        """Return configured stderr or current sys.stderr."""
        return self.stderr if self.stderr is not None else sys.stderr


class _CliArgumentParser(argparse.ArgumentParser):
    """ArgumentParser routing output to injected streams with redaction and 7-bit ASCII."""

    def __init__(
        self,
        *args: Any,
        stream_target: _StreamTarget | None = None,
        **kwargs: Any,
    ) -> None:
        self._stream_target = stream_target if stream_target is not None else _StreamTarget()
        super().__init__(*args, **kwargs)

    def add_subparsers(self, **kwargs: Any) -> argparse._SubParsersAction[Any]:
        """Ensure subparsers inherit this parser's stream target and class."""
        if "parser_class" not in kwargs:
            stream_target = self._stream_target

            def _subparser_factory(**sub_kwargs: Any) -> _CliArgumentParser:
                sub_kwargs.setdefault("stream_target", stream_target)
                return _CliArgumentParser(**sub_kwargs)

            kwargs["parser_class"] = _subparser_factory
        return super().add_subparsers(**kwargs)

    def _resolve_target_file(
        self,
        file: TextIO | None,
        *,
        default_is_stdout: bool,
    ) -> TextIO:
        if file is None:
            return (
                self._stream_target.resolve_stdout()
                if default_is_stdout
                else self._stream_target.resolve_stderr()
            )
        if file is sys.stdout and self._stream_target.stdout is not None:
            return self._stream_target.stdout
        if file is sys.stderr and self._stream_target.stderr is not None:
            return self._stream_target.stderr
        return file

    def print_usage(self, file: TextIO | None = None) -> None:
        """Write usage summary to file or injected stdout."""
        target = self._resolve_target_file(file, default_is_stdout=True)
        self._print_message(self.format_usage(), target)

    def print_help(self, file: TextIO | None = None) -> None:
        """Write help text to file or injected stdout."""
        target = self._resolve_target_file(file, default_is_stdout=True)
        self._print_message(self.format_help(), target)

    def error(self, message: str) -> NoReturn:
        """Write usage and sanitized 7-bit ASCII [ERR] message to stderr and exit 2."""
        err_stream = self._stream_target.resolve_stderr()
        self.print_usage(err_stream)
        safe_msg = _to_ascii_7bit(_redact_inline_and_tracked(message), single_line=True)
        self.exit(
            int(ExitCode.USAGE_ERROR),
            f"[ERR] {self.prog}: error: {safe_msg}\n",
        )

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        """Write optional exit message to stderr and raise SystemExit."""
        if message:
            self._print_message(message, self._stream_target.resolve_stderr())
        raise SystemExit(int(status))

    def _print_message(self, message: str, file: TextIO | None = None) -> None:
        if not message:
            return
        target = self._resolve_target_file(file, default_is_stdout=False)
        safe = _to_ascii_7bit(_redact_inline_and_tracked(message), single_line=False)
        try:
            target.write(safe)
            target.flush()
        except (AttributeError, OSError):
            pass


def _add_psk_and_store_flags(
    parser: argparse.ArgumentParser,
    *,
    is_override: bool = False,
) -> None:
    """Attach mutually exclusive --use-psk/--no-psk and --store-client-key/--no-store-client-key."""
    psk_group = parser.add_mutually_exclusive_group()
    psk_group.add_argument(
        "--use-psk",
        dest="use_psk",
        action="store_true",
        default=None,
        help=(
            "Enable per-peer PresharedKey (overrides server default)."
            if is_override
            else "Enable per-peer PresharedKey (default)."
        ),
    )
    psk_group.add_argument(
        "--no-psk",
        dest="use_psk",
        action="store_false",
        default=None,
        help=(
            "Disable per-peer PresharedKey (overrides server default)."
            if is_override
            else "Disable per-peer PresharedKey."
        ),
    )

    store_group = parser.add_mutually_exclusive_group()
    store_group.add_argument(
        "--store-client-key",
        dest="store_client_key",
        action="store_true",
        default=None,
        help=(
            "Store client configuration (0600) on server (overrides server default)."
            if is_override
            else "Store client configuration (0600) on server (default)."
        ),
    )
    store_group.add_argument(
        "--no-store-client-key",
        dest="store_client_key",
        action="store_false",
        default=None,
        help=(
            "Do not store client PrivateKey on server (overrides server default)."
            if is_override
            else "Do not store client PrivateKey on server."
        ),
    )


def _create_parsers(
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> tuple[_CliArgumentParser, _CliArgumentParser]:
    """Construct root and peer parsers sharing common global flags via SUPPRESS parent."""
    stream_target = _StreamTarget(stdout=stdout, stderr=stderr)

    common_parent = _CliArgumentParser(
        add_help=False,
        argument_default=argparse.SUPPRESS,
        stream_target=stream_target,
    )
    common_parent.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run without interactive prompts.",
    )
    common_parent.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned changes without modifying files or system state.",
    )
    common_parent.add_argument(
        "--output-only",
        action="store_true",
        help="Generate WireGuard configs only (skip sysctl, firewall, systemd, pkg install, SELinux, sync).",
    )
    common_parent.add_argument(
        "--config-dir",
        type=str,
        metavar="PATH",
        help="WireGuard configuration directory (non-system paths imply --output-only).",
    )
    common_parent.add_argument(
        "--interface",
        type=str,
        metavar="NAME",
        help="WireGuard interface name (default: wg0).",
    )

    root_parser = _CliArgumentParser(
        prog="wg-setup",
        description="WireGuard VPN server setup and peer management CLI.",
        epilog="Run 'wg-setup' with no subcommand in an interactive TTY to open the management menu.",
        parents=[common_parent],
        stream_target=stream_target,
    )
    root_sub = root_parser.add_subparsers(
        dest="command",
        title="subcommands",
        metavar="COMMAND",
    )

    # init
    init_parser = root_sub.add_parser(
        "init",
        parents=[common_parent],
        help="Initialize or re-initialize the WireGuard server configuration.",
        description="Initialize or re-initialize the WireGuard server configuration.",
    )
    init_parser.add_argument(
        "--endpoint",
        type=str,
        default=None,
        help="Public IPv4, IPv6, or hostname for client Endpoint.",
    )
    init_parser.add_argument(
        "--port",
        type=str,
        default=None,
        help=f"WireGuard UDP listen port (default: {DEFAULT_PORT}).",
    )
    init_parser.add_argument(
        "--subnet",
        type=str,
        default=None,
        help=f"VPN IPv4 CIDR subnet (default: {DEFAULT_IPV4_SUBNET}).",
    )
    init_parser.add_argument(
        "--enable-ipv6",
        action="store_true",
        default=False,
        help="Enable dual-stack IPv6 VPN subnet.",
    )
    init_parser.add_argument(
        "--ipv6-subnet",
        type=str,
        default=None,
        help=f"VPN IPv6 CIDR subnet (default: {DEFAULT_IPV6_SUBNET}).",
    )
    init_parser.add_argument(
        "--tunnel-mode",
        choices=("full", "split"),
        default=None,
        help="Default client tunnel mode (full or split; default: full).",
    )
    init_parser.add_argument(
        "--allowed-ips",
        type=str,
        default=None,
        help="Additional comma-separated CIDRs for split tunnel mode.",
    )
    init_parser.add_argument(
        "--dns",
        type=str,
        default=None,
        help="Comma-separated DNS server IPs or 'none' (default: 1.1.1.1 for full, none for split).",
    )
    _add_psk_and_store_flags(init_parser)
    init_parser.add_argument(
        "--keepalive",
        type=str,
        default=None,
        help=f"PersistentKeepalive seconds 0-65535 (default: {DEFAULT_KEEPALIVE}).",
    )
    init_parser.add_argument(
        "--ssh-port",
        dest="ssh_ports",
        action="append",
        type=str,
        default=None,
        help="Extra SSH TCP port(s) to protect before firewall changes (repeatable or CSV).",
    )
    init_parser.add_argument(
        "--enable-firewall",
        action="store_true",
        default=False,
        help="Configure and enable firewall rules when no active firewall is detected.",
    )
    init_parser.add_argument(
        "--auto-install-deps",
        action="store_true",
        default=False,
        help="Automatically install missing system packages via apt-get/dnf (system mode only).",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Archive existing config and clients/ to backups/ and re-initialize.",
    )

    # peer
    peer_parser = root_sub.add_parser(
        "peer",
        parents=[common_parent],
        help="Manage WireGuard client peers.",
        description="Add, remove, list, inspect, or print QR codes for managed peers.",
    )
    peer_sub = peer_parser.add_subparsers(
        dest="peer_action",
        title="peer actions",
        metavar="ACTION",
    )

    # peer add
    peer_add_parser = peer_sub.add_parser(
        "add",
        parents=[common_parent],
        help="Add a new WireGuard peer.",
        description="Add a new WireGuard peer inheriting or overriding server policy.",
    )
    peer_add_parser.add_argument(
        "name",
        nargs="?",
        default=None,
        help="Peer name (1-32 ASCII chars [a-zA-Z0-9_-]; required in --non-interactive).",
    )
    peer_add_parser.add_argument(
        "--tunnel-mode",
        choices=("full", "split"),
        default=None,
        help="Override server tunnel mode (full or split).",
    )
    peer_add_parser.add_argument(
        "--allowed-ips",
        type=str,
        default=None,
        help="Override additional comma-separated CIDRs for split tunnel mode.",
    )
    peer_add_parser.add_argument(
        "--dns",
        type=str,
        default=None,
        help="Override client DNS server IPs or 'none'.",
    )
    peer_add_parser.add_argument(
        "--keepalive",
        type=str,
        default=None,
        help="Override PersistentKeepalive seconds (0-65535).",
    )
    _add_psk_and_store_flags(peer_add_parser, is_override=True)
    peer_add_parser.add_argument(
        "--output",
        dest="output_path",
        type=str,
        default=None,
        help="Write client configuration (0600) to an external file path.",
    )
    peer_add_parser.add_argument(
        "--qr",
        action="store_true",
        default=False,
        help="Print terminal QR code for the created client configuration.",
    )
    peer_add_parser.add_argument(
        "--qr-format",
        choices=("auto", "utf8", "ascii"),
        default=QrFormat.AUTO.value,
        help="Terminal QR output encoding (auto, utf8, ascii; default: auto).",
    )
    peer_add_parser.add_argument(
        "--auto-install-deps",
        action="store_true",
        default=False,
        help="Automatically install missing system packages via apt-get/dnf (system mode only).",
    )
    peer_add_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite an existing regular file at --output.",
    )

    # peer remove
    peer_remove_parser = peer_sub.add_parser(
        "remove",
        parents=[common_parent],
        help="Remove a managed WireGuard peer.",
        description="Remove a managed peer block and its stored client config.",
    )
    peer_remove_parser.add_argument(
        "name",
        nargs="?",
        default=None,
        help="Managed peer name to remove (required in --non-interactive).",
    )
    peer_remove_parser.add_argument(
        "--yes",
        action="store_true",
        default=False,
        help="Confirm peer removal without prompt (required in --non-interactive).",
    )

    # peer list
    peer_sub.add_parser(
        "list",
        parents=[common_parent],
        help="List configured peers.",
        description="Display managed and unmanaged peers as a 7-bit ASCII table.",
    )

    # peer show
    peer_show_parser = peer_sub.add_parser(
        "show",
        parents=[common_parent],
        help="Display a peer configuration.",
        description="Display a managed peer client configuration (masked by default).",
    )
    peer_show_parser.add_argument(
        "name",
        nargs="?",
        default=None,
        help="Managed peer name to inspect (required in --non-interactive).",
    )
    peer_show_parser.add_argument(
        "--reveal-secrets",
        action="store_true",
        default=False,
        help="Display plaintext PrivateKey and PresharedKey.",
    )

    # peer qr
    peer_qr_parser = peer_sub.add_parser(
        "qr",
        parents=[common_parent],
        help="Render terminal QR code for a stored peer.",
        description="Render terminal QR code via qrencode stdin pipe for a stored peer.",
    )
    peer_qr_parser.add_argument(
        "name",
        nargs="?",
        default=None,
        help="Managed peer name to render as QR code (required in --non-interactive).",
    )
    peer_qr_parser.add_argument(
        "--qr-format",
        choices=("auto", "utf8", "ascii"),
        default=QrFormat.AUTO.value,
        help="Terminal QR output encoding (auto, utf8, ascii; default: auto).",
    )
    peer_qr_parser.add_argument(
        "--auto-install-deps",
        action="store_true",
        default=False,
        help="Automatically install missing qrencode via apt-get/dnf (system mode only).",
    )

    return root_parser, peer_parser


def build_parser(
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> argparse.ArgumentParser:
    """Build the wg-setup CLI ArgumentParser with injected stdout/stderr."""
    root_parser, _ = _create_parsers(stdout=stdout, stderr=stderr)
    return root_parser


def _validate_global_cli_args(ns: argparse.Namespace) -> tuple[str | None, str]:
    """Validate --config-dir and --interface before building ExecutionContext."""
    config_dir: str | None = None
    if hasattr(ns, "config_dir"):
        raw_cfg = ns.config_dir
        if not isinstance(raw_cfg, str) or not raw_cfg or not raw_cfg.strip():
            raise ValidationError("Invalid --config-dir: must not be empty or whitespace only.")
        if _has_control_char(raw_cfg):
            raise ValidationError("Invalid --config-dir: contains forbidden control characters.")
        config_dir = raw_cfg

    if hasattr(ns, "interface"):
        interface_name = validate_interface_name(ns.interface)
    else:
        interface_name = DEFAULT_INTERFACE

    return config_dir, interface_name


def _validate_common_peer_policy_args(ns: argparse.Namespace) -> None:
    """Validate and normalize optional --tunnel-mode, --allowed-ips, --dns, --keepalive CLI values."""
    if ns.tunnel_mode is not None:
        try:
            ns.tunnel_mode = TunnelMode(ns.tunnel_mode)
        except ValueError as exc:
            raise ValidationError("Invalid tunnel mode: expected 'full' or 'split'.") from exc
    if ns.allowed_ips is not None:
        ns.allowed_ips = (
            validate_allowed_ips_csv(ns.allowed_ips)
            if isinstance(ns.allowed_ips, str)
            else list(ns.allowed_ips)
        )
    if ns.dns is not None:
        ns._normalized_dns = (
            validate_dns_csv(ns.dns) if isinstance(ns.dns, str) else ns.dns
        )
    else:
        ns._normalized_dns = UNSET
    if ns.keepalive is not None:
        ns.keepalive = validate_keepalive(ns.keepalive)


def _resolve_dns_field(ns: argparse.Namespace) -> list[str] | None | _UnsetType:
    """Return UNSET when --dns was omitted, None for 'none', or normalized IP list."""
    if hasattr(ns, "_normalized_dns"):
        return ns._normalized_dns  # type: ignore[no-any-return]
    if ns.dns is None:
        return UNSET
    return validate_dns_csv(ns.dns) if isinstance(ns.dns, str) else ns.dns


def _validate_cli_command(ns: argparse.Namespace, ctx: ExecutionContext) -> None:
    """Perform early CLI input validation prior to host checks or loading server config."""
    command = getattr(ns, "command", None)
    if command is None:
        if ctx.non_interactive:
            raise ValidationError(
                "Standalone 'wg-setup' menu requires interactive mode and cannot be used with --non-interactive."
            )
        return

    if command == "init":
        if ns.endpoint is not None:
            ns.endpoint = validate_endpoint(ns.endpoint)
        if ns.port is not None:
            ns.port = validate_port(ns.port, "port")
        if ns.subnet is not None:
            ns.subnet = str(validate_ipv4_subnet(ns.subnet))
        if ns.ipv6_subnet is not None:
            ns.ipv6_subnet = str(validate_ipv6_subnet(ns.ipv6_subnet))
        _validate_common_peer_policy_args(ns)
        if ns.ssh_ports is not None:
            ns.ssh_ports = tuple(validate_ssh_ports(ns.ssh_ports))
        effective_init_mode = (
            ns.tunnel_mode
            if ns.tunnel_mode is not None
            else (TunnelMode.FULL if ctx.non_interactive else None)
        )
        if effective_init_mode == TunnelMode.FULL and ns.allowed_ips is not None:
            raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
        return

    if command == "peer":
        peer_action = getattr(ns, "peer_action", None)
        if peer_action == "add":
            if ns.name is not None:
                ns.name = validate_peer_name(ns.name)
            _validate_common_peer_policy_args(ns)
            if ns.tunnel_mode == TunnelMode.FULL and ns.allowed_ips is not None:
                raise ValidationError("AllowedIPs cannot be specified when tunnel mode is 'full'.")
            resolve_qrencode_format(ns.qr_format, stdout=ctx.stdout, env=ctx.env)
            if ns.output_path is not None:
                ns.output_path = validate_output_path_syntax(ns.output_path)
            if ctx.non_interactive:
                if ns.name is None:
                    raise ValidationError("Peer name is required in --non-interactive mode.")
                if ns.store_client_key is False and not bool(ns.qr) and ns.output_path is None:
                    raise ValidationError(
                        "In --non-interactive mode with --no-store-client-key, specify --qr or --output."
                    )
            return

        if peer_action == "remove":
            if ns.name is not None:
                ns.name = validate_peer_name(ns.name)
            if ctx.non_interactive:
                if ns.name is None:
                    raise ValidationError("Peer name is required in --non-interactive mode.")
                if not bool(ns.yes):
                    raise ValidationError("Non-interactive 'peer remove' requires --yes.")
            return

        if peer_action == "list":
            return

        if peer_action == "show":
            if ns.name is not None:
                ns.name = validate_peer_name(ns.name)
            if ctx.non_interactive and ns.name is None:
                raise ValidationError("Peer name is required in --non-interactive mode.")
            return

        if peer_action == "qr":
            if ns.name is not None:
                ns.name = validate_peer_name(ns.name)
            resolve_qrencode_format(ns.qr_format, stdout=ctx.stdout, env=ctx.env)
            if ctx.non_interactive and ns.name is None:
                raise ValidationError("Peer name is required in --non-interactive mode.")
            return


def _enforce_non_tty_stdin_guard(
    ns: argparse.Namespace,
    ctx: ExecutionContext,
    io_obj: PromptIO,
) -> None:
    """Block non-TTY stdin without --non-interactive except safe read-only commands."""
    if ctx.non_interactive or io_obj.is_stdin_tty():
        return

    command = getattr(ns, "command", None)
    peer_action = getattr(ns, "peer_action", None)
    if command == "peer":
        if peer_action == "list":
            return
        if peer_action == "show":
            if getattr(ns, "name", None) is not None and not bool(getattr(ns, "reveal_secrets", False)):
                return
            if getattr(ns, "reveal_secrets", False):
                raise ValidationError(
                    "Option --reveal-secrets requires a TTY stdin or --non-interactive."
                )
            raise ValidationError(
                "Command 'peer show' without <name> requires a TTY stdin or --non-interactive."
            )
        if peer_action == "qr":
            if getattr(ns, "name", None) is not None:
                if ctx.dry_run or io_obj.is_stdout_tty():
                    return
                confirm_non_tty_qr_output(io_obj, non_interactive=False)
            raise ValidationError(
                "Command 'peer qr' without <name> requires a TTY stdin or --non-interactive."
            )

    raise ValidationError(
        "Non-TTY stdin detected without --non-interactive; interactive prompts cannot run."
    )


def _build_init_options(ns: argparse.Namespace) -> InitOptions:
    """Map parsed CLI namespace to non-interactive InitOptions."""
    return InitOptions(
        endpoint=ns.endpoint,
        port=ns.port if ns.port is not None else DEFAULT_PORT,
        subnet=ns.subnet if ns.subnet is not None else DEFAULT_IPV4_SUBNET,
        enable_ipv6=bool(ns.enable_ipv6),
        ipv6_subnet=ns.ipv6_subnet if ns.ipv6_subnet is not None else DEFAULT_IPV6_SUBNET,
        tunnel_mode=(
            TunnelMode(ns.tunnel_mode) if ns.tunnel_mode is not None else TunnelMode.FULL
        ),
        allowed_ips=list(ns.allowed_ips) if ns.allowed_ips is not None else None,
        dns=_resolve_dns_field(ns),
        use_psk=True if ns.use_psk is None else bool(ns.use_psk),
        keepalive=ns.keepalive if ns.keepalive is not None else DEFAULT_KEEPALIVE,
        store_client_key=True if ns.store_client_key is None else bool(ns.store_client_key),
        ssh_ports=tuple(ns.ssh_ports) if ns.ssh_ports is not None else (),
        enable_firewall=bool(ns.enable_firewall),
        auto_install_deps=bool(ns.auto_install_deps),
        force=bool(ns.force),
    )


def _build_init_overrides(ns: argparse.Namespace) -> InitOverrides:
    """Map parsed CLI namespace to interactive InitOverrides (UNSET triggers prompt)."""
    return InitOverrides(
        endpoint=ns.endpoint if ns.endpoint is not None else UNSET,
        port=ns.port if ns.port is not None else UNSET,
        subnet=ns.subnet if ns.subnet is not None else UNSET,
        enable_ipv6=True if ns.enable_ipv6 else UNSET,
        ipv6_subnet=ns.ipv6_subnet if ns.ipv6_subnet is not None else UNSET,
        tunnel_mode=(
            TunnelMode(ns.tunnel_mode) if ns.tunnel_mode is not None else UNSET
        ),
        allowed_ips=list(ns.allowed_ips) if ns.allowed_ips is not None else UNSET,
        dns=_resolve_dns_field(ns),
        use_psk=ns.use_psk if ns.use_psk is not None else UNSET,
        keepalive=ns.keepalive if ns.keepalive is not None else UNSET,
        store_client_key=ns.store_client_key if ns.store_client_key is not None else UNSET,
        ssh_ports=tuple(ns.ssh_ports) if ns.ssh_ports is not None else UNSET,
        enable_firewall=True if ns.enable_firewall else UNSET,
        auto_install_deps=True if ns.auto_install_deps else UNSET,
        force=True if ns.force else UNSET,
    )


def _build_peer_add_options(ns: argparse.Namespace) -> PeerAddOptions:
    """Map parsed CLI namespace to non-interactive PeerAddOptions."""
    return PeerAddOptions(
        name=ns.name,
        tunnel_mode=TunnelMode(ns.tunnel_mode) if ns.tunnel_mode is not None else None,
        allowed_ips=list(ns.allowed_ips) if ns.allowed_ips is not None else None,
        dns=_resolve_dns_field(ns),
        keepalive=ns.keepalive,
        use_psk=ns.use_psk,
        store_client_key=ns.store_client_key,
        output_path=ns.output_path,
        qr=bool(ns.qr),
        qr_format=QrFormat(ns.qr_format),
        auto_install_deps=bool(ns.auto_install_deps),
        force=bool(ns.force),
        print_stdout=False,
    )


def _build_peer_add_overrides(ns: argparse.Namespace) -> PeerAddOverrides:
    """Map parsed CLI namespace to interactive PeerAddOverrides."""
    return PeerAddOverrides(
        name=ns.name if ns.name is not None else UNSET,
        tunnel_mode=TunnelMode(ns.tunnel_mode) if ns.tunnel_mode is not None else UNSET,
        allowed_ips=list(ns.allowed_ips) if ns.allowed_ips is not None else UNSET,
        dns=_resolve_dns_field(ns),
        keepalive=ns.keepalive if ns.keepalive is not None else UNSET,
        use_psk=ns.use_psk if ns.use_psk is not None else UNSET,
        store_client_key=ns.store_client_key if ns.store_client_key is not None else UNSET,
        output_path=ns.output_path if ns.output_path is not None else UNSET,
        qr=True if ns.qr else UNSET,
        qr_format=QrFormat(ns.qr_format),
        auto_install_deps=True if ns.auto_install_deps else UNSET,
        force=True if ns.force else UNSET,
    )


def _dispatch_command(
    ns: argparse.Namespace,
    ctx: ExecutionContext,
    io_obj: PromptIO,
) -> int:
    """Execute the validated command in interactive or non-interactive mode."""
    command = getattr(ns, "command", None)
    if command is None:
        return int(run_interactive_menu(ctx, io=io_obj))

    if command == "init":
        if ctx.non_interactive:
            run_init(ctx, _build_init_options(ns))
        else:
            run_interactive_init(ctx, overrides=_build_init_overrides(ns), io=io_obj, from_menu=False)
        return int(ExitCode.OK)

    peer_action = getattr(ns, "peer_action", None)
    if peer_action == "add":
        if ctx.non_interactive:
            run_peer_add(ctx, _build_peer_add_options(ns))
        else:
            run_interactive_peer_add(
                ctx,
                overrides=_build_peer_add_overrides(ns),
                io=io_obj,
                from_menu=False,
            )
        return int(ExitCode.OK)

    if peer_action == "remove":
        if ctx.non_interactive:
            run_peer_remove(ctx, PeerRemoveOptions(name=ns.name, yes=bool(ns.yes)))
        else:
            run_interactive_peer_remove(
                ctx,
                name=ns.name,
                yes=bool(ns.yes),
                io=io_obj,
                from_menu=False,
            )
        return int(ExitCode.OK)

    if peer_action == "list":
        run_peer_list(ctx)
        return int(ExitCode.OK)

    if peer_action == "show":
        if ctx.non_interactive or not io_obj.is_stdin_tty():
            run_peer_show(ctx, ns.name, reveal_secrets=bool(ns.reveal_secrets))
        else:
            run_interactive_peer_show(
                ctx,
                name=ns.name,
                reveal_secrets=bool(ns.reveal_secrets),
                io=io_obj,
                from_menu=False,
            )
        return int(ExitCode.OK)

    if peer_action == "qr":
        if ctx.non_interactive or not io_obj.is_stdin_tty():
            run_peer_qr(
                ctx,
                PeerQrOptions(
                    name=ns.name,
                    qr_format=QrFormat(ns.qr_format),
                    auto_install_deps=bool(ns.auto_install_deps),
                ),
            )
        else:
            run_interactive_peer_qr(
                ctx,
                name=ns.name,
                qr_format=QrFormat(ns.qr_format),
                auto_install_deps=bool(ns.auto_install_deps),
                io=io_obj,
                from_menu=False,
            )
        return int(ExitCode.OK)

    raise ValidationError("Unsupported CLI command.")


def _write_err(
    err_stream: TextIO,
    message: str,
    *,
    tracked_secrets: Sequence[str] = (),
) -> None:
    """Write a single-line 7-bit ASCII redacted [ERR] message to stderr."""
    safe_msg = _sanitize_error_message(message, extra_secrets=tracked_secrets)
    prefix = "" if safe_msg.startswith("[ERR] ") else "[ERR] "
    err_stream.write(f"{prefix}{safe_msg}\n")
    err_stream.flush()


def main(
    argv: Sequence[str] | None = None,
    *,
    system: SystemAdapter | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    env: Mapping[str, str] | None = None,
    stdin_is_tty: bool | None = None,
    stdout_is_tty: bool | None = None,
) -> int:
    """CLI entrypoint returning standardized integer exit codes without leaking secrets."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    env_map = dict(os.environ) if env is None else dict(env)
    ctx_ref: ExecutionContext | None = None

    try:
        root_parser, peer_parser = _create_parsers(stdout=out_stream, stderr=err_stream)
        arg_list = list(argv) if argv is not None else None
        ns = root_parser.parse_args(arg_list)

        config_dir, interface_name = _validate_global_cli_args(ns)

        if getattr(ns, "command", None) == "peer" and getattr(ns, "peer_action", None) is None:
            peer_parser.print_usage(err_stream)
            _write_err(
                err_stream,
                "Missing peer action (choose from: add, remove, list, show, qr).",
            )
            return int(ExitCode.USAGE_ERROR)

        ctx = ExecutionContext.create(
            config_dir=config_dir,
            interface_name=interface_name,
            non_interactive=bool(getattr(ns, "non_interactive", False)),
            dry_run=bool(getattr(ns, "dry_run", False)),
            output_only=bool(getattr(ns, "output_only", False)),
            system=system,
            stdout=out_stream,
            stderr=err_stream,
            env=env_map,
        )
        ctx_ref = ctx
        io_obj = PromptIO.from_context(
            ctx,
            stdin=in_stream,
            stdin_is_tty=stdin_is_tty,
            stdout_is_tty=stdout_is_tty,
        )

        _enforce_non_tty_stdin_guard(ns, ctx, io_obj)
        _validate_cli_command(ns, ctx)
        return _dispatch_command(ns, ctx, io_obj)

    except SystemExit as exc:
        code = exc.code
        tracked = ctx_ref._tracked_secrets if ctx_ref is not None else ()
        if code is None:
            return int(ExitCode.OK)
        if isinstance(code, int):
            return int(code)
        if isinstance(code, str) and code:
            _write_err(err_stream, code, tracked_secrets=tracked)
        return int(ExitCode.RUNTIME_ERROR)
    except KeyboardInterrupt:
        tracked = ctx_ref._tracked_secrets if ctx_ref is not None else ()
        _write_err(err_stream, "Operation cancelled by user (SIGINT).", tracked_secrets=tracked)
        return int(ExitCode.SIGINT)
    except WgSetupError as exc:
        tracked = ctx_ref._tracked_secrets if ctx_ref is not None else ()
        _write_err(
            err_stream,
            exc.message or type(exc).__name__,
            tracked_secrets=tracked,
        )
        return int(exc.exit_code)
    except Exception as exc:
        tracked = ctx_ref._tracked_secrets if ctx_ref is not None else ()
        _write_err(
            err_stream,
            str(exc) or type(exc).__name__,
            tracked_secrets=tracked,
        )
        return int(ExitCode.RUNTIME_ERROR)
