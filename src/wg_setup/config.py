"""WireGuard server and client configuration parser, renderer, SSOT resolver, and stripper."""

from __future__ import annotations

from collections.abc import Sequence
from ipaddress import IPv6Address, ip_interface, ip_network
from pathlib import Path
import re

from .crypto import atomic_write_secure_file, is_valid_wg_key, read_secure_file, redact_config_text
from .models import (
    ClientConfig,
    ConflictError,
    DEFAULT_INTERFACE,
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    NOT_STORED_SECRET_VALUE,
    PeerConfig,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    ValidationError,
    _has_control_char,
    format_endpoint_address,
    validate_allowed_ips_csv,
    validate_dns_csv,
    validate_endpoint,
    validate_interface_name,
    validate_ipv6_subnet,
    validate_keepalive,
    validate_no_ini_or_control_chars,
    validate_peer_name,
    validate_port,
)

WG_SETUP_HEADER_KEYS: tuple[str, ...] = (
    "WG_SETUP_VERSION",
    "WG_SETUP_TUNNEL_MODE",
    "WG_SETUP_ALLOWED_IPS",
    "WG_SETUP_DNS",
    "WG_SETUP_ENDPOINT",
    "WG_SETUP_CLIENT_DIR",
    "WG_SETUP_USE_PSK",
    "WG_SETUP_KEEPALIVE",
    "WG_SETUP_STORE_CLIENT_KEY",
    "WG_SETUP_IPV6_SUBNET",
)

WG_QUICK_STRIP_KEYS: frozenset[str] = frozenset(
    {
        "address",
        "dns",
        "mtu",
        "table",
        "preup",
        "postup",
        "predown",
        "postdown",
        "saveconfig",
    }
)

__all__ = [
    "WG_SETUP_HEADER_KEYS",
    "WG_QUICK_STRIP_KEYS",
    "parse_server_config",
    "render_server_config",
    "render_client_config",
    "resolve_peer_allowed_ips",
    "build_client_config_from_server",
    "mask_client_config",
    "load_server_config_file",
    "save_server_config_file",
    "load_client_config_file",
    "save_client_config_file",
    "strip_wg_quick_directives",
]

_HEADER_KEY_SET: frozenset[str] = frozenset(WG_SETUP_HEADER_KEYS)
_ASCII_DIGITS_RE = re.compile(r"[0-9]+", re.ASCII)
_UNSET = object()

_STATE_BEFORE_INTERFACE = "BEFORE_INTERFACE"
_STATE_IN_INTERFACE = "IN_INTERFACE"
_STATE_IN_MANAGED_PEER_BEFORE_SECTION = "IN_MANAGED_PEER_BEFORE_SECTION"
_STATE_IN_MANAGED_PEER = "IN_MANAGED_PEER"
_STATE_IN_UNMANAGED_PEER = "IN_UNMANAGED_PEER"
_STATE_AFTER_PEER = "AFTER_PEER"


def _safe_source_label(source_path: str | Path | None) -> str | None:
    """Return a sanitized source path label safe for exception messages."""
    if source_path is None:
        return None
    raw = str(source_path)
    if not raw or _has_control_char(raw):
        return "<config>"
    return raw


def _conflict(
    message: str,
    *,
    line_no: int | None = None,
    source_label: str | None = None,
) -> ConflictError:
    """Construct a ConflictError with safe location context and without raw line data."""
    parts: list[str] = []
    if source_label is not None:
        parts.append(f"file: {source_label}")
    if line_no is not None:
        parts.append(f"line {line_no}")
    if parts:
        return ConflictError(f"{message} ({', '.join(parts)}).")
    return ConflictError(f"{message}.")


def _has_disallowed_line_control(value: str) -> bool:
    """Return True if value contains control characters other than horizontal tab."""
    for ch in value:
        if ch == "\t":
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
    return False


def _split_lines_preserving_controls(text: str) -> list[str]:
    """Split text on CR/LF boundaries without splitting on other C0/Unicode line chars."""
    if text == "":
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if normalized.endswith("\n"):
        lines.pop()
    return lines


def _dedupe_append(target: list[str], seen: set[str], value: str) -> None:
    """Append value to target only if not previously seen."""
    if value not in seen:
        seen.add(value)
        target.append(value)


def _validate_interface_address_csv(
    value: str,
    *,
    as_conflict: bool,
    line_no: int | None = None,
    source_label: str | None = None,
) -> list[str]:
    """Validate comma-separated WireGuard interface addresses using ip_interface."""
    if not isinstance(value, str) or value == "":
        msg = "Invalid Address in [Interface]: must not be empty"
        if as_conflict:
            raise _conflict(msg, line_no=line_no, source_label=source_label)
        raise ValidationError(f"{msg}.")

    result: list[str] = []
    seen: set[str] = set()
    for raw_tok in value.split(","):
        tok = raw_tok.strip()
        if tok == "":
            msg = "Invalid Address: empty address token is not allowed"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")
        if "%" in tok:
            msg = "Invalid Address: IPv6 zone ID is not allowed"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")
        try:
            validate_no_ini_or_control_chars(tok, "Address")
            iface_addr = ip_interface(tok)
        except (ValidationError, ValueError) as exc:
            msg = "Invalid Address: must be a valid IPv4/IPv6 interface address"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label) from exc
            raise ValidationError(f"{msg}.") from exc
        _dedupe_append(result, seen, str(iface_addr))
    return result


def _validate_peer_allowed_ips_tokens(
    value: str,
    *,
    strict_cidr: bool,
    as_conflict: bool,
    line_no: int | None = None,
    source_label: str | None = None,
) -> list[str]:
    """Parse comma-separated peer AllowedIPs with strict or non-strict ip_network."""
    if not isinstance(value, str) or value == "":
        msg = "Invalid AllowedIPs in [Peer]: must not be empty"
        if as_conflict:
            raise _conflict(msg, line_no=line_no, source_label=source_label)
        raise ValidationError(f"{msg}.")

    result: list[str] = []
    seen: set[str] = set()
    for raw_tok in value.split(","):
        tok = raw_tok.strip()
        if tok == "":
            msg = "Invalid AllowedIPs in [Peer]: empty CIDR token is not allowed"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")
        if "%" in tok:
            msg = "Invalid AllowedIPs in [Peer]: IPv6 zone ID is not allowed"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")
        try:
            validate_no_ini_or_control_chars(tok, "AllowedIPs")
            net = ip_network(tok, strict=strict_cidr)
        except (ValidationError, ValueError) as exc:
            msg = "Invalid AllowedIPs in [Peer]: contains invalid CIDR"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label) from exc
            raise ValidationError(f"{msg}.") from exc
        _dedupe_append(result, seen, str(net))
    return result


def _validate_peer_endpoint(
    value: str,
    *,
    as_conflict: bool,
    line_no: int | None = None,
    source_label: str | None = None,
) -> str:
    """Validate a WireGuard [Peer] Endpoint value formatted as host:port or [ipv6]:port."""
    if not isinstance(value, str) or value == "":
        msg = "Invalid Endpoint in [Peer]: must not be empty"
        if as_conflict:
            raise _conflict(msg, line_no=line_no, source_label=source_label)
        raise ValidationError(f"{msg}.")

    for ch in value:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or ch in "#;=" or ch.isspace():
            msg = "Invalid Endpoint in [Peer]: contains forbidden characters"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")

    if "%" in value:
        msg = "Invalid Endpoint in [Peer]: IPv6 zone ID is not allowed"
        if as_conflict:
            raise _conflict(msg, line_no=line_no, source_label=source_label)
        raise ValidationError(f"{msg}.")

    if value.startswith("["):
        if "]:" not in value:
            msg = "Invalid Endpoint in [Peer]: malformed bracketed IPv6 endpoint"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")
        host_part, port_part = value[1:].split("]:", 1)
        if not host_part or "[" in host_part or "]" in host_part:
            msg = "Invalid Endpoint in [Peer]: malformed IPv6 host"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label)
            raise ValidationError(f"{msg}.")
        try:
            IPv6Address(host_part)
            return format_endpoint_address(host_part, validate_port(port_part, "Endpoint port"))
        except (ValidationError, ValueError) as exc:
            msg = "Invalid Endpoint in [Peer]: invalid IPv6 host or port"
            if as_conflict:
                raise _conflict(msg, line_no=line_no, source_label=source_label) from exc
            raise ValidationError(f"{msg}.") from exc

    if "[" in value or "]" in value or ":" not in value:
        msg = "Invalid Endpoint in [Peer]: expected host:port or [ipv6]:port"
        if as_conflict:
            raise _conflict(msg, line_no=line_no, source_label=source_label)
        raise ValidationError(f"{msg}.")

    host_part, port_part = value.rsplit(":", 1)
    try:
        return format_endpoint_address(host_part, validate_port(port_part, "Endpoint port"))
    except ValidationError as exc:
        msg = "Invalid Endpoint in [Peer]: invalid endpoint host or port"
        if as_conflict:
            raise _conflict(msg, line_no=line_no, source_label=source_label) from exc
        raise ValidationError(f"{msg}.") from exc


def _validate_mtu(mtu: int) -> int:
    """Validate optional client MTU integer (1..65535, rejecting bool)."""
    if isinstance(mtu, bool) or not isinstance(mtu, int) or not (1 <= mtu <= 65535):
        raise ValidationError("Invalid MTU: must be an integer between 1 and 65535.")
    return mtu


def _parse_header_comment(
    comment_body: str,
    *,
    line_no: int,
    source_label: str | None,
    metadata: ServerMetadata,
    seen_header_keys: set[str],
) -> None:
    """Parse and validate one # WG_SETUP_* header line into metadata."""
    if "=" not in comment_body:
        raise _conflict(
            "Malformed WG_SETUP metadata header: missing '='",
            line_no=line_no,
            source_label=source_label,
        )

    key_raw, val_raw = comment_body.split("=", 1)
    key = key_raw.strip()
    val = val_raw.strip()

    if key not in _HEADER_KEY_SET:
        raise _conflict(
            "Unknown WG_SETUP metadata header key",
            line_no=line_no,
            source_label=source_label,
        )
    if key in seen_header_keys:
        raise _conflict(
            f"Duplicate {key} metadata header",
            line_no=line_no,
            source_label=source_label,
        )
    seen_header_keys.add(key)

    if key == "WG_SETUP_VERSION":
        if _ASCII_DIGITS_RE.fullmatch(val) is None or int(val, 10) != 1:
            raise _conflict(
                "Invalid WG_SETUP_VERSION metadata value",
                line_no=line_no,
                source_label=source_label,
            )
        metadata.version = 1
    elif key == "WG_SETUP_TUNNEL_MODE":
        if val not in (TunnelMode.FULL.value, TunnelMode.SPLIT.value):
            raise _conflict(
                "Invalid WG_SETUP_TUNNEL_MODE metadata value",
                line_no=line_no,
                source_label=source_label,
            )
        metadata.tunnel_mode = TunnelMode(val)
    elif key == "WG_SETUP_ALLOWED_IPS":
        try:
            metadata.allowed_ips = validate_allowed_ips_csv(val)
        except ValidationError as exc:
            raise _conflict(
                "Invalid WG_SETUP_ALLOWED_IPS metadata value",
                line_no=line_no,
                source_label=source_label,
            ) from exc
    elif key == "WG_SETUP_DNS":
        try:
            metadata.dns = validate_dns_csv(val)
        except ValidationError as exc:
            raise _conflict(
                "Invalid WG_SETUP_DNS metadata value",
                line_no=line_no,
                source_label=source_label,
            ) from exc
    elif key == "WG_SETUP_ENDPOINT":
        if val == "":
            metadata.endpoint = ""
        else:
            try:
                metadata.endpoint = validate_endpoint(val)
            except ValidationError as exc:
                raise _conflict(
                    "Invalid WG_SETUP_ENDPOINT metadata value",
                    line_no=line_no,
                    source_label=source_label,
                ) from exc
    elif key == "WG_SETUP_CLIENT_DIR":
        if val == "":
            metadata.client_dir = ""
        else:
            if _has_control_char(val) or not val.strip():
                raise _conflict(
                    "Invalid WG_SETUP_CLIENT_DIR metadata value",
                    line_no=line_no,
                    source_label=source_label,
                )
            metadata.client_dir = val
    elif key == "WG_SETUP_USE_PSK":
        if val == "true":
            metadata.use_psk = True
        elif val == "false":
            metadata.use_psk = False
        else:
            raise _conflict(
                "Invalid WG_SETUP_USE_PSK metadata value",
                line_no=line_no,
                source_label=source_label,
            )
    elif key == "WG_SETUP_KEEPALIVE":
        try:
            metadata.keepalive = validate_keepalive(val)
        except ValidationError as exc:
            raise _conflict(
                "Invalid WG_SETUP_KEEPALIVE metadata value",
                line_no=line_no,
                source_label=source_label,
            ) from exc
    elif key == "WG_SETUP_STORE_CLIENT_KEY":
        if val == "true":
            metadata.store_client_key = True
        elif val == "false":
            metadata.store_client_key = False
        else:
            raise _conflict(
                "Invalid WG_SETUP_STORE_CLIENT_KEY metadata value",
                line_no=line_no,
                source_label=source_label,
            )
    elif key == "WG_SETUP_IPV6_SUBNET":
        if val.lower() == "none":
            metadata.ipv6_subnet = None
        else:
            try:
                metadata.ipv6_subnet = str(validate_ipv6_subnet(val))
            except ValidationError as exc:
                raise _conflict(
                    "Invalid WG_SETUP_IPV6_SUBNET metadata value",
                    line_no=line_no,
                    source_label=source_label,
                ) from exc


def _parse_peer_marker(
    comment_body: str,
    *,
    line_no: int,
    source_label: str | None,
) -> tuple[str, str] | None:
    """Detect and validate # BEGIN_PEER / # END_PEER markers."""
    for kind, prefix in (("BEGIN", "BEGIN_PEER"), ("END", "END_PEER")):
        if comment_body == prefix or (
            comment_body.startswith(prefix) and comment_body[len(prefix)] in (" ", "\t", ":", "=")
        ):
            peer_name = comment_body[len(prefix) :].strip()
            if not peer_name:
                raise _conflict(
                    f"Malformed {prefix} marker: missing peer name",
                    line_no=line_no,
                    source_label=source_label,
                )
            try:
                validate_peer_name(peer_name)
            except ValidationError as exc:
                raise _conflict(
                    f"Invalid peer name in {prefix} marker",
                    line_no=line_no,
                    source_label=source_label,
                ) from exc
            return (kind, peer_name)
    return None


def _split_key_value(
    stripped_line: str,
    *,
    line_no: int,
    source_label: str | None,
) -> tuple[str, str]:
    """Split a stripped INI directive line into non-empty (key, value)."""
    if "=" not in stripped_line:
        raise _conflict(
            "Invalid INI directive syntax: missing '='",
            line_no=line_no,
            source_label=source_label,
        )
    key_raw, val_raw = stripped_line.split("=", 1)
    key = key_raw.strip()
    val = val_raw.strip()
    if not key:
        raise _conflict(
            "Invalid INI directive syntax: empty key",
            line_no=line_no,
            source_label=source_label,
        )
    return key, val


class _PeerParseBuffer:
    """Mutable accumulator for a managed or unmanaged [Peer] block during parsing."""

    def __init__(
        self,
        *,
        managed: bool,
        name: str | None = None,
        raw_lines: list[str] | None = None,
    ) -> None:
        self.managed = managed
        self.name = name
        self.public_key: str = ""
        self.preshared_key: str | None = None
        self.allowed_ips: list[str] = []
        self.allowed_ips_seen: set[str] = set()
        self.persistent_keepalive: int | None = None
        self.endpoint: str | None = None
        self.extra_lines: list[str] = []
        self.raw_lines: list[str] = list(raw_lines) if raw_lines is not None else []
        self.saw_public_key = False
        self.public_key_line: int | None = None
        self.saw_preshared_key = False
        self.saw_allowed_ips = False
        self.saw_keepalive = False
        self.saw_endpoint = False

    def apply_directive(
        self,
        raw_line: str,
        stripped_line: str,
        *,
        line_no: int,
        source_label: str | None,
    ) -> None:
        key, val = _split_key_value(stripped_line, line_no=line_no, source_label=source_label)
        lower_key = key.lower()

        if lower_key == "publickey":
            if self.saw_public_key:
                raise _conflict(
                    "Duplicate PublicKey in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                )
            if not is_valid_wg_key(val):
                raise _conflict(
                    "Invalid PublicKey in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                )
            self.public_key = val
            self.saw_public_key = True
            self.public_key_line = line_no
        elif lower_key == "presharedkey":
            if self.saw_preshared_key:
                raise _conflict(
                    "Duplicate PresharedKey in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                )
            if not is_valid_wg_key(val):
                raise _conflict(
                    "Invalid PresharedKey in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                )
            self.preshared_key = val
            self.saw_preshared_key = True
        elif lower_key == "allowedips":
            parsed_cidrs = _validate_peer_allowed_ips_tokens(
                val,
                strict_cidr=self.managed,
                as_conflict=True,
                line_no=line_no,
                source_label=source_label,
            )
            for cidr in parsed_cidrs:
                _dedupe_append(self.allowed_ips, self.allowed_ips_seen, cidr)
            self.saw_allowed_ips = True
        elif lower_key == "persistentkeepalive":
            if self.saw_keepalive:
                raise _conflict(
                    "Duplicate PersistentKeepalive in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                )
            try:
                self.persistent_keepalive = validate_keepalive(val)
            except ValidationError as exc:
                raise _conflict(
                    "Invalid PersistentKeepalive in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                ) from exc
            self.saw_keepalive = True
        elif lower_key == "endpoint":
            if self.saw_endpoint:
                raise _conflict(
                    "Duplicate Endpoint in [Peer]",
                    line_no=line_no,
                    source_label=source_label,
                )
            self.endpoint = _validate_peer_endpoint(
                val,
                as_conflict=True,
                line_no=line_no,
                source_label=source_label,
            )
            self.saw_endpoint = True
        elif self.managed and lower_key == "privatekey":
            raise _conflict(
                "Unexpected PrivateKey in [Peer]",
                line_no=line_no,
                source_label=source_label,
            )
        elif self.managed:
            self.extra_lines.append(raw_line)

    def finalize(self, *, line_no: int | None, source_label: str | None) -> PeerConfig:
        if not self.saw_public_key:
            raise _conflict(
                "Missing required PublicKey in [Peer]",
                line_no=line_no,
                source_label=source_label,
            )
        if self.managed and not self.saw_allowed_ips:
            raise _conflict(
                "Missing required AllowedIPs in managed [Peer]",
                line_no=line_no,
                source_label=source_label,
            )
        if not self.managed:
            while self.raw_lines and self.raw_lines[-1].strip() == "":
                self.raw_lines.pop()
        return PeerConfig(
            public_key=self.public_key,
            name=self.name,
            managed=self.managed,
            preshared_key=self.preshared_key,
            allowed_ips=list(self.allowed_ips),
            persistent_keepalive=self.persistent_keepalive,
            endpoint=self.endpoint,
            extra_lines=list(self.extra_lines),
            raw_lines=list(self.raw_lines),
        )


def parse_server_config(
    text: str,
    *,
    interface_name: str = DEFAULT_INTERFACE,
    source_path: str | Path | None = None,
    require_metadata: bool = False,
) -> ServerConfig:
    """Parse a WireGuard <iface>.conf SSOT file using a line-based state machine."""
    valid_iface = validate_interface_name(interface_name)
    if not isinstance(text, str):
        raise ValidationError("Invalid server config text: expected a string.")

    source_label = _safe_source_label(source_path)
    lines = _split_lines_preserving_controls(text)

    metadata = ServerMetadata()
    seen_header_keys: set[str] = set()

    addresses: list[str] = []
    addresses_seen: set[str] = set()
    listen_port: int | None = None
    private_key: str = ""
    saw_listen_port = False
    saw_private_key = False
    post_up: list[str] = []
    post_down: list[str] = []
    extra_interface_lines: list[str] = []

    peers: list[PeerConfig] = []
    managed_peer_names: set[str] = set()
    seen_public_keys: set[str] = set()

    def _append_finalized_peer(buf: _PeerParseBuffer, *, fallback_line_no: int | None) -> None:
        peer_cfg = buf.finalize(line_no=fallback_line_no, source_label=source_label)
        if peer_cfg.public_key in seen_public_keys:
            raise _conflict(
                "Duplicate PublicKey across [Peer] blocks",
                line_no=buf.public_key_line if buf.public_key_line is not None else fallback_line_no,
                source_label=source_label,
            )
        seen_public_keys.add(peer_cfg.public_key)
        peers.append(peer_cfg)

    state = _STATE_BEFORE_INTERFACE
    pending_comments: list[str] = []
    saw_blank = False
    current_peer: _PeerParseBuffer | None = None
    current_peer_start_line: int | None = None

    for line_no, line in enumerate(lines, start=1):
        if _has_disallowed_line_control(line):
            raise _conflict(
                "Server config contains forbidden control characters",
                line_no=line_no,
                source_label=source_label,
            )

        stripped = line.strip()

        if stripped == "":
            if state == _STATE_IN_INTERFACE:
                if pending_comments:
                    if not saw_blank:
                        extra_interface_lines.extend(pending_comments)
                        pending_comments.clear()
                    else:
                        pending_comments.append(line)
                saw_blank = True
            elif state == _STATE_IN_UNMANAGED_PEER:
                assert current_peer is not None
                if pending_comments:
                    if not saw_blank:
                        current_peer.raw_lines.extend(pending_comments)
                        pending_comments.clear()
                        current_peer.raw_lines.append(line)
                    else:
                        pending_comments.append(line)
                else:
                    current_peer.raw_lines.append(line)
                saw_blank = True
            elif state == _STATE_AFTER_PEER:
                if pending_comments:
                    pending_comments.append(line)
            continue

        if stripped.startswith(("#", ";")):
            if stripped.startswith("#"):
                comment_body = stripped[1:].lstrip(" \t")
                if state == _STATE_BEFORE_INTERFACE and comment_body.startswith("WG_SETUP_"):
                    _parse_header_comment(
                        comment_body,
                        line_no=line_no,
                        source_label=source_label,
                        metadata=metadata,
                        seen_header_keys=seen_header_keys,
                    )
                    continue

                marker = _parse_peer_marker(
                    comment_body,
                    line_no=line_no,
                    source_label=source_label,
                )
                if marker is not None:
                    kind, peer_name = marker
                    if state == _STATE_BEFORE_INTERFACE:
                        raise _conflict(
                            "Peer marker encountered before [Interface] section",
                            line_no=line_no,
                            source_label=source_label,
                        )
                    if kind == "BEGIN":
                        if state in (_STATE_IN_MANAGED_PEER_BEFORE_SECTION, _STATE_IN_MANAGED_PEER):
                            raise _conflict(
                                "Nested BEGIN_PEER marker is not allowed",
                                line_no=line_no,
                                source_label=source_label,
                            )
                        if peer_name in managed_peer_names:
                            raise _conflict(
                                f"Duplicate managed peer name '{peer_name}'",
                                line_no=line_no,
                                source_label=source_label,
                            )
                        if state == _STATE_IN_INTERFACE:
                            if pending_comments:
                                extra_interface_lines.extend(
                                    c for c in pending_comments if c.strip() != ""
                                )
                                pending_comments.clear()
                        elif state == _STATE_IN_UNMANAGED_PEER:
                            assert current_peer is not None
                            if pending_comments:
                                current_peer.raw_lines.extend(pending_comments)
                                pending_comments.clear()
                            _append_finalized_peer(
                                current_peer,
                                fallback_line_no=current_peer_start_line,
                            )
                            current_peer = None
                        elif state == _STATE_AFTER_PEER:
                            if pending_comments:
                                extra_interface_lines.extend(
                                    c for c in pending_comments if c.strip() != ""
                                )
                                pending_comments.clear()

                        current_peer = _PeerParseBuffer(managed=True, name=peer_name)
                        current_peer_start_line = line_no
                        state = _STATE_IN_MANAGED_PEER_BEFORE_SECTION
                        saw_blank = False
                        continue

                    if state == _STATE_IN_MANAGED_PEER_BEFORE_SECTION:
                        raise _conflict(
                            "Managed peer block is missing a [Peer] section",
                            line_no=line_no,
                            source_label=source_label,
                        )
                    if state != _STATE_IN_MANAGED_PEER:
                        raise _conflict(
                            "Unmatched END_PEER marker",
                            line_no=line_no,
                            source_label=source_label,
                        )
                    assert current_peer is not None
                    if peer_name != current_peer.name:
                        raise _conflict(
                            "Mismatched END_PEER marker name",
                            line_no=line_no,
                            source_label=source_label,
                        )
                    _append_finalized_peer(current_peer, fallback_line_no=line_no)
                    managed_peer_names.add(peer_name)
                    current_peer = None
                    current_peer_start_line = None
                    state = _STATE_AFTER_PEER
                    pending_comments.clear()
                    saw_blank = False
                    continue

            if state == _STATE_BEFORE_INTERFACE:
                extra_interface_lines.append(line)
            elif state in (_STATE_IN_INTERFACE, _STATE_IN_UNMANAGED_PEER, _STATE_AFTER_PEER):
                pending_comments.append(line)
            elif state in (_STATE_IN_MANAGED_PEER_BEFORE_SECTION, _STATE_IN_MANAGED_PEER):
                assert current_peer is not None
                current_peer.extra_lines.append(line)
            continue

        if stripped.startswith("[") or (stripped.endswith("]") and "=" not in stripped):
            if not (stripped.startswith("[") and stripped.endswith("]")):
                raise _conflict(
                    "Malformed section header",
                    line_no=line_no,
                    source_label=source_label,
                )
            lower_sec = stripped.lower()
            if lower_sec == "[interface]":
                if state != _STATE_BEFORE_INTERFACE:
                    raise _conflict(
                        "Duplicate or misplaced [Interface] section",
                        line_no=line_no,
                        source_label=source_label,
                    )
                state = _STATE_IN_INTERFACE
                saw_blank = False
                continue

            if lower_sec == "[peer]":
                if state == _STATE_BEFORE_INTERFACE:
                    raise _conflict(
                        "[Peer] section encountered before [Interface]",
                        line_no=line_no,
                        source_label=source_label,
                    )
                if state == _STATE_IN_MANAGED_PEER_BEFORE_SECTION:
                    state = _STATE_IN_MANAGED_PEER
                    continue
                if state == _STATE_IN_MANAGED_PEER:
                    raise _conflict(
                        "Multiple [Peer] sections inside managed peer block",
                        line_no=line_no,
                        source_label=source_label,
                    )
                if state == _STATE_IN_UNMANAGED_PEER:
                    assert current_peer is not None
                    _append_finalized_peer(
                        current_peer,
                        fallback_line_no=current_peer_start_line,
                    )
                current_peer = _PeerParseBuffer(
                    managed=False,
                    name=None,
                    raw_lines=pending_comments + [line],
                )
                current_peer_start_line = line_no
                pending_comments.clear()
                state = _STATE_IN_UNMANAGED_PEER
                saw_blank = False
                continue

            raise _conflict(
                "Unknown section header in server config",
                line_no=line_no,
                source_label=source_label,
            )

        if state == _STATE_BEFORE_INTERFACE:
            raise _conflict(
                "Configuration directive encountered before [Interface]",
                line_no=line_no,
                source_label=source_label,
            )
        if state == _STATE_IN_MANAGED_PEER_BEFORE_SECTION:
            raise _conflict(
                "Configuration directive encountered before [Peer] inside managed peer block",
                line_no=line_no,
                source_label=source_label,
            )
        if state == _STATE_AFTER_PEER:
            raise _conflict(
                "Configuration directive encountered outside any section",
                line_no=line_no,
                source_label=source_label,
            )

        if state == _STATE_IN_INTERFACE:
            if pending_comments:
                extra_interface_lines.extend(c for c in pending_comments if c.strip() != "")
                pending_comments.clear()
            saw_blank = False
            key, val = _split_key_value(stripped, line_no=line_no, source_label=source_label)
            lower_key = key.lower()
            if lower_key == "address":
                for addr in _validate_interface_address_csv(
                    val,
                    as_conflict=True,
                    line_no=line_no,
                    source_label=source_label,
                ):
                    _dedupe_append(addresses, addresses_seen, addr)
            elif lower_key == "listenport":
                if saw_listen_port:
                    raise _conflict(
                        "Duplicate ListenPort in [Interface]",
                        line_no=line_no,
                        source_label=source_label,
                    )
                try:
                    listen_port = validate_port(val, "ListenPort")
                except ValidationError as exc:
                    raise _conflict(
                        "Invalid ListenPort in [Interface]",
                        line_no=line_no,
                        source_label=source_label,
                    ) from exc
                saw_listen_port = True
            elif lower_key == "privatekey":
                if saw_private_key:
                    raise _conflict(
                        "Duplicate PrivateKey in [Interface]",
                        line_no=line_no,
                        source_label=source_label,
                    )
                if not is_valid_wg_key(val):
                    raise _conflict(
                        "Invalid PrivateKey in [Interface]",
                        line_no=line_no,
                        source_label=source_label,
                    )
                private_key = val
                saw_private_key = True
            elif lower_key == "presharedkey":
                raise _conflict(
                    "Unexpected PresharedKey in [Interface]",
                    line_no=line_no,
                    source_label=source_label,
                )
            elif lower_key == "postup":
                if not val:
                    raise _conflict(
                        "Invalid PostUp in [Interface]: must not be empty",
                        line_no=line_no,
                        source_label=source_label,
                    )
                post_up.append(val)
            elif lower_key == "postdown":
                if not val:
                    raise _conflict(
                        "Invalid PostDown in [Interface]: must not be empty",
                        line_no=line_no,
                        source_label=source_label,
                    )
                post_down.append(val)
            else:
                extra_interface_lines.append(line)
            continue

        if state == _STATE_IN_MANAGED_PEER:
            assert current_peer is not None
            current_peer.apply_directive(line, stripped, line_no=line_no, source_label=source_label)
            continue

        if state == _STATE_IN_UNMANAGED_PEER:
            assert current_peer is not None
            if pending_comments:
                current_peer.raw_lines.extend(pending_comments)
                pending_comments.clear()
            saw_blank = False
            current_peer.raw_lines.append(line)
            current_peer.apply_directive(line, stripped, line_no=line_no, source_label=source_label)
            continue

    if state == _STATE_BEFORE_INTERFACE:
        raise _conflict("Missing required [Interface] section", source_label=source_label)
    if state in (_STATE_IN_MANAGED_PEER_BEFORE_SECTION, _STATE_IN_MANAGED_PEER):
        raise _conflict(
            "Unclosed BEGIN_PEER marker before end of file",
            line_no=current_peer_start_line,
            source_label=source_label,
        )
    if state == _STATE_IN_INTERFACE:
        if pending_comments:
            extra_interface_lines.extend(c for c in pending_comments if c.strip() != "")
            pending_comments.clear()
    elif state == _STATE_IN_UNMANAGED_PEER:
        assert current_peer is not None
        if pending_comments:
            current_peer.raw_lines.extend(pending_comments)
            pending_comments.clear()
        _append_finalized_peer(
            current_peer,
            fallback_line_no=current_peer_start_line,
        )
    elif state == _STATE_AFTER_PEER:
        if pending_comments:
            extra_interface_lines.extend(c for c in pending_comments if c.strip() != "")
            pending_comments.clear()

    if require_metadata:
        missing_headers = [k for k in WG_SETUP_HEADER_KEYS if k not in seen_header_keys]
        if missing_headers:
            raise _conflict(
                f"Missing required WG_SETUP metadata header(s): {', '.join(missing_headers)}",
                source_label=source_label,
            )

    if not saw_private_key:
        raise _conflict("Missing required PrivateKey in [Interface]", source_label=source_label)
    if not saw_listen_port or listen_port is None:
        raise _conflict("Missing required ListenPort in [Interface]", source_label=source_label)

    return ServerConfig(
        interface_name=valid_iface,
        addresses=addresses,
        listen_port=listen_port,
        private_key=private_key,
        post_up=post_up,
        post_down=post_down,
        extra_interface_lines=extra_interface_lines,
        metadata=metadata,
        peers=peers,
    )


def _validate_wg_key_or_placeholder(value: str, *, placeholder: str, field_label: str) -> str:
    """Validate a canonical WireGuard key or an explicit dry-run placeholder."""
    if not isinstance(value, str) or not (is_valid_wg_key(value) or value == placeholder):
        raise ValidationError(f"Invalid {field_label}: must be a valid WireGuard key.")
    return value


def _render_metadata_headers(metadata: ServerMetadata) -> list[str]:
    """Validate and render the 10 # WG_SETUP_* SSOT header lines in fixed order."""
    if not isinstance(metadata, ServerMetadata):
        raise ValidationError("Invalid ServerMetadata object.")
    if isinstance(metadata.version, bool) or metadata.version != 1:
        raise ValidationError("Invalid WG_SETUP_VERSION: expected integer 1.")
    try:
        tunnel_mode = TunnelMode(metadata.tunnel_mode)
    except ValueError as exc:
        raise ValidationError("Invalid WG_SETUP_TUNNEL_MODE: expected 'full' or 'split'.") from exc

    if not metadata.allowed_ips:
        raise ValidationError("Invalid WG_SETUP_ALLOWED_IPS: must not be empty.")
    allowed_ips = validate_allowed_ips_csv(",".join(metadata.allowed_ips))

    if metadata.dns is None:
        dns_str = "none"
    else:
        if not metadata.dns:
            raise ValidationError("Invalid WG_SETUP_DNS: must not be empty; use None for 'none'.")
        dns_list = validate_dns_csv(",".join(metadata.dns))
        dns_str = "none" if dns_list is None else ",".join(dns_list)

    if metadata.endpoint == "":
        endpoint_str = ""
    else:
        endpoint_str = validate_endpoint(metadata.endpoint)

    if not isinstance(metadata.client_dir, str) or _has_control_char(metadata.client_dir):
        raise ValidationError("Invalid WG_SETUP_CLIENT_DIR: contains forbidden characters.")
    if metadata.client_dir != "" and not metadata.client_dir.strip():
        raise ValidationError("Invalid WG_SETUP_CLIENT_DIR: must not be whitespace only.")

    if not isinstance(metadata.use_psk, bool):
        raise ValidationError("Invalid WG_SETUP_USE_PSK: expected boolean.")
    keepalive = validate_keepalive(metadata.keepalive)
    if not isinstance(metadata.store_client_key, bool):
        raise ValidationError("Invalid WG_SETUP_STORE_CLIENT_KEY: expected boolean.")

    if metadata.ipv6_subnet is None:
        ipv6_str = "none"
    else:
        ipv6_str = str(validate_ipv6_subnet(metadata.ipv6_subnet))

    values = {
        "WG_SETUP_VERSION": str(metadata.version),
        "WG_SETUP_TUNNEL_MODE": tunnel_mode.value,
        "WG_SETUP_ALLOWED_IPS": ",".join(allowed_ips),
        "WG_SETUP_DNS": dns_str,
        "WG_SETUP_ENDPOINT": endpoint_str,
        "WG_SETUP_CLIENT_DIR": metadata.client_dir,
        "WG_SETUP_USE_PSK": "true" if metadata.use_psk else "false",
        "WG_SETUP_KEEPALIVE": str(keepalive),
        "WG_SETUP_STORE_CLIENT_KEY": "true" if metadata.store_client_key else "false",
        "WG_SETUP_IPV6_SUBNET": ipv6_str,
    }
    return [f"# {key}={values[key]}" for key in WG_SETUP_HEADER_KEYS]


def _validate_extra_config_line(extra: str, *, context: str) -> str:
    """Validate an extra config/comment line against secret directives, sections, and markers."""
    if not isinstance(extra, str) or _has_disallowed_line_control(extra) or "\n" in extra or "\r" in extra:
        raise ValidationError(f"Invalid {context} extra line: contains forbidden characters.")
    stripped = extra.strip()
    if stripped.startswith("#"):
        comment_body = stripped[1:].lstrip(" \t")
        for prefix in ("BEGIN_PEER", "END_PEER"):
            if comment_body == prefix or (
                comment_body.startswith(prefix) and comment_body[len(prefix)] in (" ", "\t", ":", "=")
            ):
                raise ValidationError(
                    f"Invalid {context} extra line: peer marker comment is not allowed."
                )
        return extra
    if stripped.startswith(";"):
        return extra
    if stripped.startswith("[") or (stripped.endswith("]") and "=" not in stripped):
        raise ValidationError(f"Invalid {context} extra line: section header syntax is not allowed.")
    if "=" in stripped:
        key = stripped.split("=", 1)[0].strip().lower()
        if key in ("privatekey", "presharedkey"):
            raise ValidationError(
                f"Invalid {context} extra line: '{key}' directive is not allowed."
            )
    return extra


def _render_structured_peer_lines(peer: PeerConfig, *, managed: bool) -> list[str]:
    """Validate and render structured [Peer] directive lines."""
    pub_key = _validate_wg_key_or_placeholder(
        peer.public_key,
        placeholder=DRY_RUN_KEY_PLACEHOLDER,
        field_label="peer PublicKey",
    )
    lines = ["[Peer]", f"PublicKey = {pub_key}"]

    if peer.preshared_key is not None:
        psk = _validate_wg_key_or_placeholder(
            peer.preshared_key,
            placeholder=DRY_RUN_KEY_PLACEHOLDER,
            field_label="peer PresharedKey",
        )
        lines.append(f"PresharedKey = {psk}")

    if peer.allowed_ips:
        cidrs = _validate_peer_allowed_ips_tokens(
            ",".join(peer.allowed_ips),
            strict_cidr=managed,
            as_conflict=False,
        )
        lines.append(f"AllowedIPs = {', '.join(cidrs)}")
    elif managed:
        raise ValidationError("Managed peer AllowedIPs must not be empty.")

    if peer.endpoint is not None:
        lines.append(f"Endpoint = {_validate_peer_endpoint(peer.endpoint, as_conflict=False)}")

    if peer.persistent_keepalive is not None:
        keepalive = validate_keepalive(peer.persistent_keepalive)
        if keepalive > 0:
            lines.append(f"PersistentKeepalive = {keepalive}")

    for extra in peer.extra_lines:
        lines.append(_validate_extra_config_line(extra, context="peer"))

    return lines


def render_server_config(config: ServerConfig, *, redact_secrets: bool = False) -> str:
    """Render a ServerConfig into <iface>.conf text, preserving metadata, custom lines, and unmanaged peers."""
    if not isinstance(config, ServerConfig):
        raise ValidationError("Invalid ServerConfig object.")
    validate_interface_name(config.interface_name)

    lines: list[str] = []
    lines.extend(_render_metadata_headers(config.metadata))
    lines.append("")
    lines.append("[Interface]")

    if config.addresses:
        addrs = _validate_interface_address_csv(",".join(config.addresses), as_conflict=False)
        lines.append(f"Address = {', '.join(addrs)}")

    port = validate_port(config.listen_port, "ListenPort")
    lines.append(f"ListenPort = {port}")

    priv_key = _validate_wg_key_or_placeholder(
        config.private_key,
        placeholder=DRY_RUN_KEY_PLACEHOLDER,
        field_label="server PrivateKey",
    )
    lines.append(f"PrivateKey = {priv_key}")

    for cmd in config.post_up:
        if not isinstance(cmd, str) or not cmd or _has_disallowed_line_control(cmd) or "\n" in cmd or "\r" in cmd:
            raise ValidationError("Invalid PostUp directive.")
        lines.append(f"PostUp = {cmd}")

    for cmd in config.post_down:
        if not isinstance(cmd, str) or not cmd or _has_disallowed_line_control(cmd) or "\n" in cmd or "\r" in cmd:
            raise ValidationError("Invalid PostDown directive.")
        lines.append(f"PostDown = {cmd}")

    for extra in config.extra_interface_lines:
        lines.append(_validate_extra_config_line(extra, context="[Interface]"))

    seen_managed_names: set[str] = set()
    seen_public_keys: set[str] = set()
    for peer in config.peers:
        if not isinstance(peer, PeerConfig):
            raise ValidationError("Invalid PeerConfig object.")
        lines.append("")
        if peer.managed:
            if peer.name is None:
                raise ValidationError("Managed peer must have a valid peer name.")
            valid_name = validate_peer_name(peer.name)
            if valid_name in seen_managed_names:
                raise ConflictError(f"Duplicate managed peer name '{valid_name}'.")
            seen_managed_names.add(valid_name)
            peer_lines = _render_structured_peer_lines(peer, managed=True)
            if peer.public_key in seen_public_keys:
                raise ConflictError("Duplicate PublicKey across [Peer] blocks.")
            seen_public_keys.add(peer.public_key)
            lines.append(f"# BEGIN_PEER {valid_name}")
            lines.extend(peer_lines)
            lines.append(f"# END_PEER {valid_name}")
        else:
            raw_copy = list(peer.raw_lines)
            while raw_copy and raw_copy[-1].strip() == "":
                raw_copy.pop()
            if raw_copy:
                raw_pub: str | None = None
                for raw_line in raw_copy:
                    if (
                        not isinstance(raw_line, str)
                        or _has_disallowed_line_control(raw_line)
                        or "\n" in raw_line
                        or "\r" in raw_line
                    ):
                        raise ValidationError("Invalid unmanaged peer raw line.")
                    stripped_raw = raw_line.strip()
                    if not stripped_raw.startswith(("#", ";")) and "=" in stripped_raw:
                        raw_k, raw_v = stripped_raw.split("=", 1)
                        if raw_k.strip().lower() == "publickey":
                            raw_pub = raw_v.strip()
                    lines.append(raw_line)
                pub_key = peer.public_key or (raw_pub or "")
                if pub_key:
                    if pub_key in seen_public_keys:
                        raise ConflictError("Duplicate PublicKey across [Peer] blocks.")
                    seen_public_keys.add(pub_key)
            else:
                peer_lines = _render_structured_peer_lines(peer, managed=False)
                if peer.public_key in seen_public_keys:
                    raise ConflictError("Duplicate PublicKey across [Peer] blocks.")
                seen_public_keys.add(peer.public_key)
                lines.extend(peer_lines)

    rendered = "\n".join(lines) + "\n"
    if redact_secrets:
        return redact_config_text(rendered)
    return rendered


def render_client_config(client: ClientConfig, *, redact_secrets: bool = False) -> str:
    """Render a ClientConfig into WireGuard client .conf format."""
    if not isinstance(client, ClientConfig):
        raise ValidationError("Invalid ClientConfig object.")

    lines: list[str] = ["[Interface]"]

    if client.private_key is None:
        lines.append(f"PrivateKey = {NOT_STORED_SECRET_VALUE}")
    else:
        priv = _validate_wg_key_or_placeholder(
            client.private_key,
            placeholder=DRY_RUN_KEY_PLACEHOLDER,
            field_label="client PrivateKey",
        )
        lines.append(f"PrivateKey = {priv}")

    if not client.addresses:
        raise ValidationError("Invalid client Address: must not be empty.")
    addrs = _validate_interface_address_csv(",".join(client.addresses), as_conflict=False)
    lines.append(f"Address = {', '.join(addrs)}")

    if client.dns is not None:
        if not client.dns:
            raise ValidationError("Invalid client DNS: must not be empty; use None to omit DNS.")
        dns_ips = validate_dns_csv(",".join(client.dns))
        if dns_ips is not None:
            lines.append(f"DNS = {', '.join(dns_ips)}")

    if client.mtu is not None:
        lines.append(f"MTU = {_validate_mtu(client.mtu)}")

    lines.append("")
    lines.append("[Peer]")

    server_pub = _validate_wg_key_or_placeholder(
        client.server_public_key,
        placeholder=DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
        field_label="server PublicKey",
    )
    lines.append(f"PublicKey = {server_pub}")

    if client.preshared_key is not None:
        psk = _validate_wg_key_or_placeholder(
            client.preshared_key,
            placeholder=DRY_RUN_KEY_PLACEHOLDER,
            field_label="client PresharedKey",
        )
        lines.append(f"PresharedKey = {psk}")

    if not client.allowed_ips:
        raise ValidationError("Invalid client AllowedIPs: must not be empty.")
    allowed_cidrs = validate_allowed_ips_csv(",".join(client.allowed_ips))
    lines.append(f"AllowedIPs = {', '.join(allowed_cidrs)}")

    lines.append(f"Endpoint = {format_endpoint_address(client.endpoint_host, client.endpoint_port)}")

    if client.persistent_keepalive is not None:
        keepalive = validate_keepalive(client.persistent_keepalive)
        if keepalive > 0:
            lines.append(f"PersistentKeepalive = {keepalive}")

    rendered = "\n".join(lines) + "\n"
    if redact_secrets:
        return redact_config_text(rendered)
    return rendered


def _extract_server_subnets(server: ServerConfig) -> tuple[list[str], list[str], bool]:
    """Return (ipv4_subnets, ipv6_subnets, ipv6_enabled) derived from server config."""
    v4_subnets: list[str] = []
    v4_seen: set[str] = set()
    v6_subnets: list[str] = []
    v6_seen: set[str] = set()

    for addr in server.addresses:
        if "%" in addr:
            raise ConflictError("Server [Interface] Address contains invalid IPv6 zone ID.")
        try:
            iface_addr = ip_interface(addr)
        except ValueError as exc:
            raise ConflictError("Server [Interface] Address contains invalid CIDR.") from exc
        net = iface_addr.network
        if net.version == 4:
            _dedupe_append(v4_subnets, v4_seen, str(net))
        else:
            _dedupe_append(v6_subnets, v6_seen, str(net))

    if server.metadata.ipv6_subnet is not None:
        try:
            meta_v6 = str(validate_ipv6_subnet(server.metadata.ipv6_subnet))
        except ValidationError as exc:
            raise ConflictError("Server metadata contains invalid WG_SETUP_IPV6_SUBNET.") from exc
        _dedupe_append(v6_subnets, v6_seen, meta_v6)

    ipv6_enabled = bool(v6_subnets) or server.metadata.ipv6_subnet is not None
    return v4_subnets, v6_subnets, ipv6_enabled


def _normalize_allowed_ips_override(allowed_ips: Sequence[str] | str) -> list[str]:
    """Normalize explicit AllowedIPs sequence or CSV string into strict CIDRs."""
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


def resolve_peer_allowed_ips(
    server: ServerConfig,
    *,
    tunnel_mode: TunnelMode | str | None = None,
    allowed_ips: Sequence[str] | str | None = None,
) -> list[str]:
    """Resolve client AllowedIPs following SPEC §4.4 SSOT inheritance and override rules."""
    if not isinstance(server, ServerConfig):
        raise ValidationError("Invalid ServerConfig object.")

    try:
        ssot_mode = TunnelMode(server.metadata.tunnel_mode)
    except ValueError as exc:
        raise ConflictError("Invalid WG_SETUP_TUNNEL_MODE in server metadata.") from exc

    if tunnel_mode is None:
        effective_mode = ssot_mode
    else:
        try:
            effective_mode = TunnelMode(tunnel_mode)
        except ValueError as exc:
            raise ValidationError("Invalid tunnel mode: expected 'full' or 'split'.") from exc

    normalized_override = (
        _normalize_allowed_ips_override(allowed_ips) if allowed_ips is not None else None
    )

    v4_subnets, v6_subnets, ipv6_enabled = _extract_server_subnets(server)

    if effective_mode == TunnelMode.FULL:
        if normalized_override is not None:
            raise ValidationError("AllowedIPs cannot be specified when effective tunnel mode is 'full'.")
        return ["0.0.0.0/0", "::/0"] if ipv6_enabled else ["0.0.0.0/0"]

    server_subnets = v4_subnets + v6_subnets

    if normalized_override is not None:
        if not server_subnets:
            raise ConflictError("Server [Interface] Address has no subnet for split tunnel resolution.")
        merged: list[str] = []
        seen: set[str] = set()
        for cidr in server_subnets + normalized_override:
            _dedupe_append(merged, seen, cidr)
        return merged

    if tunnel_mode is None or effective_mode == ssot_mode:
        try:
            return validate_allowed_ips_csv(",".join(server.metadata.allowed_ips))
        except ValidationError as exc:
            raise ConflictError("Invalid WG_SETUP_ALLOWED_IPS in server metadata.") from exc

    if not server_subnets:
        raise ConflictError("Server [Interface] Address has no subnet for split tunnel resolution.")
    return list(server_subnets)


def _resolve_client_dns(
    server: ServerConfig,
    dns: Sequence[str] | str | None | object,
) -> list[str] | None:
    """Resolve client DNS from explicit override or inherit server.metadata.dns when _UNSET."""
    if dns is _UNSET:
        if server.metadata.dns is None:
            return None
        try:
            return validate_dns_csv(",".join(server.metadata.dns))
        except ValidationError as exc:
            raise ConflictError("Invalid WG_SETUP_DNS in server metadata.") from exc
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


def build_client_config_from_server(
    server: ServerConfig,
    peer: PeerConfig,
    server_public_key: str,
    *,
    client_private_key: str | None = None,
    tunnel_mode: TunnelMode | str | None = None,
    allowed_ips: Sequence[str] | str | None = None,
    dns: Sequence[str] | str | None | object = _UNSET,
    keepalive: int | None = None,
    mtu: int | None = None,
    endpoint_host: str | None = None,
    endpoint_port: int | None = None,
) -> ClientConfig:
    """Construct a ClientConfig from ServerConfig SSOT, PeerConfig, and optional overrides."""
    if not isinstance(server, ServerConfig):
        raise ValidationError("Invalid ServerConfig object.")
    if not isinstance(peer, PeerConfig):
        raise ValidationError("Invalid PeerConfig object.")

    if peer.name is None:
        raise ConflictError("Peer name is required to build client configuration.")
    peer_name = validate_peer_name(peer.name)

    if not peer.allowed_ips:
        raise ConflictError("Peer AllowedIPs is empty; cannot derive client Address.")
    client_addresses = _validate_peer_allowed_ips_tokens(
        ",".join(peer.allowed_ips),
        strict_cidr=True,
        as_conflict=True,
    )

    valid_server_pub = _validate_wg_key_or_placeholder(
        server_public_key,
        placeholder=DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
        field_label="server PublicKey",
    )

    valid_client_priv: str | None = None
    if client_private_key is not None:
        valid_client_priv = _validate_wg_key_or_placeholder(
            client_private_key,
            placeholder=DRY_RUN_KEY_PLACEHOLDER,
            field_label="client PrivateKey",
        )

    valid_psk: str | None = None
    if peer.preshared_key is not None:
        valid_psk = _validate_wg_key_or_placeholder(
            peer.preshared_key,
            placeholder=DRY_RUN_KEY_PLACEHOLDER,
            field_label="peer PresharedKey",
        )

    if endpoint_host is not None:
        resolved_host = validate_endpoint(endpoint_host)
    else:
        if server.metadata.endpoint == "":
            raise ConflictError("Server endpoint is missing in WG_SETUP_ENDPOINT metadata.")
        try:
            resolved_host = validate_endpoint(server.metadata.endpoint)
        except ValidationError as exc:
            raise ConflictError("Invalid WG_SETUP_ENDPOINT in server metadata.") from exc

    if endpoint_port is not None:
        resolved_port = validate_port(endpoint_port, "Endpoint port")
    else:
        try:
            resolved_port = validate_port(server.listen_port, "ListenPort")
        except ValidationError as exc:
            raise ConflictError("Invalid ListenPort in server configuration.") from exc

    resolved_allowed_ips = resolve_peer_allowed_ips(
        server,
        tunnel_mode=tunnel_mode,
        allowed_ips=allowed_ips,
    )
    resolved_dns = _resolve_client_dns(server, dns)

    if keepalive is not None:
        resolved_keepalive = validate_keepalive(keepalive)
    elif peer.persistent_keepalive is not None:
        try:
            resolved_keepalive = validate_keepalive(peer.persistent_keepalive)
        except ValidationError as exc:
            raise ConflictError("Invalid PersistentKeepalive in peer configuration.") from exc
    else:
        try:
            resolved_keepalive = validate_keepalive(server.metadata.keepalive)
        except ValidationError as exc:
            raise ConflictError("Invalid WG_SETUP_KEEPALIVE in server metadata.") from exc

    resolved_mtu = _validate_mtu(mtu) if mtu is not None else None

    return ClientConfig(
        peer_name=peer_name,
        addresses=client_addresses,
        private_key=valid_client_priv,
        dns=resolved_dns,
        server_public_key=valid_server_pub,
        preshared_key=valid_psk,
        endpoint_host=resolved_host,
        endpoint_port=resolved_port,
        allowed_ips=resolved_allowed_ips,
        persistent_keepalive=resolved_keepalive,
        mtu=resolved_mtu,
    )


def mask_client_config(text: str) -> str:
    """Mask PrivateKey and PresharedKey lines in rendered client config text."""
    return redact_config_text(text)


def load_server_config_file(
    path: str | Path,
    *,
    interface_name: str = DEFAULT_INTERFACE,
    require_metadata: bool = False,
) -> ServerConfig:
    """Read and parse a server <iface>.conf file securely, mapping missing file to ConflictError."""
    validate_interface_name(interface_name)
    try:
        content = read_secure_file(path)
    except FileNotFoundError as exc:
        safe_label = _safe_source_label(path) or "<config>"
        raise ConflictError(f"Server configuration file not found: {safe_label}.") from exc
    return parse_server_config(
        content,
        interface_name=interface_name,
        source_path=path,
        require_metadata=require_metadata,
    )


def save_server_config_file(
    path: str | Path,
    config: ServerConfig,
    *,
    config_dir: Path | None = None,
    check_managed_dir: bool = False,
    allow_overwrite: bool = True,
    force: bool = False,
) -> Path:
    """Render and atomically write a server <iface>.conf file with 0600 permissions."""
    rendered = render_server_config(config, redact_secrets=False)
    return atomic_write_secure_file(
        path,
        rendered,
        mode=0o600,
        force=force,
        allow_overwrite=allow_overwrite,
        config_dir=config_dir,
        check_managed_dir=check_managed_dir,
    )


def load_client_config_file(path: str | Path) -> str:
    """Read a client .conf file securely, mapping missing file to ConflictError."""
    try:
        return read_secure_file(path)
    except FileNotFoundError as exc:
        safe_label = _safe_source_label(path) or "<client>"
        raise ConflictError(f"Client configuration file not found: {safe_label}.") from exc


def save_client_config_file(
    path: str | Path,
    client: ClientConfig,
    *,
    force: bool = False,
    allow_overwrite: bool = True,
    config_dir: Path | None = None,
    check_managed_dir: bool = False,
) -> Path:
    """Render and write a client .conf file securely with 0600 permissions."""
    rendered = render_client_config(client, redact_secrets=False)
    return atomic_write_secure_file(
        path,
        rendered,
        mode=0o600,
        force=force,
        allow_overwrite=allow_overwrite,
        config_dir=config_dir,
        check_managed_dir=check_managed_dir,
    )


def strip_wg_quick_directives(server_conf_text: str) -> str:
    """Strip comments, blank lines, and case-insensitive wg-quick [Interface] directives for wg syncconf."""
    if not isinstance(server_conf_text, str):
        raise ValidationError("Invalid server config text: expected a string.")

    kept_lines: list[str] = []
    in_interface = False

    for line in _split_lines_preserving_controls(server_conf_text):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            in_interface = stripped.lower() == "[interface]"
            kept_lines.append(line)
            continue
        if in_interface and "=" in stripped:
            key = stripped.split("=", 1)[0].strip().lower()
            if key in WG_QUICK_STRIP_KEYS:
                continue
        kept_lines.append(line)

    if not kept_lines:
        return ""
    return "\n".join(kept_lines) + "\n"
