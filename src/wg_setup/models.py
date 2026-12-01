"""Domain models, exit codes, exceptions, and security input validators."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
import os
import re

DEFAULT_INTERFACE = "wg0"
DEFAULT_PORT = 51820
DEFAULT_IPV4_SUBNET = "10.8.0.0/24"
DEFAULT_IPV6_SUBNET = "fd42:42:42::/64"
DEFAULT_FULL_DNS = "1.1.1.1"
DEFAULT_KEEPALIVE = 25

REDACTED_VALUE = "***REDACTED***"
NOT_STORED_SECRET_VALUE = "<NOT STORED ON SERVER>"
DRY_RUN_KEY_PLACEHOLDER = "<DRY_RUN_KEY>"
DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER = "<DRY_RUN_SERVER_PUBLIC_KEY>"

_FORBIDDEN_INI_CHARS = frozenset("#;[]=")
_INTERFACE_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_+.-]{0,14}", re.ASCII)
_PEER_NAME_RE = re.compile(r"[a-zA-Z0-9_-]{1,32}", re.ASCII)
_NIC_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}", re.ASCII)
_ASCII_DIGITS_RE = re.compile(r"[0-9]+", re.ASCII)
_HOSTNAME_LABEL_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", re.ASCII)
_MAX_HOSTNAME_LENGTH = 253


class ExitCode(IntEnum):
    """Standardized CLI process exit codes."""

    OK = 0
    RUNTIME_ERROR = 1
    USAGE_ERROR = 2
    ENV_ERROR = 3
    CONFLICT_ERROR = 4
    ROLLBACK_OK = 5
    ROLLBACK_FAILED = 6
    SIGINT = 130


class WgSetupError(Exception):
    """Base domain exception carrying an explicit CLI exit code."""

    default_exit_code: ExitCode = ExitCode.RUNTIME_ERROR

    def __init__(self, message: str, exit_code: ExitCode | None = None) -> None:
        self.exit_code: ExitCode = (
            ExitCode(exit_code) if exit_code is not None else self.default_exit_code
        )
        self.message: str = message
        super().__init__(message)


class ValidationError(WgSetupError):
    """Raised on invalid CLI arguments, identifiers, or input values."""

    default_exit_code = ExitCode.USAGE_ERROR


class WgEnvironmentError(WgSetupError):
    """Raised when host OS, privileges, or dependencies do not meet requirements."""

    default_exit_code = ExitCode.ENV_ERROR


class ConflictError(WgSetupError):
    """Raised on domain state conflicts, safety blocks, or user cancellation."""

    default_exit_code = ExitCode.CONFLICT_ERROR


class ExecutionError(WgSetupError):
    """Raised when command or file execution fails during an operation."""

    default_exit_code = ExitCode.RUNTIME_ERROR


class _StrEnum(str, Enum):
    """Python 3.10-compatible string enum whose str() returns the member value."""

    def __str__(self) -> str:
        return self.value


class TunnelMode(_StrEnum):
    """Supported client VPN traffic routing modes."""

    FULL = "full"
    SPLIT = "split"


class QrFormat(_StrEnum):
    """Terminal QR rendering modes."""

    AUTO = "auto"
    UTF8 = "utf8"
    ASCII = "ascii"


class FirewallBackend(_StrEnum):
    """Supported host firewall backends."""

    NONE = "none"
    UFW = "ufw"
    FIREWALLD = "firewalld"
    NFTABLES = "nftables"
    IPTABLES = "iptables"


class UndoStatus(_StrEnum):
    """Checkpoint status values for rollback reporting."""

    ROLLED_BACK = "ROLLED BACK"
    NOT_TOUCHED = "NOT TOUCHED"
    ROLLBACK_FAILED = "ROLLBACK FAILED"


@dataclass
class ServerMetadata:
    """SSOT policy metadata persisted as header comments in <iface>.conf."""

    version: int = 1
    tunnel_mode: TunnelMode = TunnelMode.FULL
    allowed_ips: list[str] = field(default_factory=lambda: ["0.0.0.0/0"])
    dns: list[str] | None = field(default_factory=lambda: [DEFAULT_FULL_DNS])
    endpoint: str = ""
    client_dir: str = ""
    use_psk: bool = True
    keepalive: int = DEFAULT_KEEPALIVE
    store_client_key: bool = True
    ipv6_subnet: str | None = None


@dataclass
class PeerConfig:
    """WireGuard [Peer] section model preserving unmanaged and raw directives."""

    public_key: str
    name: str | None = None
    managed: bool = True
    preshared_key: str | None = field(default=None, repr=False)
    allowed_ips: list[str] = field(default_factory=list)
    persistent_keepalive: int | None = None
    endpoint: str | None = None
    extra_lines: list[str] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list, repr=False)


@dataclass
class ServerConfig:
    """WireGuard server <iface>.conf SSOT representation."""

    interface_name: str = DEFAULT_INTERFACE
    addresses: list[str] = field(default_factory=list)
    listen_port: int = DEFAULT_PORT
    private_key: str = field(default="", repr=False)
    post_up: list[str] = field(default_factory=list)
    post_down: list[str] = field(default_factory=list)
    extra_interface_lines: list[str] = field(default_factory=list)
    metadata: ServerMetadata = field(default_factory=ServerMetadata)
    peers: list[PeerConfig] = field(default_factory=list)


@dataclass
class ClientConfig:
    """WireGuard client configuration model."""

    peer_name: str
    addresses: list[str] = field(default_factory=list)
    private_key: str | None = field(default=None, repr=False)
    dns: list[str] | None = None
    server_public_key: str = ""
    preshared_key: str | None = field(default=None, repr=False)
    endpoint_host: str = ""
    endpoint_port: int = DEFAULT_PORT
    allowed_ips: list[str] = field(default_factory=list)
    persistent_keepalive: int | None = DEFAULT_KEEPALIVE
    mtu: int | None = None

    @property
    def formatted_endpoint(self) -> str:
        """Return endpoint formatted as host:port or [ipv6]:port."""
        return format_endpoint_address(self.endpoint_host, self.endpoint_port)


@dataclass
class PlanStep:
    """Single planned execution step shown in dry-run or detailed previews."""

    step_id: str
    description: str
    commands: list[str] = field(default_factory=list)
    file_changes: list[str] = field(default_factory=list)
    skipped: bool = False
    dry_run_note: str | None = None


@dataclass
class ExecutionPlan:
    """Full action plan built before user confirmation and execution."""

    action: str
    summary_lines: list[str] = field(default_factory=list)
    steps: list[PlanStep] = field(default_factory=list)
    rendered_configs: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    dry_run_requirements: list[str] = field(default_factory=list)


@dataclass
class UndoAction:
    """Compensating rollback action tracked on the LIFO undo stack."""

    name: str
    description: str
    undo_fn: Callable[[], None] | None = field(default=None, repr=False, compare=False)
    reversible: bool = True


@dataclass
class SSHDetectionResult:
    """Aggregated SSH listening port discovery across four host sources."""

    ports: list[int] = field(default_factory=list)
    config_ports: list[int] = field(default_factory=list)
    socket_ports: list[int] = field(default_factory=list)
    ss_ports: list[int] = field(default_factory=list)
    env_ports: list[int] = field(default_factory=list)
    sshd_config_readable: bool = False
    ssh_socket_active: bool = False
    used_default_22: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class PreflightResult:
    """Environment, dependency, network, and firewall discovery snapshot."""

    is_root: bool = False
    os_id: str = ""
    os_version: str = ""
    os_supported: bool = False
    tun_available: bool = False
    ipv6_kernel_available: bool = False
    wg_installed: bool = False
    wg_quick_installed: bool = False
    qrencode_installed: bool = False
    missing_packages: list[str] = field(default_factory=list)
    config_exists: bool = False
    interface_active: bool = False
    systemd_unit_enabled: bool = False
    external_nic: str | None = None
    public_ip: str | None = None
    firewall_backend: FirewallBackend = FirewallBackend.NONE
    has_ufw: bool = False
    has_nft: bool = False
    has_iptables: bool = False
    has_ip6tables: bool = False
    has_firewalld: bool = False
    ssh_detection: SSHDetectionResult = field(default_factory=SSHDetectionResult)
    existing_routes: list[str] = field(default_factory=list)
    output_only: bool = False
    implicit_output_only: bool = False
    dry_run: bool = False
    warnings: list[str] = field(default_factory=list)


def _safe_field_label(field_name: str) -> str:
    """Ensure exception field labels remain pure 7-bit ASCII without controls."""
    if not isinstance(field_name, str) or not field_name:
        return "value"
    for ch in field_name:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F:
            return "value"
    return field_name


def _has_control_char(value: str) -> bool:
    """Return True if value contains C0 (<0x20), DEL (0x7F), or C1 (0x80..0x9F)."""
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
    return False


def validate_no_ini_or_control_chars(value: str, field_name: str) -> str:
    """Reject control characters, whitespace, and INI metacharacters without leaking input."""
    label = _safe_field_label(field_name)
    if not isinstance(value, str):
        raise ValidationError(f"Invalid {label}: expected a string value.")
    for ch in value:
        code = ord(ch)
        if (
            code <= 0x20
            or code == 0x7F
            or 0x80 <= code <= 0x9F
            or ch in _FORBIDDEN_INI_CHARS
            or ch.isspace()
        ):
            raise ValidationError(
                f"Invalid {label}: contains forbidden whitespace, control, or INI characters."
            )
    return value


def _validate_regex_identifier(
    value: str,
    pattern: re.Pattern[str],
    field_name: str,
    requirement: str,
) -> str:
    """Validate an ASCII identifier string against control/INI rules and a fullmatch regex."""
    label = _safe_field_label(field_name)
    validate_no_ini_or_control_chars(value, label)
    if pattern.fullmatch(value) is None:
        raise ValidationError(f"Invalid {label}: {requirement}.")
    return value


def validate_interface_name(name: str) -> str:
    """Validate a WireGuard interface name (1..15 ASCII chars, safe prefix)."""
    return _validate_regex_identifier(
        name,
        _INTERFACE_NAME_RE,
        "interface name",
        "must match 1-15 ASCII chars starting with alphanumeric and using only [a-zA-Z0-9_+.-]",
    )


def validate_peer_name(name: str) -> str:
    """Validate a peer identifier (1..32 ASCII chars in [a-zA-Z0-9_-])."""
    return _validate_regex_identifier(
        name,
        _PEER_NAME_RE,
        "peer name",
        "must be 1-32 ASCII chars using only letters, digits, '_' or '-'",
    )


def validate_nic_name(name: str) -> str:
    """Validate a detected host network interface name (1..15 ASCII chars)."""
    return _validate_regex_identifier(
        name,
        _NIC_NAME_RE,
        "NIC name",
        "must match 1-15 ASCII chars starting with alphanumeric and using only [a-zA-Z0-9_.:-]",
    )


def validate_ipv4_subnet(cidr: str) -> IPv4Network:
    """Validate strict IPv4 CIDR subnet with prefix length in /1../30."""
    validate_no_ini_or_control_chars(cidr, "IPv4 subnet")
    if "/" not in cidr:
        raise ValidationError("Invalid IPv4 subnet: CIDR prefix length is required.")
    try:
        network = IPv4Network(cidr, strict=True)
    except ValueError as exc:
        raise ValidationError(
            "Invalid IPv4 subnet: must be a strict CIDR network address."
        ) from exc
    if not (1 <= network.prefixlen <= 30):
        raise ValidationError(
            "Invalid IPv4 subnet: prefix length must be between /1 and /30."
        )
    return network


def validate_ipv6_subnet(cidr: str) -> IPv6Network:
    """Validate strict IPv6 CIDR subnet with prefix length in /64../126 and no zone ID."""
    validate_no_ini_or_control_chars(cidr, "IPv6 subnet")
    if "/" not in cidr:
        raise ValidationError("Invalid IPv6 subnet: CIDR prefix length is required.")
    if "%" in cidr:
        raise ValidationError("Invalid IPv6 subnet: zone ID is not allowed.")
    try:
        network = IPv6Network(cidr, strict=True)
    except ValueError as exc:
        raise ValidationError(
            "Invalid IPv6 subnet: must be a strict CIDR network address."
        ) from exc
    if not (64 <= network.prefixlen <= 126):
        raise ValidationError(
            "Invalid IPv6 subnet: prefix length must be between /64 and /126."
        )
    return network


def _validate_bounded_int(
    value: int | str,
    field_name: str,
    min_value: int,
    max_value: int,
) -> int:
    """Validate an integer or ASCII-digit string within [min_value, max_value], rejecting bool."""
    label = _safe_field_label(field_name)
    # Reject bool explicitly because bool is a subclass of int in Python.
    if isinstance(value, bool):
        raise ValidationError(f"Invalid {label}: boolean value is not allowed.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        validate_no_ini_or_control_chars(value, label)
        if _ASCII_DIGITS_RE.fullmatch(value) is None:
            raise ValidationError(
                f"Invalid {label}: must be an ASCII integer between {min_value} and {max_value}."
            )
        stripped = value.lstrip("0") or "0"
        if len(stripped) > len(str(max_value)):
            raise ValidationError(
                f"Invalid {label}: must be between {min_value} and {max_value}."
            )
        parsed = int(stripped, 10)
    else:
        raise ValidationError(
            f"Invalid {label}: must be an integer between {min_value} and {max_value}."
        )

    if not (min_value <= parsed <= max_value):
        raise ValidationError(
            f"Invalid {label}: must be between {min_value} and {max_value}."
        )
    return parsed


def validate_port(value: int | str, field_name: str = "port") -> int:
    """Validate a TCP/UDP port number (1..65535)."""
    return _validate_bounded_int(value, field_name, 1, 65535)


def validate_ssh_ports(values: Sequence[str]) -> list[int]:
    """Validate repeated/CSV SSH port arguments and return sorted unique ports."""
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise ValidationError("Invalid ssh port list: expected a sequence of port strings.")
    if len(values) == 0:
        return []

    ports: set[int] = set()
    for item in values:
        if not isinstance(item, str):
            raise ValidationError("Invalid ssh port: port entry must be a string.")
        validate_no_ini_or_control_chars(item, "ssh port")
        if item == "":
            raise ValidationError("Invalid ssh port: empty port value is not allowed.")
        for token in item.split(","):
            if token == "":
                raise ValidationError("Invalid ssh port: empty token in port list is not allowed.")
            ports.add(validate_port(token, "ssh port"))
    return sorted(ports)


def validate_keepalive(value: int | str) -> int:
    """Validate PersistentKeepalive interval in seconds (0..65535)."""
    return _validate_bounded_int(value, "keepalive", 0, 65535)


def validate_endpoint(endpoint: str) -> str:
    """Validate server endpoint as IPv4, canonical RFC 5952 IPv6, or ASCII hostname."""
    validate_no_ini_or_control_chars(endpoint, "endpoint")
    if endpoint == "":
        raise ValidationError("Invalid endpoint: must not be empty.")
    if "%" in endpoint:
        raise ValidationError("Invalid endpoint: IPv6 zone ID is not allowed.")

    try:
        ipv4 = IPv4Address(endpoint)
        return str(ipv4)
    except ValueError:
        pass

    try:
        ipv6 = IPv6Address(endpoint)
        return ipv6.compressed
    except ValueError:
        pass

    if ":" in endpoint:
        raise ValidationError(
            "Invalid endpoint: must be a bare IPv4/IPv6 address or hostname without port."
        )
    if len(endpoint) > _MAX_HOSTNAME_LENGTH:
        raise ValidationError("Invalid endpoint: hostname exceeds 253 characters.")

    labels = endpoint.split(".")
    for label in labels:
        if _HOSTNAME_LABEL_RE.fullmatch(label) is None:
            raise ValidationError("Invalid endpoint: invalid hostname label syntax.")
    if _ASCII_DIGITS_RE.fullmatch(labels[-1]) is not None:
        raise ValidationError("Invalid endpoint: hostname final label must not be all digits.")
    return endpoint


def format_endpoint_address(endpoint: str, port: int) -> str:
    """Format validated endpoint and port, bracketing bare IPv6 addresses."""
    host = validate_endpoint(endpoint)
    valid_port = validate_port(port, "endpoint port")
    try:
        IPv6Address(host)
    except ValueError:
        return f"{host}:{valid_port}"
    return f"[{host}]:{valid_port}"


def validate_allowed_ips_csv(value: str) -> list[str]:
    """Validate comma-separated strict IP networks, preserving order and deduplicating."""
    validate_no_ini_or_control_chars(value, "allowed IPs")
    if value == "":
        raise ValidationError("Invalid allowed IPs: must not be empty.")

    seen: set[str] = set()
    result: list[str] = []
    for token in value.split(","):
        if token == "":
            raise ValidationError("Invalid allowed IPs: empty CIDR token is not allowed.")
        if "%" in token:
            raise ValidationError("Invalid allowed IPs: IPv6 zone ID is not allowed.")
        try:
            network = ip_network(token, strict=True)
        except ValueError as exc:
            raise ValidationError(
                "Invalid allowed IPs: contains invalid or non-strict CIDR."
            ) from exc
        normalized = str(network)
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def validate_dns_csv(value: str) -> list[str] | None:
    """Validate comma-separated DNS IPs or standalone 'none' (returning None)."""
    validate_no_ini_or_control_chars(value, "DNS")
    if value == "":
        raise ValidationError("Invalid DNS: must not be empty.")

    tokens = value.split(",")
    if len(tokens) == 1 and tokens[0].lower() == "none":
        return None

    seen: set[str] = set()
    result: list[str] = []
    for token in tokens:
        if token == "":
            raise ValidationError("Invalid DNS: empty DNS token is not allowed.")
        if token.lower() == "none":
            raise ValidationError(
                "Invalid DNS: 'none' cannot be combined with other DNS entries."
            )
        if "%" in token:
            raise ValidationError("Invalid DNS: IPv6 zone ID is not allowed.")
        try:
            address = ip_address(token)
        except ValueError as exc:
            raise ValidationError("Invalid DNS: contains invalid IP address.") from exc
        normalized = str(address)
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def validate_output_path_syntax(path_str: str) -> str:
    """Validate --output file path syntax without touching the filesystem."""
    if not isinstance(path_str, str):
        raise ValidationError("Invalid output path: expected a string.")
    if not path_str or not path_str.strip():
        raise ValidationError("Invalid output path: must not be empty or whitespace only.")
    if _has_control_char(path_str):
        raise ValidationError(
            "Invalid output path: contains forbidden control characters."
        )
    if path_str.endswith("/"):
        raise ValidationError("Invalid output path: must not end with '/'.")
    if os.path.basename(path_str) in ("", ".", ".."):
        raise ValidationError("Invalid output path: must reference a regular file name.")
    return path_str
