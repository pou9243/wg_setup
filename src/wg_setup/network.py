"""Network discovery, IP allocation, subnet conflict detection, and SSH port probing."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import glob
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_interface,
    ip_network,
)
import os
from pathlib import Path
import re
import shlex
import stat

from .models import (
    ConflictError,
    PeerConfig,
    SSHDetectionResult,
    ServerConfig,
    ValidationError,
    WgEnvironmentError,
    _has_control_char,
    validate_endpoint,
    validate_interface_name,
    validate_ipv4_subnet,
    validate_ipv6_subnet,
    validate_nic_name,
    validate_port,
    validate_ssh_ports,
)
from .system import CommandResult, CommandRunner, SystemPaths

__all__ = [
    "get_server_addresses",
    "extract_used_ips",
    "allocate_peer_ips",
    "list_host_routes",
    "check_subnet_route_conflict",
    "detect_default_interface",
    "detect_public_ip",
    "detect_ssh_ports",
    "merge_ssh_ports",
]

_SUBNET_EXPAND_LIMIT = 4096
_MAX_SSHD_INCLUDE_DEPTH = 16

_ROUTE_TYPE_KEYWORDS: frozenset[str] = frozenset(
    {
        "unicast",
        "local",
        "broadcast",
        "anycast",
        "multicast",
        "blackhole",
        "unreachable",
        "prohibit",
        "throw",
        "nat",
        "xresolve",
    }
)
_ACTIVE_UNIT_FILE_STATES: frozenset[str] = frozenset(
    {
        "enabled",
        "enabled-runtime",
        "static",
        "indirect",
        "generated",
        "transient",
    }
)

_ASCII_DIGITS_RE = re.compile(r"[0-9]+", re.ASCII)
_SSHD_DIRECTIVE_RE = re.compile(r"^([^\s=]+)(?:\s*=\s*|\s+)(.*)$")
_LISTEN_SUFFIX_RE = re.compile(r"\s+\([^)]*\)$")
_SS_SSHD_PROC_RE = re.compile(r'(?:"|\()(?:sshd|sshd-session)(?:"|,|\))')


@dataclass
class _IPUsage:
    """Internal IP usage snapshot across server config and managed/unmanaged peers."""

    server_v4_nets: list[IPv4Network] = field(default_factory=list)
    server_v6_nets: list[IPv6Network] = field(default_factory=list)
    used_v4: set[IPv4Address] = field(default_factory=set)
    used_v6: set[IPv6Address] = field(default_factory=set)
    reserved_v4_nets: list[IPv4Network] = field(default_factory=list)
    reserved_v6_nets: list[IPv6Network] = field(default_factory=list)


def _coerce_ipv4_subnet(ipv4_subnet: str | IPv4Network) -> IPv4Network:
    """Validate an IPv4 CIDR string or IPv4Network within /1../30."""
    if isinstance(ipv4_subnet, IPv4Network):
        if not (1 <= ipv4_subnet.prefixlen <= 30):
            raise ValidationError(
                "Invalid IPv4 subnet: prefix length must be between /1 and /30."
            )
        return ipv4_subnet
    return validate_ipv4_subnet(ipv4_subnet)


def _coerce_ipv6_subnet(ipv6_subnet: str | IPv6Network) -> IPv6Network:
    """Validate an IPv6 CIDR string or IPv6Network within /64../126."""
    if isinstance(ipv6_subnet, IPv6Network):
        if not (64 <= ipv6_subnet.prefixlen <= 126):
            raise ValidationError(
                "Invalid IPv6 subnet: prefix length must be between /64 and /126."
            )
        return ipv6_subnet
    return validate_ipv6_subnet(ipv6_subnet)


def get_server_addresses(
    ipv4_subnet: str | IPv4Network,
    ipv6_subnet: str | IPv6Network | None = None,
) -> list[str]:
    """Return initial WireGuard server interface addresses (.1 and optional ::1)."""
    net4 = _coerce_ipv4_subnet(ipv4_subnet)
    first_v4 = next(net4.hosts())
    addresses = [f"{first_v4}/{net4.prefixlen}"]

    if ipv6_subnet is not None:
        net6 = _coerce_ipv6_subnet(ipv6_subnet)
        first_v6 = next(net6.hosts())
        addresses.append(f"{first_v6.compressed}/{net6.prefixlen}")

    return addresses


def _extract_unmanaged_raw_allowed_ips(peer: PeerConfig) -> list[str] | None:
    """Parse AllowedIPs directly from unmanaged peer raw_lines to preserve host bits."""
    if peer.managed or not peer.raw_lines:
        return None

    tokens: list[str] = []
    saw_directive = False
    for raw_line in peer.raw_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        if key.strip().lower() != "allowedips":
            continue
        saw_directive = True
        val_stripped = val.strip()
        if not val_stripped:
            raise ConflictError("Invalid AllowedIPs in unmanaged [Peer]: must not be empty.")
        for raw_tok in val_stripped.split(","):
            tok = raw_tok.strip()
            if not tok:
                raise ConflictError("Invalid AllowedIPs in unmanaged [Peer]: empty CIDR token.")
            tokens.append(tok)

    return tokens if saw_directive else None


def _record_peer_cidr(token: str, usage: _IPUsage) -> None:
    """Classify one peer AllowedIPs CIDR using Rules A through E."""
    if not isinstance(token, str) or not token.strip() or "%" in token:
        raise ConflictError("Invalid AllowedIPs CIDR token in [Peer].")

    try:
        iface = ip_interface(token.strip())
    except ValueError as exc:
        raise ConflictError("Invalid AllowedIPs CIDR syntax in [Peer].") from exc

    ip_addr = iface.ip
    net = iface.network

    if isinstance(net, IPv4Network):
        assert isinstance(ip_addr, IPv4Address)
        server_nets: Sequence[IPv4Network] = usage.server_v4_nets
        used_set = usage.used_v4
        reserved_nets = usage.reserved_v4_nets
    else:
        assert isinstance(net, IPv6Network)
        assert isinstance(ip_addr, IPv6Address)
        server_nets = usage.server_v6_nets
        used_set = usage.used_v6
        reserved_nets = usage.reserved_v6_nets

    # Rule A: explicit single-host route (/32 or /128).
    if net.prefixlen == net.max_prefixlen:
        used_set.add(ip_addr)
        return

    # Rule B: non-strict CIDR with host bits set (e.g. 10.8.0.5/24 -> 10.8.0.5).
    if ip_addr != net.network_address:
        used_set.add(ip_addr)
        return

    # Rule C: strict proper sub-subnet inside a server VPN subnet.
    if any(net != snet and net.subnet_of(snet) for snet in server_nets):
        if net.num_addresses <= _SUBNET_EXPAND_LIMIT:
            used_set.update(net)
        else:
            reserved_nets.append(net)
        return

    # Rule D (0.0.0.0/0, ::/0, equal/supernet of server subnet) and
    # Rule E (disjoint external LAN subnet) are ignored to avoid pool exhaustion.
    if net.prefixlen == 0 or any(net == snet or snet.subnet_of(net) for snet in server_nets):
        return


def _collect_ip_usage(server: ServerConfig) -> _IPUsage:
    """Collect server subnets, used host IPs, and large reserved sub-subnets."""
    if not isinstance(server, ServerConfig):
        raise ValidationError("Invalid ServerConfig object.")

    usage = _IPUsage()

    for raw_addr in server.addresses:
        if not isinstance(raw_addr, str) or not raw_addr.strip() or "%" in raw_addr:
            raise ConflictError("Server [Interface] Address contains invalid entry.")
        try:
            iface = ip_interface(raw_addr.strip())
        except ValueError as exc:
            raise ConflictError("Server [Interface] Address contains invalid CIDR.") from exc

        if isinstance(iface.network, IPv4Network):
            assert isinstance(iface.ip, IPv4Address)
            usage.used_v4.add(iface.ip)
            if iface.network not in usage.server_v4_nets:
                usage.server_v4_nets.append(iface.network)
        else:
            assert isinstance(iface.network, IPv6Network)
            assert isinstance(iface.ip, IPv6Address)
            usage.used_v6.add(iface.ip)
            if iface.network not in usage.server_v6_nets:
                usage.server_v6_nets.append(iface.network)

    if server.metadata.ipv6_subnet is not None:
        try:
            meta_v6 = validate_ipv6_subnet(server.metadata.ipv6_subnet)
        except ValidationError as exc:
            raise ConflictError("Server metadata contains invalid WG_SETUP_IPV6_SUBNET.") from exc
        if meta_v6 not in usage.server_v6_nets:
            usage.server_v6_nets.append(meta_v6)

    for peer in server.peers:
        if not isinstance(peer, PeerConfig):
            raise ValidationError("Invalid PeerConfig object.")
        raw_tokens = _extract_unmanaged_raw_allowed_ips(peer)
        tokens = raw_tokens if raw_tokens is not None else peer.allowed_ips
        for tok in tokens:
            _record_peer_cidr(tok, usage)

    return usage


def extract_used_ips(server: ServerConfig) -> tuple[set[IPv4Address], set[IPv6Address]]:
    """Extract used IPv4 and IPv6 host addresses from server config and all peers."""
    usage = _collect_ip_usage(server)
    return usage.used_v4, usage.used_v6


def _find_first_unused_ip(
    network: IPv4Network | IPv6Network,
    used_ips: set[IPv4Address] | set[IPv6Address],
    reserved_nets: Sequence[IPv4Network] | Sequence[IPv6Network],
) -> IPv4Address | IPv6Address | None:
    """Lazily find the lowest available host IP in network avoiding used and reserved IPs."""
    if not reserved_nets:
        for candidate in network.hosts():
            if candidate not in used_ips:
                return candidate
        return None

    addr_cls = IPv4Address if network.version == 4 else IPv6Address
    cur_int = int(network.network_address) + 1
    end_int = int(network.broadcast_address) - (1 if network.version == 4 else 0)

    while cur_int <= end_int:
        candidate = addr_cls(cur_int)
        jumped = False
        for rnet in reserved_nets:
            if candidate in rnet:
                cur_int = int(rnet.broadcast_address) + 1
                jumped = True
                break
        if jumped:
            continue
        if candidate not in used_ips:
            return candidate
        cur_int += 1

    return None


def allocate_peer_ips(server: ServerConfig) -> list[str]:
    """Allocate the smallest unused /32 (and /128 if IPv6 enabled) for a new peer."""
    usage = _collect_ip_usage(server)

    if not usage.server_v4_nets:
        raise ConflictError("Server [Interface] Address is missing an IPv4 subnet.")
    net4 = usage.server_v4_nets[0]
    if not (1 <= net4.prefixlen <= 30):
        raise ConflictError(
            "Server [Interface] IPv4 subnet must have prefix length between /1 and /30."
        )

    alloc_v4 = _find_first_unused_ip(net4, usage.used_v4, usage.reserved_v4_nets)
    if alloc_v4 is None:
        raise ConflictError(f"IPv4 address pool exhausted in subnet {net4}.")

    allocated = [f"{alloc_v4}/32"]

    if usage.server_v6_nets:
        net6 = usage.server_v6_nets[0]
        if not (64 <= net6.prefixlen <= 126):
            raise ConflictError(
                "Server IPv6 subnet must have prefix length between /64 and /126."
            )
        alloc_v6 = _find_first_unused_ip(net6, usage.used_v6, usage.reserved_v6_nets)
        if alloc_v6 is None:
            raise ConflictError(f"IPv6 address pool exhausted in subnet {net6}.")
        allocated.append(f"{alloc_v6.compressed}/128")

    return allocated


def _run_readonly_probe(runner: CommandRunner, args: Sequence[str]) -> CommandResult | None:
    """Execute a read-only probe command with LC_ALL=C, returning None on tool/exit failure."""
    try:
        result = runner.run(args, check=False, env={"LC_ALL": "C"})
    except WgEnvironmentError:
        return None
    if result.returncode != 0:
        return None
    return result


def list_host_routes(runner: CommandRunner, *, include_ipv6: bool = False) -> list[str]:
    """Query host IPv4 (and optionally IPv6) routing table lines safely."""
    commands: list[list[str]] = [["ip", "-4", "route", "show"]]
    if include_ipv6:
        commands.append(["ip", "-6", "route", "show"])

    routes: list[str] = []
    for cmd in commands:
        res = _run_readonly_probe(runner, cmd)
        if res is None:
            continue
        for raw_line in res.stdout.splitlines():
            stripped = raw_line.strip()
            if stripped:
                routes.append(stripped)
    return routes


def _route_uses_interface(tokens: Sequence[str], iface: str) -> bool:
    """Return True if a route token list contains 'dev <iface>'."""
    return any(tokens[i] == "dev" and tokens[i + 1] == iface for i in range(len(tokens) - 1))


def check_subnet_route_conflict(
    runner: CommandRunner,
    ipv4_subnet: str | IPv4Network,
    ipv6_subnet: str | IPv6Network | None = None,
    *,
    ignore_interface: str | None = None,
) -> list[str]:
    """Check host routes for overlap with requested VPN subnets and return queried routes."""
    net4 = _coerce_ipv4_subnet(ipv4_subnet)
    net6 = _coerce_ipv6_subnet(ipv6_subnet) if ipv6_subnet is not None else None
    valid_ignore_iface = (
        validate_interface_name(ignore_interface) if ignore_interface is not None else None
    )

    routes = list_host_routes(runner, include_ipv6=(net6 is not None))

    for line in routes:
        tokens = line.split()
        if not tokens:
            continue
        if valid_ignore_iface is not None and _route_uses_interface(tokens, valid_ignore_iface):
            continue

        dest_idx = 1 if tokens[0] in _ROUTE_TYPE_KEYWORDS else 0
        if dest_idx >= len(tokens):
            continue

        dest_tok = tokens[dest_idx]
        if dest_tok == "default" or "%" in dest_tok:
            continue

        try:
            route_net = ip_network(dest_tok, strict=False)
        except ValueError:
            continue

        if route_net.prefixlen == 0:
            continue

        if route_net.version == 4 and route_net.overlaps(net4):
            raise ConflictError(
                f"Requested IPv4 subnet {net4} conflicts with existing host route '{line}'."
            )
        if net6 is not None and route_net.version == 6 and route_net.overlaps(net6):
            raise ConflictError(
                f"Requested IPv6 subnet {net6} conflicts with existing host route '{line}'."
            )

    return routes


def _extract_nic_from_default_route(stdout: str) -> str | None:
    """Extract and strictly validate the first 'dev <nic>' from default route output."""
    for raw_line in stdout.splitlines():
        tokens = raw_line.split()
        for idx in range(len(tokens) - 1):
            if tokens[idx] == "dev":
                return validate_nic_name(tokens[idx + 1])
    return None


def detect_default_interface(
    runner: CommandRunner,
    *,
    fallback_eth0: bool = False,
) -> tuple[str | None, list[str]]:
    """Detect the host default-route interface via IPv4 then IPv6, with optional eth0 fallback."""
    warnings: list[str] = []
    for family_flag in ("-4", "-6"):
        res = _run_readonly_probe(runner, ["ip", family_flag, "route", "show", "default"])
        if res is None:
            continue
        nic = _extract_nic_from_default_route(res.stdout)
        if nic is not None:
            return nic, warnings

    if fallback_eth0:
        warnings.append("Could not detect default network interface; falling back to 'eth0'.")
        return "eth0", warnings

    warnings.append("Could not detect default network interface.")
    return None, warnings


def _is_public_routable_ip(ip_obj: IPv4Address | IPv6Address) -> bool:
    """Return True if an IP address is strictly global/public and not private/special-purpose."""
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_multicast
        and not ip_obj.is_unspecified
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_reserved
    )


def _extract_public_ip_from_addr_output(stdout: str, family_keyword: str) -> str | None:
    """Parse 'ip -4/-6 -o addr show' output for a valid non-tentative global public IP."""
    for raw_line in stdout.splitlines():
        tokens = raw_line.replace("\\", " ").split()
        if not tokens:
            continue

        addr_idx = -1
        for idx in range(len(tokens) - 1):
            if tokens[idx] == family_keyword:
                addr_idx = idx
                break
        if addr_idx == -1:
            continue

        tail_tokens = tokens[addr_idx + 2 :]
        is_global_scope = any(
            tail_tokens[i] == "scope" and tail_tokens[i + 1] == "global"
            for i in range(len(tail_tokens) - 1)
        )
        if not is_global_scope:
            continue
        if "tentative" in tail_tokens or "dadfailed" in tail_tokens:
            continue

        addr_str = tokens[addr_idx + 1].split("/", 1)[0]
        if not addr_str or "%" in addr_str:
            continue
        try:
            ip_obj = ip_address(addr_str)
        except ValueError:
            continue
        if not _is_public_ip_version_match(ip_obj, family_keyword):
            continue
        if _is_public_routable_ip(ip_obj):
            return validate_endpoint(ip_obj.compressed)

    return None


def _is_public_ip_version_match(ip_obj: IPv4Address | IPv6Address, family_keyword: str) -> bool:
    """Ensure parsed IP object matches the expected address family token."""
    return (family_keyword == "inet" and ip_obj.version == 4) or (
        family_keyword == "inet6" and ip_obj.version == 6
    )


def detect_public_ip(
    runner: CommandRunner,
    *,
    external_nic: str | None = None,
    probe_fn: Callable[[], str | None] | None = None,
) -> str | None:
    """Detect the server public IP via optional probe_fn first, falling back to local ip addr."""
    valid_nic = validate_nic_name(external_nic) if external_nic is not None else None

    if probe_fn is not None:
        probed = probe_fn()
        if probed is not None and probed != "":
            canonical = validate_endpoint(probed)
            if "%" in canonical:
                raise ValidationError("Invalid public IP: IPv6 zone ID is not allowed.")
            try:
                ip_obj = ip_address(canonical)
            except ValueError as exc:
                raise ValidationError(
                    "Invalid public IP: probed address must be a valid IPv4 or IPv6 address."
                ) from exc
            if not _is_public_routable_ip(ip_obj):
                raise ValidationError(
                    "Invalid public IP: probed address must be globally routable."
                )
            return str(ip_obj)

    for flag, family_keyword in (("-4", "inet"), ("-6", "inet6")):
        if valid_nic is not None:
            args = ["ip", flag, "-o", "addr", "show", "dev", valid_nic]
        else:
            args = ["ip", flag, "-o", "addr", "show", "scope", "global"]
        res = _run_readonly_probe(runner, args)
        if res is None:
            continue
        detected = _extract_public_ip_from_addr_output(res.stdout, family_keyword)
        if detected is not None:
            return detected

    return None


def _read_config_text(path: Path) -> str | None:
    """Read UTF-8 text from a regular file (following safe symlinks) or return None."""
    try:
        st = os.stat(path)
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
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _parse_strict_port(token: str) -> int | None:
    """Parse an ASCII integer token in 1..65535, returning None on invalid input."""
    if not token or _ASCII_DIGITS_RE.fullmatch(token) is None:
        return None
    try:
        return validate_port(token, "port")
    except ValidationError:
        return None


def _strip_matching_quotes(token: str) -> str:
    """Strip one pair of matching surrounding single or double quotes if present."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    return token


def _strip_sshd_inline_comment(line: str) -> str:
    """Remove unquoted '#' inline comments from an sshd_config line."""
    quote_char: str | None = None
    for idx, ch in enumerate(line):
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
        else:
            if ch in ('"', "'"):
                quote_char = ch
            elif ch == "#":
                return line[:idx]
    return line


def _extract_listen_port(spec: str) -> int | None:
    """Extract port from [ipv6]:port, [ipv6%iface]:port, ipv4:port, or *:port; ignore bare IPv6."""
    cleaned = _strip_matching_quotes(spec.strip())
    if not cleaned:
        return None

    if cleaned.startswith("["):
        if "]:" not in cleaned:
            return None
        host_part, port_part = cleaned[1:].split("]:", 1)
        host_no_zone = host_part.split("%", 1)[0]
        if not host_no_zone:
            return None
        try:
            IPv6Address(host_no_zone)
        except ValueError:
            return None
        return _parse_strict_port(port_part)

    # Bare IPv6 addresses contain >= 2 colons and no brackets; ignore them safely.
    if cleaned.count(":") != 1:
        return None

    host_part, port_part = cleaned.split(":", 1)
    if not host_part:
        return None
    if host_part != "*":
        try:
            validate_endpoint(host_part)
        except ValidationError:
            return None
    return _parse_strict_port(port_part)


def _resolve_sshd_include_pattern(pattern: str, paths: SystemPaths) -> str:
    """Resolve sshd_config Include pattern relative to sshd_config.parent with /etc/ssh isolation."""
    if pattern == "/etc/ssh":
        return str(paths.sshd_config.parent)
    if pattern.startswith("/etc/ssh/"):
        rel = pattern[len("/etc/ssh/") :].lstrip("/")
        if not rel:
            return str(paths.sshd_config.parent)
        if rel == "sshd_config.d":
            return str(paths.sshd_config_d)
        if rel.startswith("sshd_config.d/"):
            sub_rel = rel[len("sshd_config.d/") :].lstrip("/")
            if not sub_rel:
                return str(paths.sshd_config_d)
            return str(paths.sshd_config_d / sub_rel)
        return str(paths.sshd_config.parent / rel)
    if os.path.isabs(pattern):
        return pattern
    return str(paths.sshd_config.parent / pattern)


def _split_sshd_patterns(rest: str) -> list[str]:
    """Split an sshd_config Include argument string into glob patterns."""
    try:
        return [tok for tok in shlex.split(rest) if tok]
    except ValueError:
        return [_strip_matching_quotes(tok) for tok in rest.split() if tok]


def _parse_sshd_file(
    path: Path,
    *,
    paths: SystemPaths,
    visited: set[str],
    ports: set[int],
    warnings: list[str],
    depth: int,
) -> bool:
    """Recursively parse an sshd_config file with per-file Match scope and Include handling."""
    if depth > _MAX_SSHD_INCLUDE_DEPTH:
        warnings.append(
            f"Exceeded maximum sshd_config Include depth ({_MAX_SSHD_INCLUDE_DEPTH})."
        )
        return False

    try:
        real_key = os.path.realpath(path)
    except OSError:
        real_key = str(path)

    if real_key in visited:
        return False

    content = _read_config_text(path)
    if content is None:
        return False

    visited.add(real_key)
    in_match_block = False

    for raw_line in content.splitlines():
        no_comment = _strip_sshd_inline_comment(raw_line).strip()
        if not no_comment:
            continue

        match = _SSHD_DIRECTIVE_RE.match(no_comment)
        if match is not None:
            keyword = match.group(1).lower()
            rest = match.group(2).strip()
        else:
            keyword = no_comment.lower()
            rest = ""

        if keyword == "match":
            in_match_block = True
            continue

        if in_match_block:
            continue

        if keyword == "include":
            for pattern in _split_sshd_patterns(rest):
                resolved_pattern = _resolve_sshd_include_pattern(pattern, paths)
                matched = sorted(glob.glob(resolved_pattern))
                for inc_str in matched:
                    _parse_sshd_file(
                        Path(inc_str),
                        paths=paths,
                        visited=visited,
                        ports=ports,
                        warnings=warnings,
                        depth=depth + 1,
                    )
        elif keyword == "port":
            if rest:
                port_tok = _strip_matching_quotes(rest.split()[0])
                port = _parse_strict_port(port_tok)
                if port is not None:
                    ports.add(port)
        elif keyword == "listenaddress":
            if rest:
                addr_tok = rest.split()[0]
                port = _extract_listen_port(addr_tok)
                if port is not None:
                    ports.add(port)

    return True


def _detect_sshd_config_ports(paths: SystemPaths, warnings: list[str]) -> tuple[list[int], bool]:
    """Collect SSH ports from sshd_config, recursive Includes, and sshd_config.d/*.conf."""
    visited: set[str] = set()
    ports: set[int] = set()

    sshd_config_readable = _parse_sshd_file(
        paths.sshd_config,
        paths=paths,
        visited=visited,
        ports=ports,
        warnings=warnings,
        depth=0,
    )

    if paths.sshd_config_d.is_dir():
        for dropin_path in sorted(paths.sshd_config_d.glob("*.conf"), key=lambda p: str(p)):
            _parse_sshd_file(
                dropin_path,
                paths=paths,
                visited=visited,
                ports=ports,
                warnings=warnings,
                depth=1,
            )

    return sorted(ports), sshd_config_readable


def _is_systemd_masked(path: Path) -> bool:
    """Return True if path is a symlink masking a systemd unit (target '/dev/null')."""
    try:
        if path.is_symlink():
            target = os.readlink(path)
            return target == "/dev/null" or target.endswith("/dev/null")
    except OSError:
        return False
    return False


def _parse_socket_endpoint_port(raw_val: str) -> int | None:
    """Extract TCP port from systemd Listen= / ListenStream= value, ignoring UNIX sockets."""
    val = _LISTEN_SUFFIX_RE.sub("", raw_val).strip()
    if not val or val.startswith(("/", "@")):
        return None
    direct_port = _parse_strict_port(val)
    if direct_port is not None:
        return direct_port
    return _extract_listen_port(val)


def _parse_socket_unit_file(path: Path, ports: list[int]) -> bool:
    """Parse [Socket] ListenStream directives, resetting accumulated ports on empty value."""
    content = _read_config_text(path)
    if content is None:
        return False

    current_section = ""
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_section = stripped[1:-1].strip().lower()
            continue
        if current_section != "socket" or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        if key.strip().lower() != "listenstream":
            continue
        val_norm = val.strip()
        if val_norm == "":
            ports.clear()
        else:
            port = _parse_socket_endpoint_port(val_norm)
            if port is not None:
                ports.append(port)

    return True


def _collect_socket_unit_and_dropin_ports(
    unit_paths: tuple[Path, ...],
    dropin_dir: Path,
) -> tuple[list[int], bool, bool]:
    """Read the first non-masked socket unit and merge its .d/*.conf drop-ins."""
    unit_masked = False
    unit_ports: list[int] = []

    for unit_path in unit_paths:
        if unit_path.exists() or unit_path.is_symlink():
            if _is_systemd_masked(unit_path):
                unit_masked = True
                break
            if _parse_socket_unit_file(unit_path, unit_ports):
                break

    if unit_masked:
        return [], True, False

    has_dropins = False
    if dropin_dir.is_dir():
        for dropin_path in sorted(dropin_dir.glob("*.conf"), key=lambda p: str(p)):
            if _is_systemd_masked(dropin_path):
                continue
            if _parse_socket_unit_file(dropin_path, unit_ports):
                has_dropins = True

    return unit_ports, False, has_dropins


def _detect_socket_unit(
    runner: CommandRunner,
    unit_name: str,
    unit_paths: tuple[Path, ...],
    dropin_dir: Path,
    wants_path: Path,
    warnings: list[str],
) -> tuple[list[int], bool]:
    """Detect activation state and listening ports for a single systemd socket unit."""
    res = _run_readonly_probe(
        runner,
        [
            "systemctl",
            "show",
            unit_name,
            "-p",
            "ActiveState",
            "-p",
            "UnitFileState",
            "-p",
            "Listen",
        ],
    )

    listen_ports: set[int] = set()
    query_conclusive = False
    socket_active = False

    if res is not None:
        active_state = ""
        unit_file_state = ""
        raw_listens: list[str] = []

        for raw_line in res.stdout.splitlines():
            stripped = raw_line.strip()
            if "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            if key == "ActiveState":
                active_state = val.strip().lower()
            elif key == "UnitFileState":
                unit_file_state = val.strip().lower()
            elif key == "Listen":
                if val.strip():
                    raw_listens.append(val.strip())

        if active_state or unit_file_state:
            query_conclusive = True
            socket_active = (
                active_state == "active" or unit_file_state in _ACTIVE_UNIT_FILE_STATES
            )
            if not socket_active:
                return [], False

            for listen_val in raw_listens:
                port = _parse_socket_endpoint_port(listen_val)
                if port is not None:
                    listen_ports.add(port)

    unit_ports, unit_masked, has_dropins = _collect_socket_unit_and_dropin_ports(
        unit_paths,
        dropin_dir,
    )

    if not query_conclusive:
        if res is None:
            warnings.append(f"Unable to query 'systemctl show {unit_name}'; using disk fallback.")
        if unit_masked:
            return [], False
        has_non_masked_wants = (
            (wants_path.exists() or wants_path.is_symlink())
            and not _is_systemd_masked(wants_path)
        )
        socket_active = has_dropins or has_non_masked_wants
        if not socket_active:
            return [], False

    combined = listen_ports | set(unit_ports)
    return sorted(combined), True


def _detect_ssh_socket_ports(
    runner: CommandRunner,
    paths: SystemPaths,
    warnings: list[str],
) -> tuple[list[int], bool]:
    """Detect systemd ssh.socket and sshd.socket activation states and listening ports (Source B)."""
    union_ports: set[int] = set()
    any_active = False

    for unit_name, unit_paths, dropin_dir, wants_path in (
        ("ssh.socket", paths.ssh_socket_units, paths.ssh_socket_d, paths.sockets_target_wants_ssh),
        ("sshd.socket", paths.sshd_socket_units, paths.sshd_socket_d, paths.sockets_target_wants_sshd),
    ):
        ports, active = _detect_socket_unit(
            runner,
            unit_name,
            unit_paths,
            dropin_dir,
            wants_path,
            warnings,
        )
        if active:
            any_active = True
            union_ports.update(ports)

    return sorted(union_ports), any_active


def _detect_ss_ports(runner: CommandRunner, warnings: list[str]) -> list[int]:
    """Detect listening sshd/sshd-session TCP ports from 'LC_ALL=C ss -tlnp' (Source C)."""
    res = _run_readonly_probe(runner, ["ss", "-tlnp"])
    if res is None:
        warnings.append("Unable to inspect listening sockets via 'ss -tlnp'.")
        return []

    ports: set[int] = set()
    for raw_line in res.stdout.splitlines():
        tokens = raw_line.split()
        if len(tokens) < 6 or tokens[0].upper() != "LISTEN":
            continue
        process_info = " ".join(tokens[5:])
        if _SS_SSHD_PROC_RE.search(process_info) is None:
            continue
        local_addr = tokens[3]
        if ":" not in local_addr:
            continue
        port = _parse_strict_port(local_addr.rsplit(":", 1)[-1])
        if port is not None:
            ports.add(port)

    return sorted(ports)


def _detect_env_ssh_ports(environ: Mapping[str, str] | None) -> list[int]:
    """Extract server SSH port from the 4th token of SSH_CONNECTION (Source D)."""
    env_map = os.environ if environ is None else environ
    raw_conn = env_map.get("SSH_CONNECTION", "")
    if not isinstance(raw_conn, str) or not raw_conn.strip() or _has_control_char(raw_conn):
        return []
    tokens = raw_conn.split()
    if len(tokens) < 4:
        return []
    port = _parse_strict_port(tokens[3])
    return [port] if port is not None else []


def detect_ssh_ports(
    runner: CommandRunner,
    paths: SystemPaths,
    *,
    environ: Mapping[str, str] | None = None,
) -> SSHDetectionResult:
    """Discover SSH ports across sshd_config, ssh.socket/sshd.socket, ss -tlnp, and SSH_CONNECTION."""
    warnings: list[str] = []

    config_ports, sshd_config_readable = _detect_sshd_config_ports(paths, warnings)
    socket_ports, ssh_socket_active = _detect_ssh_socket_ports(runner, paths, warnings)
    ss_ports = _detect_ss_ports(runner, warnings)
    env_ports = _detect_env_ssh_ports(environ)

    used_default_22 = False
    if not (ssh_socket_active and socket_ports):
        if sshd_config_readable and not config_ports:
            used_default_22 = True

    all_ports: set[int] = set(config_ports) | set(socket_ports) | set(ss_ports) | set(env_ports)
    if used_default_22:
        all_ports.add(22)

    return SSHDetectionResult(
        ports=sorted(all_ports),
        config_ports=config_ports,
        socket_ports=socket_ports,
        ss_ports=ss_ports,
        env_ports=env_ports,
        sshd_config_readable=sshd_config_readable,
        ssh_socket_active=ssh_socket_active,
        used_default_22=used_default_22,
        warnings=warnings,
    )


def merge_ssh_ports(
    detected: SSHDetectionResult,
    cli_ssh_ports: Sequence[str] | Sequence[int] = (),
) -> list[int]:
    """Merge detected SSH ports with explicit CLI --ssh-port values into a sorted list."""
    if not isinstance(detected, SSHDetectionResult):
        raise ValidationError("Invalid SSHDetectionResult object.")
    if isinstance(cli_ssh_ports, (str, bytes, bytearray)) or not isinstance(
        cli_ssh_ports, Sequence
    ):
        raise ValidationError("Invalid CLI SSH port list: expected a sequence of ports.")

    merged: set[int] = {
        validate_port(port, "detected SSH port") for port in detected.ports
    }

    for item in cli_ssh_ports:
        if isinstance(item, int) and not isinstance(item, bool):
            merged.add(validate_port(item, "ssh port"))
        elif isinstance(item, str):
            merged.update(validate_ssh_ports([item]))
        else:
            raise ValidationError(
                "Invalid ssh port: expected an integer port or port string."
            )

    return sorted(merged)
