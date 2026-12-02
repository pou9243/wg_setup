"""Unit tests for wg_setup.prompts (pure 7-bit ASCII interactive UX & standalone menu)."""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import io
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    make_standard_runner,
    make_system_adapter,
    write_sample_server,
)
from wg_setup.config import load_server_config_file, save_client_config_file, save_server_config_file
from wg_setup.crypto import ensure_secure_dir, read_secure_file
from wg_setup.models import (
    ClientConfig,
    ConflictError,
    DRY_RUN_KEY_PLACEHOLDER,
    ExecutionError,
    ExecutionPlan,
    ExitCode,
    FirewallBackend,
    NOT_STORED_SECRET_VALUE,
    PeerConfig,
    PlanStep,
    QrFormat,
    REDACTED_VALUE,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.prompts import (
    InitOverrides,
    PeerAddOverrides,
    PromptIO,
    confirm_non_tty_qr_output,
    confirm_plan,
    confirm_yes_no,
    format_status_banner,
    run_interactive_init,
    run_interactive_menu,
    run_interactive_peer_add,
    run_interactive_peer_qr,
    run_interactive_peer_remove,
    run_interactive_peer_show,
    select_menu_option,
)
from wg_setup.service import (
    ExecutionContext,
    StatusSummary,
    UNSET,
    WgInterruptedError,
    WgRollbackFailedError,
    WgRollbackSucceededError,
)
from wg_setup.system import CommandResult, SystemAdapter, SystemPaths


def _key(byte_val: int) -> str:
    return base64.b64encode(bytes([byte_val]) * 32).decode("ascii")


SERVER_PRIV = _key(1)
SERVER_PUB = _key(2)
PEER1_PRIV = _key(3)
PEER1_PUB = _key(4)
PEER1_PSK = _key(5)
PEER2_PRIV = _key(6)
PEER2_PUB = _key(7)
PEER2_PSK = _key(8)
UNMANAGED_PUB = _key(9)


class EncodedStringIO(io.StringIO):
    """StringIO double supporting configurable encoding and isatty()."""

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
        return self._encoding

    def isatty(self) -> bool:
        return self._is_tty


@dataclass(frozen=True)
class RecordedCall:
    args: tuple[str, ...]
    input_text: str | None
    check: bool
    env: dict[str, str] | None
    redact_input: bool
    stream_to_stderr: object | None


class MockRunner:
    """Isolated CommandRunner test double."""

    def __init__(
        self,
        *,
        responses: Mapping[
            tuple[str, ...],
            CommandResult | Exception | Callable[..., CommandResult],
        ]
        | None = None,
        which_map: Mapping[str, str | None] | None = None,
        default_returncode: int = 0,
    ) -> None:
        self._sticky: dict[
            tuple[str, ...],
            CommandResult | Exception | Callable[..., CommandResult],
        ] = {}
        self._queues: dict[
            tuple[str, ...],
            deque[CommandResult | Exception | Callable[..., CommandResult]],
        ] = {}
        if responses:
            for k, v in responses.items():
                self._sticky[tuple(k)] = v
        self.which_map: dict[str, str | None] = dict(which_map) if which_map else {}
        self.default_returncode = default_returncode
        self.calls: list[RecordedCall] = []

    def set_response(
        self,
        args: Sequence[str],
        outcome: CommandResult | Exception | Callable[..., CommandResult],
    ) -> None:
        self._sticky[tuple(args)] = outcome

    def queue_responses(
        self,
        args: Sequence[str],
        outcomes: Sequence[CommandResult | Exception | Callable[..., CommandResult]],
    ) -> None:
        self._queues[tuple(args)] = deque(outcomes)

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
        args_tuple = tuple(args)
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
        queue = self._queues.get(args_tuple)
        if queue:
            outcome = queue.popleft()
        elif args_tuple in self._sticky:
            outcome = self._sticky[args_tuple]
        else:
            outcome = CommandResult(
                args=args_tuple,
                returncode=self.default_returncode,
                stdout="",
                stderr="",
            )

        if isinstance(outcome, Exception):
            raise outcome
        if callable(outcome):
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
        return self.which_map.get(binary)


def _setup_isolated_host_files(
    root: Path,
    *,
    os_id: str = "ubuntu",
    os_version: str = "24.04",
    ipv6_available: bool = True,
    ssh_ports: Sequence[int] = (22,),
) -> SystemPaths:
    paths = SystemPaths.under_root(root)
    paths.os_release.parent.mkdir(parents=True, exist_ok=True)
    paths.os_release.write_text(f'ID={os_id}\nVERSION_ID="{os_version}"\n', encoding="utf-8")

    paths.sshd_config.parent.mkdir(parents=True, exist_ok=True)
    if ssh_ports:
        paths.sshd_config.write_text(
            "\n".join(f"Port {p}" for p in ssh_ports) + "\n",
            encoding="utf-8",
        )
    elif paths.sshd_config.exists():
        paths.sshd_config.unlink()

    paths.ipv6_disable_proc.parent.mkdir(parents=True, exist_ok=True)
    paths.ipv6_disable_proc.write_text("0\n" if ipv6_available else "1\n", encoding="utf-8")
    if ipv6_available:
        paths.proc_if_inet6.parent.mkdir(parents=True, exist_ok=True)
        paths.proc_if_inet6.write_text(
            "00000000000000000000000000000001 01 80 10 80       lo\n",
            encoding="utf-8",
        )
    return paths


def _make_system_adapter(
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
    paths = _setup_isolated_host_files(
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


def _standard_runner(
    *,
    public_ip: str = "93.184.216.34",
    ext_nic: str = "eth0",
    wg_installed: bool = True,
    qrencode_installed: bool = True,
    has_iptables: bool = True,
    has_ip6tables: bool = True,
    has_nft: bool = False,
    has_ufw: bool = False,
    ssh_ports: Sequence[int] = (22,),
    iface_up: bool = False,
    svc_enabled: bool = False,
) -> MockRunner:
    which_map: dict[str, str | None] = {
        "wg": "/usr/bin/wg" if wg_installed else None,
        "wg-quick": "/usr/bin/wg-quick" if wg_installed else None,
        "qrencode": "/usr/bin/qrencode" if qrencode_installed else None,
        "iptables": "/usr/sbin/iptables" if has_iptables else None,
        "ip6tables": "/usr/sbin/ip6tables" if has_ip6tables else None,
        "nft": "/usr/sbin/nft" if has_nft else None,
        "ufw": "/usr/sbin/ufw" if has_ufw else None,
        "netfilter-persistent": None,
    }
    runner = MockRunner(which_map=which_map, default_returncode=0)

    key_pairs = [
        (PEER2_PRIV, PEER2_PUB),
        (_key(10), _key(11)),
        (_key(12), _key(13)),
    ]
    priv_to_pub = {
        SERVER_PRIV: SERVER_PUB,
        PEER1_PRIV: PEER1_PUB,
        **{priv: pub for priv, pub in key_pairs},
    }
    genkey_idx = [0]

    def handle_wg_genkey(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        idx = genkey_idx[0]
        genkey_idx[0] += 1
        if idx < len(key_pairs):
            priv = key_pairs[idx][0]
        else:
            priv = _key(20 + idx * 2)
            priv_to_pub[priv] = _key(21 + idx * 2)
        return CommandResult(("wg", "genkey"), 0, f"{priv}\n", "")

    def handle_wg_pubkey(
        _args: tuple[str, ...], *, input_text: str | None = None, **_kw: object
    ) -> CommandResult:
        key = (input_text or "").strip()
        return CommandResult(("wg", "pubkey"), 0, f"{priv_to_pub.get(key, PEER1_PUB)}\n", "")

    def handle_wg_genpsk(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        return CommandResult(("wg", "genpsk"), 0, f"{PEER1_PSK}\n", "")

    def handle_qrencode(
        args: tuple[str, ...], *, input_text: str | None = None, **_kw: object
    ) -> CommandResult:
        assert input_text is not None
        return CommandResult(args, 0, f"QR_CODE({args[2]}):{len(input_text)}\n", "")

    runner.set_response(["wg", "genkey"], handle_wg_genkey)
    runner.set_response(["wg", "pubkey"], handle_wg_pubkey)
    runner.set_response(["wg", "genpsk"], handle_wg_genpsk)
    runner.set_response(["qrencode", "-t", "ansiutf8"], handle_qrencode)
    runner.set_response(["qrencode", "-t", "ASCII"], handle_qrencode)

    runner.set_response(
        ["ip", "-4", "route", "show", "default"],
        CommandResult(
            ("ip", "-4", "route", "show", "default"),
            0,
            f"default via 192.0.2.1 dev {ext_nic}\n",
            "",
        ),
    )
    runner.set_response(
        ["ip", "-4", "-o", "addr", "show", "dev", ext_nic],
        CommandResult(
            ("ip", "-4", "-o", "addr", "show", "dev", ext_nic),
            0,
            f"2: {ext_nic}    inet {public_ip}/24 brd 203.0.113.255 scope global {ext_nic}\n",
            "",
        ),
    )
    runner.set_response(
        ["ip", "-4", "route", "show"],
        CommandResult(
            ("ip", "-4", "route", "show"),
            0,
            f"default via 192.0.2.1 dev {ext_nic}\n",
            "",
        ),
    )
    runner.set_response(
        ["ip", "-6", "route", "show"],
        CommandResult(("ip", "-6", "route", "show"), 0, "", ""),
    )
    state = {"iface_up": iface_up, "svc_enabled": svc_enabled}

    def handle_wg_show(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        up = state["iface_up"]
        return CommandResult(("wg", "show", "wg0"), 0 if up else 1, "interface: wg0\n" if up else "", "")

    def handle_ip_link_show(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        up = state["iface_up"]
        return CommandResult(
            ("ip", "link", "show", "wg0"),
            0 if up else 1,
            "4: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n" if up else "",
            "",
        )

    def handle_is_enabled(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        en = state["svc_enabled"]
        return CommandResult(
            ("systemctl", "is-enabled", "wg-quick@wg0"),
            0 if en else 1,
            "enabled\n" if en else "disabled\n",
            "",
        )

    def handle_is_active(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        up = state["iface_up"]
        return CommandResult(
            ("systemctl", "is-active", "wg-quick@wg0"),
            0 if up else 3,
            "active\n" if up else "inactive\n",
            "",
        )

    def handle_enable_now(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["iface_up"] = True
        state["svc_enabled"] = True
        return CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 0, "", "")

    def handle_disable_now(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["iface_up"] = False
        state["svc_enabled"] = False
        return CommandResult(("systemctl", "disable", "--now", "wg-quick@wg0"), 0, "", "")

    def handle_stop_svc(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["iface_up"] = False
        return CommandResult(("systemctl", "stop", "wg-quick@wg0"), 0, "", "")

    def handle_start_svc(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["iface_up"] = True
        return CommandResult(("systemctl", "start", "wg-quick@wg0"), 0, "", "")

    def handle_enable_only(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["svc_enabled"] = True
        return CommandResult(("systemctl", "enable", "wg-quick@wg0"), 0, "", "")

    def handle_disable_only(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["svc_enabled"] = False
        return CommandResult(("systemctl", "disable", "wg-quick@wg0"), 0, "", "")

    def handle_wg_quick_down(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        state["iface_up"] = False
        return CommandResult(("wg-quick", "down", "wg0"), 0, "", "")

    runner.set_response(["wg", "show", "wg0"], handle_wg_show)
    runner.set_response(["ip", "link", "show", "wg0"], handle_ip_link_show)
    runner.set_response(["systemctl", "is-enabled", "wg-quick@wg0"], handle_is_enabled)
    runner.set_response(["systemctl", "is-active", "wg-quick@wg0"], handle_is_active)
    runner.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], handle_enable_now)
    runner.set_response(["systemctl", "disable", "--now", "wg-quick@wg0"], handle_disable_now)
    runner.set_response(["systemctl", "stop", "wg-quick@wg0"], handle_stop_svc)
    runner.set_response(["systemctl", "start", "wg-quick@wg0"], handle_start_svc)
    runner.set_response(["systemctl", "enable", "wg-quick@wg0"], handle_enable_only)
    runner.set_response(["systemctl", "disable", "wg-quick@wg0"], handle_disable_only)
    runner.set_response(["wg-quick", "down", "wg0"], handle_wg_quick_down)
    runner.set_response(
        ["systemctl", "show", "ssh.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"],
        CommandResult(
            ("systemctl", "show", "ssh.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"),
            1,
            "",
            "",
        ),
    )
    runner.set_response(
        ["systemctl", "show", "sshd.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"],
        CommandResult(
            ("systemctl", "show", "sshd.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"),
            1,
            "",
            "",
        ),
    )
    ss_lines = "\n".join(
        f'LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:* users:(("sshd",pid=100,fd=3))'
        for p in ssh_ports
    )
    runner.set_response(
        ["ss", "-tlnp"],
        CommandResult(("ss", "-tlnp"), 0, ss_lines + ("\n" if ss_lines else ""), ""),
    )
    runner.set_response(
        ["ufw", "status"],
        CommandResult(("ufw", "status"), 0, "Status: inactive\n", ""),
    )
    runner.set_response(
        ["ufw", "--version"],
        CommandResult(("ufw", "--version"), 0, "ufw 0.36.2\n", ""),
    )
    runner.set_response(
        ["systemctl", "is-active", "--quiet", "nftables"],
        CommandResult(("systemctl", "is-active", "--quiet", "nftables"), 3, "", ""),
    )
    runner.set_response(
        ["systemctl", "is-enabled", "--quiet", "nftables"],
        CommandResult(("systemctl", "is-enabled", "--quiet", "nftables"), 1, "disabled\n", ""),
    )
    runner.set_response(
        ["nft", "list", "ruleset"],
        CommandResult(("nft", "list", "ruleset"), 0, "", ""),
    )
    runner.set_response(
        ["iptables", "-S"],
        CommandResult(
            ("iptables", "-S"),
            0,
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
            "",
        ),
    )
    runner.set_response(
        ["ip6tables", "-S"],
        CommandResult(
            ("ip6tables", "-S"),
            0,
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
            "",
        ),
    )
    return runner


def _assert_pure_ascii_7bit(testcase: unittest.TestCase, text: str) -> None:
    for idx, ch in enumerate(text):
        code = ord(ch)
        testcase.assertTrue(
            ch == "\n" or (0x20 <= code <= 0x7E),
            f"Non-7-bit-printable-ASCII char {ch!r} (0x{code:02x}) at index {idx} in {text!r}",
        )


def _write_sample_server(
    ctx: ExecutionContext,
    *,
    endpoint: str = "93.184.216.34",
    tunnel_mode: TunnelMode = TunnelMode.FULL,
    allowed_ips: list[str] | None = None,
    dns: list[str] | None = None,
    store_client_key: bool = True,
    with_peer: bool = False,
    store_peer_key: bool = True,
    with_unmanaged: bool = False,
) -> None:
    ensure_secure_dir(ctx.config_dir, mode=0o700)
    ensure_secure_dir(ctx.clients_dir, mode=0o700)
    peers: list[PeerConfig] = []
    if with_peer:
        peers.append(
            PeerConfig(
                public_key=PEER1_PUB,
                name="alice",
                managed=True,
                preshared_key=PEER1_PSK,
                allowed_ips=["10.8.0.2/32"],
                persistent_keepalive=25,
            )
        )
        if store_peer_key:
            client_cfg = ClientConfig(
                peer_name="alice",
                addresses=["10.8.0.2/32"],
                private_key=PEER1_PRIV,
                dns=["1.1.1.1"],
                server_public_key=SERVER_PUB,
                preshared_key=PEER1_PSK,
                endpoint_host=endpoint,
                endpoint_port=51820,
                allowed_ips=["0.0.0.0/0"],
                persistent_keepalive=25,
            )
            save_client_config_file(
                ctx.client_config_path("alice"),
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
        addresses=["10.8.0.1/24"],
        listen_port=51820,
        private_key=SERVER_PRIV,
        metadata=ServerMetadata(
            version=1,
            tunnel_mode=tunnel_mode,
            allowed_ips=allowed_ips or ["0.0.0.0/0"],
            dns=["1.1.1.1"] if dns is None and tunnel_mode == TunnelMode.FULL else dns,
            endpoint=endpoint,
            client_dir=str(ctx.clients_dir),
            use_psk=True,
            keepalive=25,
            store_client_key=store_client_key,
            ipv6_subnet=None,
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


class TestPromptIOAndPrimitiveHelpers(unittest.TestCase):
    def test_prompt_io_from_context_tty_ascii_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_adapter = _make_system_adapter(root, _standard_runner())
            out = EncodedStringIO(is_tty=False)
            err = EncodedStringIO(is_tty=True)
            inp = EncodedStringIO("hello\r\n", is_tty=True)
            ctx = ExecutionContext.create(system=sys_adapter, stdout=out, stderr=err)

            io_obj = PromptIO.from_context(ctx, stdin=inp)
            self.assertTrue(io_obj.is_stdin_tty())
            self.assertFalse(io_obj.is_stdout_tty())
            self.assertFalse(hasattr(io_obj, "write_out"))

            io_obj.write_err(
                f"Config:\nPrivateKey = {SERVER_PRIV}\n"
                f"PresharedKey = {PEER1_PSK}\n"
                f"Keep = {DRY_RUN_KEY_PLACEHOLDER}\n"
                f"Unstored = {NOT_STORED_SECRET_VALUE}\n"
                "NonAscii: 한글\t\x1b[31mred\r\n"
            )
            self.assertEqual(out.getvalue(), "")
            written = err.getvalue()
            _assert_pure_ascii_7bit(self, written)
            self.assertNotIn(SERVER_PRIV, written)
            self.assertNotIn(PEER1_PSK, written)
            self.assertIn(REDACTED_VALUE, written)
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, written)
            self.assertIn(NOT_STORED_SECRET_VALUE, written)

            line = io_obj.read_line("Prompt: ")
            self.assertEqual(line, "hello")
            self.assertFalse(io_obj.eof_seen)
            eof_line = io_obj.read_line("Next: ")
            self.assertIsNone(eof_line)
            self.assertTrue(io_obj.eof_seen)
            self.assertEqual(out.getvalue(), "")

    def test_format_status_banner_four_lines_ascii_and_unavailable(self) -> None:
        summary_ok = StatusSummary(
            os_id="ubuntu",
            os_version="24.04",
            os_supported=True,
            interface_name="wg0",
            config_dir=Path("/etc/wireguard"),
            config_exists=True,
            interface_active=True,
            systemd_unit_enabled=True,
            firewall_backend=FirewallBackend.UFW,
            ssh_ports=[22, 2222],
            managed_peers=3,
            unmanaged_peers=1,
        )
        banner = format_status_banner(summary_ok)
        _assert_pure_ascii_7bit(self, banner)
        lines = banner.split("\n")
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith("OS        : "))
        self.assertTrue(lines[1].startswith("Interface : "))
        self.assertTrue(lines[2].startswith("Firewall  : "))
        self.assertIn("SSH ports: 22, 2222", lines[2])
        self.assertEqual(lines[3], "Peers     : 3 managed, 1 unmanaged")

        summary_err = StatusSummary(
            os_id="debian",
            os_version="12",
            os_supported=True,
            interface_name="wg0",
            config_dir=Path("/tmp/custom-wg"),
            config_exists=True,
            output_only=True,
            implicit_output_only=True,
            dry_run=True,
            config_error=f"Corrupted file\nPrivateKey = {SERVER_PRIV} 한글",
        )
        banner_err = format_status_banner(summary_err)
        _assert_pure_ascii_7bit(self, banner_err)
        err_lines = banner_err.split("\n")
        self.assertEqual(len(err_lines), 4)
        self.assertNotIn(SERVER_PRIV, banner_err)
        self.assertTrue(err_lines[3].startswith("Peers     : unavailable ("))

    def test_confirm_yes_no_defaults_invalid_and_eof(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        io_default_yes = PromptIO(
            stdin=io.StringIO("maybe\n\n"),
            stdout=out,
            stderr=err,
            stdin_is_tty=True,
            stdout_is_tty=True,
        )
        self.assertTrue(confirm_yes_no(io_default_yes, "Proceed? [Y/n]: ", default=True))
        self.assertIn("[WARN] Invalid input.", err.getvalue())
        self.assertEqual(out.getvalue(), "")

        # EOF MUST return False even when default=True.
        io_eof = PromptIO(
            stdin=io.StringIO(""),
            stdout=out,
            stderr=io.StringIO(),
            stdin_is_tty=True,
            stdout_is_tty=True,
        )
        self.assertFalse(confirm_yes_no(io_eof, "Proceed? [Y/n]: ", default=True))
        self.assertTrue(io_eof.eof_seen)
        self.assertEqual(out.getvalue(), "")

    def test_confirm_plan_detail_preview_masked_reprompt_invalid_and_cancel(self) -> None:
        plan = ExecutionPlan(
            action="init",
            summary_lines=["Interface: wg0"],
            steps=[
                PlanStep(
                    step_id="write_config",
                    description="Write /etc/wireguard/wg0.conf",
                    commands=["wg genkey", "wg pubkey"],
                    file_changes=["Write /etc/wireguard/wg0.conf (0600)"],
                )
            ],
            rendered_configs={
                "/etc/wireguard/wg0.conf": (
                    f"[Interface]\nPrivateKey = {SERVER_PRIV}\nListenPort = 51820\n"
                )
            },
        )
        out = io.StringIO()
        err = io.StringIO()
        io_d_then_y = PromptIO(
            stdin=io.StringIO("bogus\nd\ny\n"),
            stdout=out,
            stderr=err,
            stdin_is_tty=True,
            stdout_is_tty=True,
        )
        self.assertTrue(confirm_plan(io_d_then_y, plan))
        self.assertEqual(out.getvalue(), "")
        err_text = err.getvalue()
        _assert_pure_ascii_7bit(self, err_text)
        self.assertIn("[WARN] Invalid input. Enter 'y', 'd', or 'n'.", err_text)
        self.assertIn("Rendered Config Previews (Secrets Masked):", err_text)
        self.assertIn(REDACTED_VALUE, err_text)
        self.assertNotIn(SERVER_PRIV, err_text)

        io_cancel = PromptIO(
            stdin=io.StringIO("\n"),
            stdout=out,
            stderr=io.StringIO(),
            stdin_is_tty=True,
            stdout_is_tty=True,
        )
        self.assertFalse(confirm_plan(io_cancel, plan))
        self.assertEqual(out.getvalue(), "")

    def test_confirm_non_tty_qr_output_all_branches(self) -> None:
        # stdout TTY -> True without prompt
        err1 = io.StringIO()
        io_tty = PromptIO(
            stdin=io.StringIO(""),
            stdout=io.StringIO(),
            stderr=err1,
            stdin_is_tty=True,
            stdout_is_tty=True,
        )
        self.assertTrue(confirm_non_tty_qr_output(io_tty))
        self.assertEqual(err1.getvalue(), "")

        # non_interactive -> True even with non-TTY stdout and non-TTY stdin
        io_nonint = PromptIO(
            stdin=io.StringIO(""),
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            stdin_is_tty=False,
            stdout_is_tty=False,
        )
        self.assertTrue(confirm_non_tty_qr_output(io_nonint, non_interactive=True))

        # stdout non-TTY + stdin non-TTY + interactive -> ValidationError (Exit 2)
        with self.assertRaises(ValidationError) as ctx_err:
            confirm_non_tty_qr_output(io_nonint, non_interactive=False)
        self.assertEqual(ctx_err.exception.exit_code, ExitCode.USAGE_ERROR)

        # stdout non-TTY + stdin TTY -> prompt [y/N] on stderr
        err_decline = io.StringIO()
        io_decline = PromptIO(
            stdin=io.StringIO("n\n"),
            stdout=io.StringIO(),
            stderr=err_decline,
            stdin_is_tty=True,
            stdout_is_tty=False,
        )
        self.assertFalse(confirm_non_tty_qr_output(io_decline))
        self.assertIn(
            "[WARN] stdout is not a TTY; QR encodes client PrivateKey. Proceed? [y/N]: ",
            err_decline.getvalue(),
        )

        io_accept = PromptIO(
            stdin=io.StringIO("y\n"),
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            stdin_is_tty=True,
            stdout_is_tty=False,
        )
        self.assertTrue(confirm_non_tty_qr_output(io_accept))

    def test_select_menu_option_default_retry_and_eof(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        io_obj = PromptIO(
            stdin=io.StringIO("9\n\n"),
            stdout=out,
            stderr=err,
            stdin_is_tty=True,
            stdout_is_tty=True,
        )
        res = select_menu_option(
            io_obj,
            "Choose:",
            [("1", "First"), ("2", "Second")],
            default_key="2",
        )
        self.assertEqual(res, "2")
        self.assertIn("[WARN] Invalid selection.", err.getvalue())
        self.assertEqual(out.getvalue(), "")


class TestInteractiveInitFlow(unittest.TestCase):
    def test_init_system_mode_defaults_detail_preview_and_skip_first_peer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            runner.set_response(["wg", "genkey"], CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""))
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stdout=out, stderr=err)

            # endpoint(default), port(default), v4(default), ipv6(N), tunnel(1), dns(default),
            # preset(Y), firewall(1 unchanged), plan(d then y), first peer(n)
            answers = "\n\n\nn\n1\n\nY\n1\nd\ny\nn\n"
            io_obj = PromptIO(
                stdin=io.StringIO(answers),
                stdout=out,
                stderr=err,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res = run_interactive_init(ctx, io=io_obj)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertTrue(res.verified)
            self.assertTrue(ctx.config_path.exists())
            self.assertEqual(out.getvalue(), "")
            err_text = err.getvalue()
            _assert_pure_ascii_7bit(self, err_text)
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, err_text)
            self.assertNotIn(SERVER_PRIV, err_text)
            self.assertIn("Skipping first peer creation", err_text)

    def test_init_chained_first_peer_failure_preserves_server_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            # 1st wg genkey (init) succeeds, 2nd wg genkey (first peer) fails -> Exit 5 rollback on peer add only!
            runner.queue_responses(
                ["wg", "genkey"],
                [
                    CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""),
                    CommandResult(("wg", "genkey"), 1, "", "genkey failed"),
                ],
            )
            # After init finishes, wg0 is up when peer add runs
            runner.set_response(["wg", "show", "wg0"], CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""))
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stdout=out, stderr=err)

            # init prompts -> yes first peer -> peer name 'alice' -> default policy Y -> [2] save only -> confirm y -> ExecutionError (or rollback)
            answers = "\n\n\nn\n1\n\nY\n1\ny\ny\nalice\nY\n2\ny\n"
            io_obj = PromptIO(
                stdin=io.StringIO(answers),
                stdout=out,
                stderr=err,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(ExecutionError):
                run_interactive_init(ctx, io=io_obj)
            self.assertTrue(ctx.config_path.exists())
            self.assertIn("[INFO] Server initialization remains intact.", err.getvalue())

    def test_init_chained_first_peer_rollback_exit5_preserves_server_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            runner.queue_responses(
                ["wg", "genkey"],
                [
                    CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""),
                    CommandResult(("wg", "genkey"), 0, f"{PEER1_PRIV}\n", ""),
                ],
            )
            # First wg show (verify_init) -> 0; second (peer add preflight) -> 0 (up); syncconf fails -> Exit 5
            runner.set_response(["wg", "show", "wg0"], CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""))
            runner.set_response(["ip", "link", "show", "wg0"], CommandResult(("ip", "link", "show", "wg0"), 0, "up\n", ""))
            runner.set_response(
                ["wg", "syncconf", "wg0", str(Path(tmp) / "etc/wireguard/.wg0.syncconf")],
                CommandResult(("wg", "syncconf"), 0, "", ""),
            )
            # Fail any wg syncconf via callback
            orig_run = runner.run

            def fail_syncconf(
                args: Sequence[str],
                *,
                input_text: str | None = None,
                check: bool = True,
                env: Mapping[str, str] | None = None,
                redact_input: bool = False,
                stream_to_stderr: object | None = None,
            ) -> CommandResult:
                if tuple(args[:2]) == ("wg", "syncconf"):
                    res = CommandResult(tuple(args), 1, "", "syncconf boom")
                    if check:
                        raise ExecutionError("syncconf boom")
                    return res
                return orig_run(
                    args,
                    input_text=input_text,
                    check=check,
                    env=env,
                    redact_input=redact_input,
                    stream_to_stderr=stream_to_stderr,
                )

            runner.run = fail_syncconf  # type: ignore[method-assign]
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stdout=out, stderr=err)

            answers = "\n\n\nn\n1\n\nY\n1\ny\ny\nalice\nY\n2\ny\n"
            io_obj = PromptIO(
                stdin=io.StringIO(answers),
                stdout=out,
                stderr=err,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(WgRollbackSucceededError) as rb:
                run_interactive_init(ctx, io=io_obj)
            self.assertEqual(rb.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertIn("[INFO] Server initialization remains intact.", err.getvalue())
            loaded = load_server_config_file(ctx.config_path)
            self.assertEqual(len(loaded.peers), 0)

    def test_init_missing_wg_system_mode_vs_non_system_config_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Non-system --config-dir with missing wg -> Exit 3 immediately, no apt-get prompt!
            runner_missing = _standard_runner(wg_installed=False)
            sys_adapter = _make_system_adapter(root, runner_missing, is_root=False)
            custom_dir = root / "custom-wg"
            err_ns = io.StringIO()
            ctx_ns = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter, stdout=io.StringIO(), stderr=err_ns)
            io_ns = PromptIO(stdin=io.StringIO(""), stdout=ctx_ns.stdout, stderr=err_ns, stdin_is_tty=True, stdout_is_tty=True)
            with self.assertRaises(WgEnvironmentError) as env_ns:
                run_interactive_init(ctx_ns, io=io_ns)
            self.assertEqual(env_ns.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertNotIn("apt-get", err_ns.getvalue())

            # System mode root + missing wg: decline -> Exit 3
            sys_root = _make_system_adapter(root, runner_missing, is_root=True)
            err_decline = io.StringIO()
            ctx_sys = ExecutionContext.create(system=sys_root, stdout=io.StringIO(), stderr=err_decline)
            io_decline = PromptIO(stdin=io.StringIO("n\n"), stdout=ctx_sys.stdout, stderr=err_decline, stdin_is_tty=True, stdout_is_tty=True)
            with self.assertRaises(WgEnvironmentError):
                run_interactive_init(ctx_sys, io=io_decline)
            self.assertIn("Install via apt-get?", err_decline.getvalue())

            # System mode root + missing wg: accept -> installs wireguard-tools in Execute!
            runner_install = _standard_runner(wg_installed=False)
            runner_install.set_response(
                ["apt-get", "update", "-qq"],
                CommandResult(("apt-get", "update", "-qq"), 0, "Hit:1 ubuntu-archive\n", ""),
            )
            runner_install.set_response(
                ["apt-get", "install", "-y", "-qq", "wireguard-tools"],
                CommandResult(
                    ("apt-get", "install", "-y", "-qq", "wireguard-tools"),
                    0,
                    "Setting up wireguard-tools...\n",
                    "",
                ),
            )
            runner_install.set_response(["wg", "genkey"], CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""))
            sys_install = _make_system_adapter(root, runner_install, is_root=True)
            out_yes = io.StringIO()
            err_yes = io.StringIO()
            ctx_yes = ExecutionContext.create(system=sys_install, stdout=out_yes, stderr=err_yes)
            # y (install apt-get) + init prompts + detailed preview d + confirm y + skip first peer n
            answers = "y\n\n\n\nn\n1\n\nY\n1\nd\ny\nn\n"
            io_yes = PromptIO(stdin=io.StringIO(answers), stdout=ctx_yes.stdout, stderr=err_yes, stdin_is_tty=True, stdout_is_tty=True)
            res = run_interactive_init(ctx_yes, io=io_yes)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertTrue(res.verified)
            self.assertEqual(out_yes.getvalue(), "")
            self.assertIn("apt-get update -qq", err_yes.getvalue())
            self.assertIn("Setting up wireguard-tools...", err_yes.getvalue())
            apt_calls = [c for c in runner_install.calls if c.args[:1] == ("apt-get",)]
            self.assertEqual(
                [c.args for c in apt_calls],
                [
                    ("apt-get", "update", "-qq"),
                    ("apt-get", "install", "-y", "-qq", "wireguard-tools"),
                ],
            )
            for call in apt_calls:
                self.assertIs(call.stream_to_stderr, ctx_yes.stderr)

    def test_init_output_only_skips_firewall_and_ssh_prompts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            runner.set_response(["wg", "genkey"], CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""))
            sys_adapter = _make_system_adapter(root, runner, is_root=False, ssh_ports=())
            custom_dir = root / "out-wg"
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(
                config_dir=custom_dir,
                system=sys_adapter,
                stdout=out,
                stderr=err,
            )
            # output-only has no public IP auto-detect -> asks endpoint; then port, subnet, ipv6, tunnel, dns, preset, confirm, skip peer
            answers = "vpn.example.com\n\n\nn\n1\n\nY\ny\nn\n"
            io_obj = PromptIO(stdin=io.StringIO(answers), stdout=out, stderr=err, stdin_is_tty=True, stdout_is_tty=True)
            res = run_interactive_init(ctx, io=io_obj)
            self.assertIsNotNone(res)
            err_text = err.getvalue()
            self.assertIn("enabling --output-only mode", err_text)
            self.assertNotIn("Firewall setup:", err_text)
            self.assertNotIn("Enter SSH port", err_text)
            self.assertEqual(out.getvalue(), "")

    def test_init_route_conflict_manual_ssh_expanded_preset_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner(ssh_ports=())
            runner.set_response(
                ["ip", "-4", "route", "show"],
                CommandResult(("ip", "-4", "route", "show"), 0, "10.8.0.0/24 dev eth1\n", ""),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True, ssh_ports=())
            out = io.StringIO()
            err = io.StringIO()
            ctx_nossh = ExecutionContext.create(
                system=sys_adapter,
                stdout=out,
                stderr=err,
                env={"SSH_CONNECTION": "198.51.100.1 55555 203.0.113.10 badport"},
            )
            # endpoint default, port default, 10.8.0.0/24 (conflicts!) -> 10.9.0.0/24,
            # enable ipv6 y, ipv6 default, split tunnel 2, extra cidr 192.168.50.0/24, dns 9.9.9.9,
            # security preset n -> psk n, keepalive 15, store n,
            # firewall 2 (enable), manual ssh port 2222, confirm n (cancel)
            answers = (
                "\n\n10.8.0.0/24\n10.9.0.0/24\ny\n\n2\n192.168.50.0/24\n9.9.9.9\n"
                "n\nn\n15\nn\n2\n2222\nn\n"
            )
            io_obj = PromptIO(stdin=io.StringIO(answers), stdout=out, stderr=err, stdin_is_tty=True, stdout_is_tty=True)
            with self.assertRaises(ConflictError):
                run_interactive_init(ctx_nossh, io=io_obj)
            err_text = err.getvalue()
            self.assertIn("conflicts with existing host route", err_text)
            self.assertIn("SSH_CONNECTION hint:", err_text)
            self.assertIn("Use per-peer PresharedKey?", err_text)
            self.assertIn("Keepalive: 15s", err_text)
            self.assertIn("Store client keys: no", err_text)
            self.assertIn("SSH ports: 2222", err_text)
            self.assertFalse(ctx_nossh.config_path.exists())

            # Dry-run skips confirm and first peer, writes masked plan to stdout
            out_dry = io.StringIO()
            err_dry = io.StringIO()
            runner_dry = _standard_runner(wg_installed=False)
            sys_dry = _make_system_adapter(root, runner_dry, is_root=False)
            ctx_dry = ExecutionContext.create(system=sys_dry, stdout=out_dry, stderr=err_dry, dry_run=True)
            ov = InitOverrides(
                endpoint="vpn.example.com",
                port=51820,
                subnet="10.12.0.0/24",
                enable_ipv6=False,
                tunnel_mode=TunnelMode.FULL,
                dns=["1.1.1.1"],
                use_psk=True,
                keepalive=25,
                store_client_key=True,
                enable_firewall=False,
            )
            io_dry = PromptIO(stdin=io.StringIO(""), stdout=out_dry, stderr=err_dry, stdin_is_tty=True, stdout_is_tty=True)
            dry_res = run_interactive_init(ctx_dry, overrides=ov, io=io_dry)
            self.assertIsNotNone(dry_res)
            assert dry_res is not None
            self.assertTrue(dry_res.dry_run)
            self.assertIn("[PLAN] Action: init", out_dry.getvalue())
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, out_dry.getvalue())
            self.assertNotIn("Add your first peer", err_dry.getvalue())
            self.assertFalse(ctx_dry.config_path.exists())


class TestInteractivePeerFlows(unittest.TestCase):
    def test_peer_add_validation_qrencode_missing_system_vs_output_only_and_non_tty_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) System mode, qrencode missing, Abort -> ConflictError (from_menu=False), None (from_menu=True)
            runner_no_qr = _standard_runner(qrencode_installed=False)
            sys_root = _make_system_adapter(root, runner_no_qr, is_root=True)
            ctx_sys = ExecutionContext.create(system=sys_root, stdout=io.StringIO(), stderr=io.StringIO())
            _write_sample_server(ctx_sys)

            # Invalid peer name -> retry -> alice -> default policy Y -> [1] Save+QR -> [3] Abort
            io_abort = PromptIO(
                stdin=io.StringIO("bad name\nalice\nY\n1\n3\n"),
                stdout=ctx_sys.stdout,
                stderr=ctx_sys.stderr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(ConflictError) as abort_err:
                run_interactive_peer_add(ctx_sys, io=io_abort, from_menu=False)
            self.assertEqual(abort_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            io_abort_menu = PromptIO(
                stdin=io.StringIO("alice\nY\n1\n3\n"),
                stdout=ctx_sys.stdout,
                stderr=ctx_sys.stderr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            self.assertIsNone(run_interactive_peer_add(ctx_sys, io=io_abort_menu, from_menu=True))

            # 2) Non-system --config-dir, qrencode missing: apt-get option completely excluded!
            custom_dir = root / "non-sys-wg"
            err_ns = io.StringIO()
            out_ns = io.StringIO()
            sys_nonroot = _make_system_adapter(root, runner_no_qr, is_root=False)
            ctx_ns = ExecutionContext.create(config_dir=custom_dir, system=sys_nonroot, stdout=out_ns, stderr=err_ns)
            _write_sample_server(ctx_ns)
            # alice -> Y -> [1] Save+QR -> [1] Switch to file-only save (0600) -> confirm y
            io_ns = PromptIO(
                stdin=io.StringIO("alice\nY\n1\n1\ny\n"),
                stdout=out_ns,
                stderr=err_ns,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_ns = run_interactive_peer_add(ctx_ns, io=io_ns)
            self.assertIsNotNone(res_ns)
            assert res_ns is not None
            self.assertFalse(res_ns.qr_printed)
            self.assertTrue(ctx_ns.client_config_path("alice").exists())
            self.assertNotIn("apt-get", err_ns.getvalue())
            self.assertEqual(out_ns.getvalue(), "")

            # 3) Non-TTY stdout QR confirmation declined BEFORE execute_peer_add -> NO files created!
            runner_qr = _standard_runner(qrencode_installed=True)
            sys_qr = _make_system_adapter(root, runner_qr, is_root=False)
            out_decl = io.StringIO()
            err_decl = io.StringIO()
            ctx_decl = ExecutionContext.create(config_dir=custom_dir, system=sys_qr, stdout=out_decl, stderr=err_decl)
            # bob -> Y -> [1] Save+QR -> confirm y -> non-TTY QR warning n!
            io_decl = PromptIO(
                stdin=io.StringIO("bob\nY\n1\ny\nn\n"),
                stdout=out_decl,
                stderr=err_decl,
                stdin_is_tty=True,
                stdout_is_tty=False,
            )
            with self.assertRaises(ConflictError):
                run_interactive_peer_add(ctx_decl, io=io_decl, from_menu=False)
            self.assertFalse(ctx_decl.client_config_path("bob").exists())
            self.assertNotIn("bob", read_secure_file(ctx_decl.config_path))
            self.assertEqual(out_decl.getvalue(), "")

            # 4) Non-TTY stdout + non-TTY stdin QR -> ValidationError (Exit 2), NO files created!
            io_badtty = PromptIO(
                stdin=io.StringIO("bob\nY\n1\n"),
                stdout=out_decl,
                stderr=io.StringIO(),
                stdin_is_tty=False,
                stdout_is_tty=False,
            )
            with self.assertRaises(ValidationError) as v_err:
                run_interactive_peer_add(ctx_decl, io=io_badtty)
            self.assertEqual(v_err.exception.exit_code, ExitCode.USAGE_ERROR)
            self.assertFalse(ctx_decl.client_config_path("bob").exists())

    def test_peer_add_onetime_file_and_plaintext_stdout_and_duplicate_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            cfg_dir = root / "wg-cfg"
            out_dir = root / "exports"
            out_dir.mkdir(parents=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter, stdout=out, stderr=err)
            _write_sample_server(ctx, with_peer=True)

            # One-time file [3] -> [b], retry duplicate 'alice' -> 'bob', policy n -> split + dns none
            ext_file = out_dir / "bob.conf"
            answers = f"alice\nbob\nn\n2\n192.168.99.0/24\nnone\n3\nb\n{ext_file}\ny\n"
            io_obj = PromptIO(stdin=io.StringIO(answers), stdout=out, stderr=err, stdin_is_tty=True, stdout_is_tty=True)
            res = run_interactive_peer_add(ctx, io=io_obj)
            self.assertIsNotNone(res)
            assert res is not None
            self.assertIsNone(res.client_config_path)
            self.assertFalse(ctx.client_config_path("bob").exists())
            self.assertTrue(ext_file.exists())
            self.assertEqual(stat.S_IMODE(os.lstat(ext_file).st_mode), 0o600)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("already exists", err.getvalue())

            # One-time plaintext to stdout [3] -> [c] -> confirm y
            out_plain = io.StringIO()
            err_plain = io.StringIO()
            ctx_plain = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter, stdout=out_plain, stderr=err_plain)
            io_plain = PromptIO(
                stdin=io.StringIO("carol\nY\n3\nc\ny\ny\n"),
                stdout=out_plain,
                stderr=err_plain,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_plain = run_interactive_peer_add(ctx_plain, io=io_plain)
            self.assertIsNotNone(res_plain)
            carol_priv = _key(10)
            self.assertIn(f"PrivateKey = {carol_priv}", out_plain.getvalue())
            self.assertNotIn(carol_priv, err_plain.getvalue())
            self.assertFalse(ctx_plain.client_config_path("carol").exists())

    def test_peer_remove_show_and_qr_interactive_flows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_root = _make_system_adapter(root, runner, is_root=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_root, stdout=out, stderr=err)
            _write_sample_server(ctx, with_peer=True, with_unmanaged=True)

            # peer show masked (select peer 1)
            io_show = PromptIO(stdin=io.StringIO("1\n"), stdout=out, stderr=err, stdin_is_tty=True, stdout_is_tty=True)
            shown = run_interactive_peer_show(ctx, reveal_secrets=False, io=io_show)
            self.assertIsNotNone(shown)
            self.assertIn(REDACTED_VALUE, out.getvalue())
            self.assertNotIn(PEER1_PRIV, out.getvalue())

            # peer show --reveal-secrets declined -> ConflictError, plaintext NOT printed
            out_rev = io.StringIO()
            err_rev = io.StringIO()
            ctx_rev = ExecutionContext.create(system=sys_root, stdout=out_rev, stderr=err_rev)
            io_rev_no = PromptIO(stdin=io.StringIO("n\n"), stdout=out_rev, stderr=err_rev, stdin_is_tty=True, stdout_is_tty=True)
            with self.assertRaises(ConflictError):
                run_interactive_peer_show(ctx_rev, name="alice", reveal_secrets=True, io=io_rev_no)
            self.assertEqual(out_rev.getvalue(), "")
            self.assertIn("remains in scrollback", err_rev.getvalue())

            # peer show --reveal-secrets accepted -> plaintext printed to stdout
            io_rev_yes = PromptIO(stdin=io.StringIO("y\n"), stdout=out_rev, stderr=err_rev, stdin_is_tty=True, stdout_is_tty=True)
            run_interactive_peer_show(ctx_rev, name="alice", reveal_secrets=True, io=io_rev_yes)
            self.assertIn(PEER1_PRIV, out_rev.getvalue())

            # peer qr: non-system config dir + missing qrencode -> Exit 3, no apt-get prompt!
            runner_noqr = _standard_runner(qrencode_installed=False)
            sys_ns = _make_system_adapter(root, runner_noqr, is_root=False)
            err_qr_ns = io.StringIO()
            ctx_qr_ns = ExecutionContext.create(config_dir=root / "ns", system=sys_ns, stdout=io.StringIO(), stderr=err_qr_ns)
            _write_sample_server(ctx_qr_ns, with_peer=True)
            io_qr_ns = PromptIO(stdin=io.StringIO("y\n"), stdout=ctx_qr_ns.stdout, stderr=err_qr_ns, stdin_is_tty=True, stdout_is_tty=True)
            with self.assertRaises(WgEnvironmentError) as qr_env:
                run_interactive_peer_qr(ctx_qr_ns, name="alice", io=io_qr_ns)
            self.assertEqual(qr_env.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertNotIn("apt-get", err_qr_ns.getvalue())

            # peer qr: system mode missing qrencode -> install prompt Y + non-TTY stdout confirm y
            out_qr_sys = io.StringIO()
            err_qr_sys = io.StringIO()
            sys_qr_sys = _make_system_adapter(root, runner_noqr, is_root=True)
            ctx_qr_sys = ExecutionContext.create(system=sys_qr_sys, stdout=out_qr_sys, stderr=err_qr_sys)
            io_qr_sys = PromptIO(stdin=io.StringIO("y\ny\n"), stdout=out_qr_sys, stderr=err_qr_sys, stdin_is_tty=True, stdout_is_tty=False)
            qr_res = run_interactive_peer_qr(ctx_qr_sys, name="alice", io=io_qr_sys)
            self.assertIsNotNone(qr_res)
            self.assertIn("QR_CODE", out_qr_sys.getvalue())
            self.assertIn("Install via apt-get?", err_qr_sys.getvalue())

            # peer remove interactive (unmanaged excluded from selection, only alice shown)
            out_rm = io.StringIO()
            err_rm = io.StringIO()
            ctx_rm = ExecutionContext.create(system=sys_root, stdout=out_rm, stderr=err_rm)
            io_rm = PromptIO(stdin=io.StringIO("1\ny\n"), stdout=out_rm, stderr=err_rm, stdin_is_tty=True, stdout_is_tty=True)
            rm_res = run_interactive_peer_remove(ctx_rm, io=io_rm)
            self.assertIsNotNone(rm_res)
            self.assertFalse(ctx_rm.client_config_path("alice").exists())
            self.assertEqual(out_rm.getvalue(), "")


class TestStandaloneInteractiveMenu(unittest.TestCase):
    def test_menu_rejects_non_interactive_and_propagates_implicit_output_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            runner.set_response(["wg", "genkey"], CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""))
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            custom_dir = root / "menu-wg"

            ctx_nonint = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter, non_interactive=True)
            with self.assertRaises(ValidationError) as ni_err:
                run_interactive_menu(ctx_nonint)
            self.assertEqual(ni_err.exception.exit_code, ExitCode.USAGE_ERROR)

            # Uninitialized -> skip init (n) -> ExitCode.OK
            out_skip = io.StringIO()
            err_skip = io.StringIO()
            ctx_skip = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter, stdout=out_skip, stderr=err_skip)
            io_skip = PromptIO(stdin=io.StringIO("n\n"), stdout=out_skip, stderr=err_skip, stdin_is_tty=True, stdout_is_tty=True)
            self.assertEqual(run_interactive_menu(ctx_skip, io=io_skip), ExitCode.OK)
            self.assertEqual(out_skip.getvalue(), "")
            self.assertIn("enabling --output-only mode", err_skip.getvalue())

            # Uninitialized -> init -> skip first peer -> enters 1..5, 0 menu loop -> 0 Exit
            out_full = io.StringIO()
            err_full = io.StringIO()
            ctx_full = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter, stdout=out_full, stderr=err_full)
            # Start init y -> endpoint -> port -> v4 -> ipv6 n -> full 1 -> dns -> preset Y -> confirm y -> skip first peer n -> menu 2 (no peers!) -> menu 0 Exit
            answers = "y\nvpn.example.com\n\n\nn\n1\n\nY\ny\nn\n2\n0\n"
            io_full = PromptIO(stdin=io.StringIO(answers), stdout=out_full, stderr=err_full, stdin_is_tty=True, stdout_is_tty=True)
            rc = run_interactive_menu(ctx_full, io=io_full)
            self.assertEqual(rc, ExitCode.OK)
            self.assertTrue(ctx_full.config_path.exists())
            err_text = err_full.getvalue()
            _assert_pure_ascii_7bit(self, err_text)
            self.assertIn("[INFO] No managed peers found.", err_text)
            self.assertIn("Peers     : 0 managed, 0 unmanaged", err_text)
            self.assertEqual(out_full.getvalue(), "")

    def test_menu_dry_run_exits_after_uninitialized_init_and_handles_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            custom_dir = root / "menu-dry"
            out_dry = io.StringIO()
            err_dry = io.StringIO()
            ctx_dry = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter, stdout=out_dry, stderr=err_dry, dry_run=True)
            answers = "y\nvpn.example.com\n\n\nn\n1\n\nY\n"
            io_dry = PromptIO(stdin=io.StringIO(answers), stdout=out_dry, stderr=err_dry, stdin_is_tty=True, stdout_is_tty=True)
            self.assertEqual(run_interactive_menu(ctx_dry, io=io_dry), ExitCode.OK)
            self.assertIn("[PLAN] Action: init", out_dry.getvalue())
            self.assertFalse(ctx_dry.config_path.exists())

            # Initialized server in dry-run executes menu actions (peer add dry-run) without modifying disk, then exits.
            init_dir = root / "menu-dry-existing"
            out_init_dry = io.StringIO()
            err_init_dry = io.StringIO()
            ctx_dry_existing = ExecutionContext.create(
                config_dir=init_dir,
                system=sys_adapter,
                stdout=out_init_dry,
                stderr=err_init_dry,
                dry_run=True,
            )
            _write_sample_server(ctx_dry_existing, with_peer=True)
            before_conf = read_secure_file(ctx_dry_existing.config_path)
            io_dry_existing = PromptIO(
                stdin=io.StringIO("1\nbob\nY\n2\n0\n"),
                stdout=out_init_dry,
                stderr=err_init_dry,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            self.assertEqual(run_interactive_menu(ctx_dry_existing, io=io_dry_existing), ExitCode.OK)
            self.assertIn("[PLAN] Action: peer add bob", out_init_dry.getvalue())
            self.assertEqual(read_secure_file(ctx_dry_existing.config_path), before_conf)
            self.assertFalse(ctx_dry_existing.client_config_path("bob").exists())

    def test_menu_all_branches_list_show_qr_remove_reinit_and_error_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            custom_dir = root / "menu-ops"
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter, stdout=out, stderr=err)
            _write_sample_server(ctx, with_peer=True, with_unmanaged=True)

            # Sequence:
            # 3 (List peers) -> 4 -> 1 (alice) -> 2 (Show masked) ->
            # 4 -> 1 (alice) -> 3 (Reveal secrets -> y) ->
            # 4 -> 1 (alice) -> 1 (Print QR; stdout is TTY here) ->
            # 1 (Add peer 'alice' duplicate -> re-prompts -> 'bob' -> Y -> 2 save only -> y) ->
            # 2 (Remove peer -> 2 'bob' -> y confirm) ->
            # 5 (Re-init -> single confirm n cancels back to menu) ->
            # 5 (Re-init -> endpoint -> defaults -> confirm y -> skip peer n) ->
            # 0 (Exit)
            answers = (
                "3\n"
                "4\n1\n2\n"
                "4\n1\n3\ny\n"
                "4\n1\n1\n"
                "1\nalice\nbob\nY\n2\ny\n"
                "2\n2\ny\n"
                "5\nvpn2.example.com\n\n\nn\n1\n\nY\nn\n"
                "5\nvpn2.example.com\n\n\nn\n1\n\nY\ny\nn\n"
                "0\n"
            )
            io_obj = PromptIO(
                stdin=io.StringIO(answers),
                stdout=out,
                stderr=err,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            rc = run_interactive_menu(ctx, io=io_obj)
            self.assertEqual(rc, ExitCode.OK)

            out_text = out.getvalue()
            err_text = err.getvalue()
            _assert_pure_ascii_7bit(self, err_text)
            self.assertIn("NAME", out_text)
            self.assertIn(REDACTED_VALUE, out_text)
            self.assertIn(PEER1_PRIV, out_text)
            self.assertIn("QR_CODE", out_text)
            self.assertIn("[OK] Removed peer 'bob' from", err_text)
            self.assertIn(
                "[WARN] Existing config and clients/ will be archived to backups/ before replacement.",
                err_text,
            )
            # Ensure re-init occurred and backups/ directory has archived snapshot
            archives = list(ctx.backups_dir.iterdir())
            self.assertEqual(len(archives), 1)
            reloaded = load_server_config_file(ctx.config_path)
            self.assertEqual(reloaded.metadata.endpoint, "vpn2.example.com")
            self.assertEqual(len(reloaded.peers), 0)

    def test_menu_exception_policy_fatal_propagates_and_recoverable_loops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_root = _make_system_adapter(root, runner, is_root=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_root, stdout=out, stderr=err)
            _write_sample_server(ctx, with_peer=True)

            # 1) Non-TTY QR ValidationError (stdin_is_tty=False, stdout_is_tty=False) MUST propagate immediately!
            io_non_tty_qr = PromptIO(
                stdin=io.StringIO("4\n1\n1\n0\n"),
                stdout=out,
                stderr=err,
                stdin_is_tty=False,
                stdout_is_tty=False,
            )
            with self.assertRaises(ValidationError) as qr_exc:
                run_interactive_menu(ctx, io=io_non_tty_qr)
            self.assertEqual(qr_exc.exception.exit_code, ExitCode.USAGE_ERROR)

            # 2) WgRollbackFailedError (Exit 6) MUST propagate immediately!
            runner_rb6 = _standard_runner(iface_up=True, svc_enabled=False)
            runner_rb6.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], CommandResult(("systemctl",), 1, "", "boom"))
            runner_rb6.set_response(["systemctl", "start", "wg-quick@wg0"], CommandResult(("systemctl",), 1, "", "restore boom"))
            sys_rb6 = _make_system_adapter(root / "rb6", runner_rb6, is_root=True)
            ctx_rb6 = ExecutionContext.create(system=sys_rb6, stdout=io.StringIO(), stderr=io.StringIO())
            _write_sample_server(ctx_rb6, with_peer=True)
            io_rb6 = PromptIO(
                stdin=io.StringIO("5\n\n\n\nn\n1\n\nY\n1\ny\n0\n"),
                stdout=ctx_rb6.stdout,
                stderr=ctx_rb6.stderr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(WgRollbackFailedError) as rb6_exc:
                run_interactive_menu(ctx_rb6, io=io_rb6)
            self.assertEqual(rb6_exc.exception.exit_code, ExitCode.ROLLBACK_FAILED)

            # 3) WgInterruptedError (Exit 130) MUST propagate immediately!
            runner_int = _standard_runner()

            def raise_kb(*_a: object, **_kw: object) -> CommandResult:
                raise KeyboardInterrupt("ctrl-c")

            runner_int.set_response(["wg", "genkey"], raise_kb)
            sys_int = _make_system_adapter(root, runner_int, is_root=True)
            ctx_int = ExecutionContext.create(system=sys_int, stdout=io.StringIO(), stderr=io.StringIO())
            io_int = PromptIO(
                stdin=io.StringIO("1\nbob\nY\n2\ny\n0\n"),
                stdout=ctx_int.stdout,
                stderr=ctx_int.stderr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(WgInterruptedError) as int_exc:
                run_interactive_menu(ctx_int, io=io_int)
            self.assertEqual(int_exc.exception.exit_code, ExitCode.SIGINT)

            # 4) Recoverable WgEnvironmentError returns to menu loop, then 0 exits cleanly!
            runner_rec = _standard_runner(qrencode_installed=False)
            sys_rec = _make_system_adapter(root, runner_rec, is_root=False)
            err_rec = io.StringIO()
            ctx_rec = ExecutionContext.create(config_dir=root / "rec-ns", system=sys_rec, stdout=io.StringIO(), stderr=err_rec)
            _write_sample_server(ctx_rec, with_peer=True)
            io_rec = PromptIO(
                stdin=io.StringIO("4\n1\n1\n0\n"),
                stdout=ctx_rec.stdout,
                stderr=err_rec,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            self.assertEqual(run_interactive_menu(ctx_rec, io=io_rec), ExitCode.OK)
            self.assertIn("[ERR] Missing required command 'qrencode'", err_rec.getvalue())


class TestM12PromptsAuditRegressions(unittest.TestCase):
    def test_m12_p1_04_inherited_no_store_client_key_explicit_delivery_and_qrencode_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) System mode: # WG_SETUP_STORE_CLIENT_KEY=false + PeerAddOverrides(name="bob", qr=True)
            #    with missing qrencode -> key-loss warning + one-time [1]..[4] alternatives.
            runner_sys = _standard_runner(qrencode_installed=False)
            sys_root = _make_system_adapter(root / "sys", runner_sys, is_root=True)
            err_sys = io.StringIO()
            ctx_sys = ExecutionContext.create(system=sys_root, stdout=io.StringIO(), stderr=err_sys)
            _write_sample_server(ctx_sys, store_client_key=False)

            io_abort = PromptIO(
                stdin=io.StringIO("Y\n4\n"),
                stdout=ctx_sys.stdout,
                stderr=err_sys,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(ConflictError):
                run_interactive_peer_add(
                    ctx_sys,
                    overrides=PeerAddOverrides(name="bob", qr=True),
                    io=io_abort,
                    from_menu=False,
                )
            sys_err_text = err_sys.getvalue()
            self.assertIn(
                "[WARN] Client PrivateKey will NOT be saved on the server.",
                sys_err_text,
            )
            self.assertIn("[1] Install qrencode via apt-get", sys_err_text)
            self.assertIn("[2] Switch to one-time file (--output <path>, 0600)", sys_err_text)
            self.assertIn("[3] Switch to one-time plaintext to stdout", sys_err_text)
            self.assertIn("[4] Abort", sys_err_text)
            self.assertNotIn("Switch to file-only save (0600)", sys_err_text)
            self.assertFalse(ctx_sys.client_config_path("bob").exists())

            # 2) Non-system --config-dir: # WG_SETUP_STORE_CLIENT_KEY=false + PeerAddOverrides(name="bob", qr=True)
            #    with missing qrencode -> key-loss warning + one-time [1]..[3] without apt-get!
            runner_ns = _standard_runner(qrencode_installed=False)
            sys_ns = _make_system_adapter(root / "ns-host", runner_ns, is_root=False)
            ns_dir = root / "ns-wg"
            out_ns = io.StringIO()
            err_ns = io.StringIO()
            ctx_ns = ExecutionContext.create(
                config_dir=ns_dir,
                system=sys_ns,
                stdout=out_ns,
                stderr=err_ns,
            )
            _write_sample_server(ctx_ns, store_client_key=False)

            io_ns = PromptIO(
                stdin=io.StringIO("Y\n2\ny\ny\n"),
                stdout=out_ns,
                stderr=err_ns,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_ns = run_interactive_peer_add(
                ctx_ns,
                overrides=PeerAddOverrides(name="bob", qr=True),
                io=io_ns,
            )
            self.assertIsNotNone(res_ns)
            ns_err_text = err_ns.getvalue()
            self.assertIn(
                "[WARN] Client PrivateKey will NOT be saved on the server.",
                ns_err_text,
            )
            self.assertIn("[1] Switch to one-time file (--output <path>, 0600)", ns_err_text)
            self.assertIn("[2] Switch to one-time plaintext to stdout", ns_err_text)
            self.assertIn("[3] Abort", ns_err_text)
            self.assertNotIn("apt-get", ns_err_text)
            self.assertIn("PrivateKey =", out_ns.getvalue())
            self.assertFalse(ctx_ns.client_config_path("bob").exists())

            # 3) Explicit output_path / print_stdout with inherited store_client_key=False also warns.
            ext_dir = ensure_secure_dir(root / "exports", mode=0o700)
            ext_file = ext_dir / "carol.conf"
            err_out = io.StringIO()
            ctx_out = ExecutionContext.create(
                config_dir=ns_dir,
                system=sys_ns,
                stdout=io.StringIO(),
                stderr=err_out,
            )
            io_out = PromptIO(
                stdin=io.StringIO("Y\ny\n"),
                stdout=ctx_out.stdout,
                stderr=err_out,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_out = run_interactive_peer_add(
                ctx_out,
                overrides=PeerAddOverrides(name="carol", output_path=ext_file),
                io=io_out,
            )
            self.assertIsNotNone(res_out)
            self.assertIn(
                "[WARN] Client PrivateKey will NOT be saved on the server.",
                err_out.getvalue(),
            )
            self.assertTrue(ext_file.exists())
            self.assertFalse(ctx_out.client_config_path("carol").exists())

            out_std = io.StringIO()
            err_std = io.StringIO()
            ctx_std = ExecutionContext.create(
                config_dir=ns_dir,
                system=sys_ns,
                stdout=out_std,
                stderr=err_std,
            )
            io_std = PromptIO(
                stdin=io.StringIO("Y\ny\n"),
                stdout=out_std,
                stderr=err_std,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_std = run_interactive_peer_add(
                ctx_std,
                overrides=PeerAddOverrides(name="dave", print_stdout=True),
                io=io_std,
            )
            self.assertIsNotNone(res_std)
            self.assertIn(
                "[WARN] Client PrivateKey will NOT be saved on the server.",
                err_std.getvalue(),
            )
            self.assertIn("PrivateKey =", out_std.getvalue())
            self.assertFalse(ctx_std.client_config_path("dave").exists())

    def test_m12_p2_29_reinit_from_menu_force_default_and_precondition_before_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # (a) reinit_from_menu=True with overrides=None ignores wg0's own route & archives.
            runner = _standard_runner(iface_up=True, svc_enabled=True)
            runner.set_response(
                ["ip", "-4", "route", "show"],
                CommandResult(
                    ("ip", "-4", "route", "show"),
                    0,
                    "default via 192.0.2.1 dev eth0\n10.8.0.0/24 dev wg0 proto kernel scope link\n",
                    "",
                ),
            )
            sys_root = _make_system_adapter(root / "reinit", runner, is_root=True)
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_root, stdout=out, stderr=err)
            _write_sample_server(ctx, with_peer=True)

            # endpoint(default), port(default), v4(default 10.8.0.0/24!), ipv6(N),
            # full(1), dns(default), preset(Y), firewall(1), confirm(y), first peer(n)
            answers = "\n\n\nn\n1\n\nY\n1\ny\nn\n"
            io_obj = PromptIO(
                stdin=io.StringIO(answers),
                stdout=out,
                stderr=err,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res = run_interactive_init(
                ctx,
                overrides=None,
                io=io_obj,
                from_menu=True,
                reinit_from_menu=True,
            )
            self.assertIsNotNone(res)
            assert res is not None
            self.assertIsNotNone(res.archive_dir)
            self.assertNotIn("Existing server config found", err.getvalue())
            self.assertNotIn("conflicts with existing host route", err.getvalue())

            # (b) is_root=False on 0700 system config_dir raises WgEnvironmentError (Exit 3)
            #     BEFORE _inspect_regular_file_state or any prompt!
            sys_nonroot = _make_system_adapter(root / "nonroot", _standard_runner(), is_root=False)
            ensure_secure_dir(sys_nonroot.paths.default_config_dir, mode=0o700)
            err_nr = io.StringIO()
            ctx_nr = ExecutionContext.create(system=sys_nonroot, stdout=io.StringIO(), stderr=err_nr)
            io_nr = PromptIO(
                stdin=io.StringIO("2\n"),
                stdout=ctx_nr.stdout,
                stderr=err_nr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with mock.patch(
                "wg_setup.prompts._inspect_regular_file_state",
                side_effect=AssertionError("must not inspect config_path before require_root"),
            ):
                with self.assertRaises(WgEnvironmentError) as nr_exc:
                    run_interactive_init(ctx_nr, io=io_nr)
            self.assertEqual(nr_exc.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertEqual(err_nr.getvalue(), "")

    def test_m12_p2_30_chained_first_peer_fatal_propagation_vs_recoverable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)

            for idx, (exc_to_raise, expect_intact) in enumerate(
                [
                    (WgRollbackFailedError("rb failed"), False),
                    (KeyboardInterrupt(), False),
                    (ExecutionError("recoverable"), True),
                ]
            ):
                cfg_dir = root / f"init-{idx}"
                out = io.StringIO()
                err = io.StringIO()
                ctx = ExecutionContext.create(
                    config_dir=cfg_dir,
                    system=sys_adapter,
                    stdout=out,
                    stderr=err,
                )
                io_obj = PromptIO(
                    stdin=io.StringIO("vpn.example.com\n\n\nn\n1\n\nY\ny\ny\n"),
                    stdout=out,
                    stderr=err,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                )
                with mock.patch("wg_setup.prompts.run_interactive_peer_add", side_effect=exc_to_raise):
                    with self.assertRaises(type(exc_to_raise)):
                        run_interactive_init(ctx, io=io_obj)
                if expect_intact:
                    self.assertIn("[INFO] Server initialization remains intact.", err.getvalue())
                else:
                    self.assertNotIn("Server initialization remains intact", err.getvalue())

            # User canceling first peer (peer_res is None) returns InitResult cleanly.
            cfg_skip = root / "init-skip"
            out_skip = io.StringIO()
            err_skip = io.StringIO()
            ctx_skip = ExecutionContext.create(
                config_dir=cfg_skip,
                system=sys_adapter,
                stdout=out_skip,
                stderr=err_skip,
            )
            io_skip = PromptIO(
                stdin=io.StringIO("vpn.example.com\n\n\nn\n1\n\nY\ny\ny\n"),
                stdout=out_skip,
                stderr=err_skip,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with mock.patch("wg_setup.prompts.run_interactive_peer_add", return_value=None):
                res_skip = run_interactive_init(ctx_skip, io=io_skip)
            self.assertIsNotNone(res_skip)
            self.assertIn(
                "[INFO] First peer setup skipped. Server initialization remains intact.",
                err_skip.getvalue(),
            )

    def test_m12_p2_31_prompt_io_dynamic_tracked_secret_and_eof_reset(self) -> None:
        class _TwoPhaseStream:
            def __init__(self) -> None:
                self._reads = ["", "after-eof\n"]

            def readline(self) -> str:
                if self._reads:
                    return self._reads.pop(0)
                return ""

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_adapter = _make_system_adapter(root, _standard_runner())
            out = io.StringIO()
            err = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stdout=out, stderr=err)
            io_obj = PromptIO.from_context(
                ctx,
                stdin=_TwoPhaseStream(),  # type: ignore[arg-type]
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            # Track secret AFTER PromptIO.from_context(ctx) and verify dynamic redaction.
            ctx.track_secret(SERVER_PRIV)
            io_obj.write_err(f"Unexpected token {SERVER_PRIV} leaked")
            self.assertNotIn(SERVER_PRIV, err.getvalue())
            self.assertIn(REDACTED_VALUE, err.getvalue())

            # First read_line hits EOF -> eof_seen=True; next read_line gets line -> eof_seen=False.
            self.assertIsNone(io_obj.read_line("First: "))
            self.assertTrue(io_obj.eof_seen)
            self.assertEqual(io_obj.read_line("Second: "), "after-eof")
            self.assertFalse(io_obj.eof_seen)

    def test_m12_p2_32_pass9_init_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_runner()
            sys_root = _make_system_adapter(root / "sys", runner, is_root=True)

            # 1) Direct init existing-config [1] Cancel (from_menu=False vs True) and [2] Archive.
            ctx_ex = ExecutionContext.create(system=sys_root, stdout=io.StringIO(), stderr=io.StringIO())
            _write_sample_server(ctx_ex, with_peer=True)

            io_c1 = PromptIO(stdin=io.StringIO("1\n"), stdout=ctx_ex.stdout, stderr=ctx_ex.stderr, stdin_is_tty=True, stdout_is_tty=True)
            with self.assertRaises(ConflictError):
                run_interactive_init(ctx_ex, io=io_c1, from_menu=False)

            err_c2 = io.StringIO()
            ctx_ex_menu = ExecutionContext.create(system=sys_root, stdout=io.StringIO(), stderr=err_c2)
            io_c2 = PromptIO(stdin=io.StringIO("1\n"), stdout=ctx_ex_menu.stdout, stderr=err_c2, stdin_is_tty=True, stdout_is_tty=True)
            self.assertIsNone(run_interactive_init(ctx_ex_menu, io=io_c2, from_menu=True))
            self.assertIn("[INFO] Initialization cancelled", err_c2.getvalue())

            # [2] Archive on existing config (from_menu=False)
            io_arch = PromptIO(
                stdin=io.StringIO("2\n\n\n\nn\n1\n\nY\n1\ny\nn\n"),
                stdout=ctx_ex.stdout,
                stderr=ctx_ex.stderr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_arch = run_interactive_init(ctx_ex, io=io_arch, from_menu=False)
            self.assertIsNotNone(res_arch)
            assert res_arch is not None
            self.assertIsNotNone(res_arch.archive_dir)
            self.assertTrue(res_arch.archive_dir.exists())

            # 2) EOF cancellation at every init prompt stage.
            runner_nossh = _standard_runner(public_ip=None, ssh_ports=())  # type: ignore[arg-type]
            sys_nossh = _make_system_adapter(root / "eof-host", runner_nossh, is_root=True, ssh_ports=())
            eof_inputs = [
                "",                                                # endpoint
                "203.0.113.10\n",                                  # port
                "203.0.113.10\n51820\n",                           # subnet
                "203.0.113.10\n51820\n10.8.0.0/24\n",              # enable_ipv6
                "203.0.113.10\n51820\n10.8.0.0/24\nn\n",           # tunnel_mode
                "203.0.113.10\n51820\n10.8.0.0/24\nn\n1\n",        # dns
                "203.0.113.10\n51820\n10.8.0.0/24\nn\n1\n1.1.1.1\n",  # security_preset
                "203.0.113.10\n51820\n10.8.0.0/24\nn\n1\n1.1.1.1\ny\n",  # firewall
                "203.0.113.10\n51820\n10.8.0.0/24\nn\n1\n1.1.1.1\ny\n2\n",  # manual_ssh
                "203.0.113.10\n51820\n10.8.0.0/24\nn\n1\n1.1.1.1\ny\n1\n",  # confirm_plan
            ]
            for seq in eof_inputs:
                ctx_eof = ExecutionContext.create(system=sys_nossh, stdout=io.StringIO(), stderr=io.StringIO())
                io_eof = PromptIO(
                    stdin=io.StringIO(seq),
                    stdout=ctx_eof.stdout,
                    stderr=ctx_eof.stderr,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                )
                with self.assertRaises(ConflictError):
                    run_interactive_init(ctx_eof, io=io_eof, from_menu=False)
                self.assertFalse(ctx_eof.config_path.exists())

            # 3) Explicit --output-only --auto-install-deps with missing wg -> Exit 3, no apt-get.
            runner_nowg = _standard_runner(wg_installed=False)
            sys_nowg = _make_system_adapter(root / "nowg", runner_nowg, is_root=True)
            ctx_oo = ExecutionContext.create(
                system=sys_nowg,
                output_only=True,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            with self.assertRaises(WgEnvironmentError) as oo_err:
                run_interactive_init(
                    ctx_oo,
                    overrides=InitOverrides(auto_install_deps=True),
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_oo.stdout, stderr=ctx_oo.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            self.assertEqual(oo_err.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_nowg.calls))

            # 4) InitOverrides(tunnel_mode=FULL, allowed_ips=...) -> ValidationError Exit 2.
            with self.assertRaises(ValidationError) as ov_err:
                run_interactive_init(
                    ctx_oo,
                    overrides=InitOverrides(tunnel_mode=TunnelMode.FULL, allowed_ips="10.0.0.0/24"),
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_oo.stdout, stderr=ctx_oo.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            self.assertEqual(ov_err.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_m12_p2_32_pass10_peer_and_menu_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) One-time QR [3] -> [a] & missing qrencode in system mode [1]..[4] and non-system [1]..[3].
            runner_noqr = _standard_runner(qrencode_installed=False)
            runner_noqr.set_response(
                ["apt-get", "install", "-y", "-qq", "qrencode"],
                CommandResult(("apt-get",), 0, "Installed qrencode\n", ""),
            )
            runner_noqr.set_response(
                ["qrencode", "-t", "ASCII"],
                CommandResult(("qrencode", "-t", "ASCII"), 0, "ONETIME_QR\n", ""),
            )
            sys_root = _make_system_adapter(root / "qr-sys", runner_noqr, is_root=True)
            out_sys = io.StringIO()
            err_sys = io.StringIO()
            ctx_sys = ExecutionContext.create(system=sys_root, stdout=out_sys, stderr=err_sys)
            _write_sample_server(ctx_sys)
            # alice -> Y -> [3] -> [a] -> [1] install via apt-get -> y confirm
            io_sys = PromptIO(
                stdin=io.StringIO("alice\nY\n3\na\n1\ny\n"),
                stdout=out_sys,
                stderr=err_sys,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_sys = run_interactive_peer_add(ctx_sys, io=io_sys)
            self.assertIsNotNone(res_sys)
            self.assertIn("ONETIME_QR", out_sys.getvalue())
            self.assertIn("Installed qrencode", err_sys.getvalue())
            self.assertFalse(ctx_sys.client_config_path("alice").exists())

            # Non-system [3] -> [a] -> [1] switch to file with overwrite [y/N]
            ext_dir = ensure_secure_dir(root / "ext", mode=0o700)
            existing_ext = ext_dir / "taken.conf"
            existing_ext.write_text("OLD\n", encoding="utf-8")
            os.chmod(existing_ext, 0o600)
            alt_ext = ext_dir / "fresh.conf"
            sys_ns = _make_system_adapter(root / "qr-ns", runner_noqr, is_root=False)
            ns_dir = root / "ns-wg"
            err_ns = io.StringIO()
            ctx_ns = ExecutionContext.create(config_dir=ns_dir, system=sys_ns, stdout=io.StringIO(), stderr=err_ns)
            _write_sample_server(ctx_ns)
            # bob -> Y -> [3] -> [a] -> [1] file -> existing_ext (overwrite n) -> existing_ext (overwrite y) -> confirm y
            io_ns = PromptIO(
                stdin=io.StringIO(f"bob\nY\n3\na\n1\n{existing_ext}\nn\n{existing_ext}\ny\ny\n"),
                stdout=ctx_ns.stdout,
                stderr=err_ns,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_ns = run_interactive_peer_add(ctx_ns, io=io_ns)
            self.assertIsNotNone(res_ns)
            self.assertNotIn("apt-get", err_ns.getvalue())
            self.assertIn("Target file already exists. Overwrite it? [y/N]:", err_ns.getvalue())
            self.assertIn("PrivateKey =", read_secure_file(existing_ext))

            # 2) Dual-save (output_path + [2] save on server) and full -> split recalculation.
            runner_ok = _standard_runner(qrencode_installed=True)
            sys_ok = _make_system_adapter(root / "ok", runner_ok, is_root=False)
            dual_dir = root / "dual-wg"
            ctx_dual = ExecutionContext.create(config_dir=dual_dir, system=sys_ok, stdout=io.StringIO(), stderr=io.StringIO())
            _write_sample_server(ctx_dual, tunnel_mode=TunnelMode.FULL)
            # carol -> n (override policy) -> 2 (Split) -> "" (recalculate default) -> "" (dns) -> 2 (save only) -> y
            io_dual = PromptIO(
                stdin=io.StringIO("carol\nn\n2\n\n\n2\ny\n"),
                stdout=ctx_dual.stdout,
                stderr=ctx_dual.stderr,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            res_dual = run_interactive_peer_add(
                ctx_dual,
                overrides=PeerAddOverrides(output_path=alt_ext),
                io=io_dual,
            )
            self.assertIsNotNone(res_dual)
            assert res_dual is not None
            self.assertEqual(res_dual.client_config.allowed_ips, ["10.8.0.0/24"])
            self.assertTrue(ctx_dual.client_config_path("carol").exists())
            self.assertTrue(alt_ext.exists())
            self.assertEqual(read_secure_file(ctx_dual.client_config_path("carol")), read_secure_file(alt_ext))

            # 3) PeerAddOverrides(tunnel_mode="full", allowed_ips=...) early Exit 2 BEFORE require_root().
            sys_nr = _make_system_adapter(root / "nonroot-peer", runner_ok, is_root=False)
            ctx_nr = ExecutionContext.create(system=sys_nr, stdout=io.StringIO(), stderr=io.StringIO())
            with self.assertRaises(ValidationError) as pa_err:
                run_interactive_peer_add(
                    ctx_nr,
                    overrides=PeerAddOverrides(name="bob", tunnel_mode="full", allowed_ips="10.1.0.0/24"),
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_nr.stdout, stderr=ctx_nr.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            self.assertEqual(pa_err.exception.exit_code, ExitCode.USAGE_ERROR)

            # SSOT FULL + PeerAddOverrides(allowed_ips=...) early Exit 2 BEFORE require_root().
            _write_sample_server(ctx_nr, tunnel_mode=TunnelMode.FULL)
            with self.assertRaises(ValidationError) as ssot_err:
                run_interactive_peer_add(
                    ctx_nr,
                    overrides=PeerAddOverrides(name="bob", allowed_ips="10.1.0.0/24"),
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_nr.stdout, stderr=ctx_nr.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            self.assertEqual(ssot_err.exception.exit_code, ExitCode.USAGE_ERROR)

            # 4) run_interactive_peer_add missing wg: system Y/n & output_only Exit 3.
            runner_nowg = _standard_runner(wg_installed=False)
            runner_nowg.set_response(
                ["apt-get", "install", "-y", "-qq", "wireguard-tools"],
                CommandResult(("apt-get",), 0, "Installed wg\n", ""),
            )
            sys_nowg_root = _make_system_adapter(root / "nowg-peer", runner_nowg, is_root=True)
            ctx_nowg = ExecutionContext.create(system=sys_nowg_root, stdout=io.StringIO(), stderr=io.StringIO())
            _write_sample_server(ctx_nowg)
            with self.assertRaises(WgEnvironmentError) as decl_wg:
                run_interactive_peer_add(
                    ctx_nowg,
                    io=PromptIO(stdin=io.StringIO("n\n"), stdout=ctx_nowg.stdout, stderr=ctx_nowg.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            self.assertEqual(decl_wg.exception.exit_code, ExitCode.ENV_ERROR)
            res_wg_y = run_interactive_peer_add(
                ctx_nowg,
                io=PromptIO(stdin=io.StringIO("y\nbob\nY\n2\ny\n"), stdout=ctx_nowg.stdout, stderr=ctx_nowg.stderr, stdin_is_tty=True, stdout_is_tty=True),
            )
            self.assertIsNotNone(res_wg_y)
            ctx_nowg_oo = ExecutionContext.create(
                config_dir=root / "nowg-oo",
                system=_make_system_adapter(root / "nowg-oo-sys", runner_nowg, is_root=False),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            _write_sample_server(ctx_nowg_oo)
            with self.assertRaises(WgEnvironmentError) as oo_wg_err:
                run_interactive_peer_add(
                    ctx_nowg_oo,
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_nowg_oo.stdout, stderr=ctx_nowg_oo.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            self.assertEqual(oo_wg_err.exception.exit_code, ExitCode.ENV_ERROR)

            # 5) run_interactive_peer_remove: yes=True, dry_run=True, unmanaged/unknown Exit 4, 0-peer from_menu=False Exit 4.
            out_rm_dry = io.StringIO()
            ctx_rm_dry = ExecutionContext.create(config_dir=dual_dir, system=sys_ok, dry_run=True, stdout=out_rm_dry, stderr=io.StringIO())
            res_rm_dry = run_interactive_peer_remove(
                ctx_rm_dry,
                name="carol",
                io=PromptIO(stdin=io.StringIO(""), stdout=out_rm_dry, stderr=ctx_rm_dry.stderr, stdin_is_tty=True, stdout_is_tty=True),
            )
            self.assertIsNotNone(res_rm_dry)
            self.assertIn("[PLAN] Action: peer remove carol", out_rm_dry.getvalue())
            self.assertTrue(ctx_dual.client_config_path("carol").exists())

            with self.assertRaises(ConflictError):
                run_interactive_peer_remove(
                    ctx_dual,
                    name="unknown",
                    yes=True,
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_dual.stdout, stderr=ctx_dual.stderr, stdin_is_tty=True, stdout_is_tty=True),
                )
            res_rm_yes = run_interactive_peer_remove(
                ctx_dual,
                name="carol",
                yes=True,
                io=PromptIO(stdin=io.StringIO(""), stdout=ctx_dual.stdout, stderr=ctx_dual.stderr, stdin_is_tty=True, stdout_is_tty=True),
            )
            self.assertIsNotNone(res_rm_yes)
            self.assertFalse(ctx_dual.client_config_path("carol").exists())
            with self.assertRaises(ConflictError):
                run_interactive_peer_remove(
                    ctx_dual,
                    io=PromptIO(stdin=io.StringIO(""), stdout=ctx_dual.stdout, stderr=ctx_dual.stderr, stdin_is_tty=True, stdout_is_tty=True),
                    from_menu=False,
                )

            # 6) Menu 4 with 0 managed peers & 4 -> [3] unstored key, plus uninitialized init failure vs first-peer failure.
            unstored_dir = root / "menu-unstored"
            err_m = io.StringIO()
            ctx_m = ExecutionContext.create(config_dir=unstored_dir, system=sys_ok, stdout=io.StringIO(), stderr=err_m)
            _write_sample_server(ctx_m, with_peer=True, store_peer_key=False)
            io_m = PromptIO(
                stdin=io.StringIO("4\n1\n3\n2\n1\ny\n4\n0\n"),
                stdout=ctx_m.stdout,
                stderr=err_m,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            self.assertEqual(run_interactive_menu(ctx_m, io=io_m), ExitCode.OK)
            self.assertIn("not stored on server", err_m.getvalue())
            self.assertIn("[INFO] No managed peers found.", err_m.getvalue())

            # Uninitialized init failure returns non-zero exit code.
            ctx_uninit_fail = ExecutionContext.create(
                system=_make_system_adapter(root / "uninit-nr", runner_ok, is_root=False),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            rc_fail = run_interactive_menu(
                ctx_uninit_fail,
                io=PromptIO(stdin=io.StringIO("y\n"), stdout=ctx_uninit_fail.stdout, stderr=ctx_uninit_fail.stderr, stdin_is_tty=True, stdout_is_tty=True),
            )
            self.assertEqual(rc_fail, ExitCode.ENV_ERROR)

            # First-peer recoverable failure in uninitialized menu enters menu loop cleanly!
            fp_dir = root / "menu-fp-fail"
            runner_fp = _standard_runner()
            runner_fp.queue_responses(
                ["wg", "genkey"],
                [
                    CommandResult(("wg", "genkey"), 0, f"{SERVER_PRIV}\n", ""),
                    CommandResult(("wg", "genkey"), 1, "", "peer genkey failed"),
                ],
            )
            err_fp = io.StringIO()
            ctx_fp = ExecutionContext.create(
                config_dir=fp_dir,
                system=_make_system_adapter(root / "fp-sys", runner_fp, is_root=False),
                stdout=io.StringIO(),
                stderr=err_fp,
            )
            io_fp = PromptIO(
                stdin=io.StringIO("y\nvpn.example.com\n\n\nn\n1\n\nY\ny\ny\nalice\nY\n2\ny\n0\n"),
                stdout=ctx_fp.stdout,
                stderr=err_fp,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            self.assertEqual(run_interactive_menu(ctx_fp, io=io_fp), ExitCode.OK)
            self.assertIn("[INFO] Server initialization remains intact.", err_fp.getvalue())
            self.assertIn("+--- Main Menu ---+", err_fp.getvalue())

            # 7) Menu 1 propagating non-TTY QR ValidationError (Exit 2).
            io_m_nontty_qr = PromptIO(
                stdin=io.StringIO("1\nbob\nY\n1\n"),
                stdout=ctx_m.stdout,
                stderr=io.StringIO(),
                stdin_is_tty=False,
                stdout_is_tty=False,
            )
            with self.assertRaises(ValidationError) as m_qr_err:
                run_interactive_menu(ctx_m, io=io_m_nontty_qr)
            self.assertEqual(m_qr_err.exception.exit_code, ExitCode.USAGE_ERROR)


class TestM17RhelPromptsAndFirewalld(unittest.TestCase):
    def test_m17_dnf_prompts_firewalld_banner_and_output_only_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) All 5 dnf prompt sites on Rocky 9 (stderr-only, pure 7-bit ASCII, dnf install).
            # Site 1: run_interactive_init missing wireguard-tools -> dnf prompt & install
            runner_init_r = make_standard_runner(
                wg_installed=False,
                has_firewalld=True,
                firewalld_active=True,
                selinux_mode="Enforcing",
            )
            sys_init_r = make_system_adapter(
                root / "init-rocky", runner_init_r, is_root=True, os_id="rocky", os_version="9.4"
            )
            out_init_r, err_init_r = io.StringIO(), io.StringIO()
            ctx_init_r = ExecutionContext.create(system=sys_init_r, stdout=out_init_r, stderr=err_init_r)
            # y (install dnf) + endpoint/port/subnet/ipv6/tunnel/dns/preset + confirm y + skip first peer n
            res_init_r = run_interactive_init(
                ctx_init_r,
                io=PromptIO(
                    stdin=io.StringIO("y\n\n\n\nn\n1\n\nY\ny\nn\n"),
                    stdout=out_init_r,
                    stderr=err_init_r,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertIsNotNone(res_init_r)
            assert res_init_r is not None
            self.assertTrue(res_init_r.verified)
            self.assertEqual(out_init_r.getvalue(), "")
            self.assertIn(
                "Required package 'wireguard-tools' (wg, wg-quick) is missing. Install via dnf? [Y/n]: ",
                err_init_r.getvalue(),
            )
            self.assertIn("[INFO] Active firewall detected: firewalld.", err_init_r.getvalue())
            self.assertNotIn("apt-get", err_init_r.getvalue())
            _assert_pure_ascii_7bit(self, err_init_r.getvalue())
            self.assertIn(
                ("dnf", "install", "-y", "-q", "wireguard-tools"),
                [c.args for c in runner_init_r.calls],
            )

            # Site 2: _resolve_missing_qrencode_for_saved_qr (via run_interactive_peer_add [1] Save+QR)
            runner_saved_qr = make_standard_runner(wg_installed=True, qrencode_installed=False)
            sys_saved_qr = make_system_adapter(
                root / "saved-qr-rocky", runner_saved_qr, is_root=True, os_id="rocky", os_version="9.4"
            )
            out_sq, err_sq = io.StringIO(), io.StringIO()
            ctx_sq = ExecutionContext.create(system=sys_saved_qr, stdout=out_sq, stderr=err_sq)
            write_sample_server(ctx_sq, with_peer=False)
            res_sq = run_interactive_peer_add(
                ctx_sq,
                io=PromptIO(
                    stdin=io.StringIO("alice\nY\n1\n1\ny\n"),
                    stdout=out_sq,
                    stderr=err_sq,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertIsNotNone(res_sq)
            self.assertIn("[1] Install qrencode via dnf", err_sq.getvalue())
            self.assertNotIn("apt-get", err_sq.getvalue())
            self.assertNotIn("Install qrencode", out_sq.getvalue())
            _assert_pure_ascii_7bit(self, err_sq.getvalue())
            self.assertIn(
                ("dnf", "install", "-y", "-q", "qrencode"),
                [c.args for c in runner_saved_qr.calls],
            )

            # Site 3: _resolve_missing_qrencode_for_onetime (via run_interactive_peer_add [3]->[a])
            runner_ot_qr = make_standard_runner(wg_installed=True, qrencode_installed=False)
            sys_ot_qr = make_system_adapter(
                root / "ot-qr-rocky", runner_ot_qr, is_root=True, os_id="fedora", os_version="41"
            )
            out_oq, err_oq = io.StringIO(), io.StringIO()
            ctx_oq = ExecutionContext.create(system=sys_ot_qr, stdout=out_oq, stderr=err_oq)
            write_sample_server(ctx_oq, with_peer=False)
            res_oq = run_interactive_peer_add(
                ctx_oq,
                io=PromptIO(
                    stdin=io.StringIO("bob\nY\n3\na\n1\ny\n"),
                    stdout=out_oq,
                    stderr=err_oq,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertIsNotNone(res_oq)
            self.assertIn("[1] Install qrencode via dnf", err_oq.getvalue())
            self.assertNotIn("apt-get", err_oq.getvalue())
            self.assertIn("### QR-ASCII ###", out_oq.getvalue())
            _assert_pure_ascii_7bit(self, err_oq.getvalue())

            # Site 4: run_interactive_peer_add missing wg -> dnf prompt & install
            runner_pa_wg = make_standard_runner(wg_installed=False, qrencode_installed=True)
            sys_pa_wg = make_system_adapter(
                root / "pa-wg-rocky", runner_pa_wg, is_root=True, os_id="rocky", os_version="9.4"
            )
            out_pw, err_pw = io.StringIO(), io.StringIO()
            ctx_pw = ExecutionContext.create(system=sys_pa_wg, stdout=out_pw, stderr=err_pw)
            write_sample_server(ctx_pw, with_peer=False)
            res_pw = run_interactive_peer_add(
                ctx_pw,
                io=PromptIO(
                    stdin=io.StringIO("y\ncarol\nY\n2\ny\n"),
                    stdout=out_pw,
                    stderr=err_pw,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertIsNotNone(res_pw)
            self.assertEqual(out_pw.getvalue(), "")
            self.assertIn(
                "Required package 'wireguard-tools' (wg) is missing. Install via dnf? [Y/n]: ",
                err_pw.getvalue(),
            )
            self.assertNotIn("apt-get", err_pw.getvalue())
            self.assertIn(
                ("dnf", "install", "-y", "-q", "wireguard-tools"),
                [c.args for c in runner_pa_wg.calls],
            )

            # Site 5: run_interactive_peer_qr missing qrencode -> dnf prompt & install
            runner_pqr = make_standard_runner(wg_installed=True, qrencode_installed=False)
            sys_pqr = make_system_adapter(
                root / "pqr-rocky", runner_pqr, is_root=True, os_id="almalinux", os_version="9"
            )
            out_pq, err_pq = io.StringIO(), io.StringIO()
            ctx_pq = ExecutionContext.create(system=sys_pqr, stdout=out_pq, stderr=err_pq)
            write_sample_server(ctx_pq, with_peer=True, peer_name="alice")
            res_pq = run_interactive_peer_qr(
                ctx_pq,
                name="alice",
                qr_format=QrFormat.ASCII,
                io=PromptIO(
                    stdin=io.StringIO("y\n"),
                    stdout=out_pq,
                    stderr=err_pq,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertIsNotNone(res_pq)
            self.assertIn(
                "Required package 'qrencode' is missing. Install via dnf? [Y/n]: ",
                err_pq.getvalue(),
            )
            self.assertNotIn("apt-get", err_pq.getvalue())
            self.assertIn("### QR-ASCII ###", out_pq.getvalue())
            self.assertIn(
                ("dnf", "install", "-y", "-q", "qrencode"),
                [c.args for c in runner_pqr.calls],
            )

            # 2) Debian/Ubuntu preserves exact apt-get prompt wording across prompt sites.
            runner_deb_wg = make_standard_runner(wg_installed=False, qrencode_installed=True)
            sys_deb_wg = make_system_adapter(
                root / "deb-wg", runner_deb_wg, is_root=True, os_id="debian", os_version="12"
            )
            out_dw, err_dw = io.StringIO(), io.StringIO()
            ctx_dw = ExecutionContext.create(system=sys_deb_wg, stdout=out_dw, stderr=err_dw)
            write_sample_server(ctx_dw, with_peer=False)
            with self.assertRaises(WgEnvironmentError):
                run_interactive_peer_add(
                    ctx_dw,
                    io=PromptIO(
                        stdin=io.StringIO("n\n"),
                        stdout=out_dw,
                        stderr=err_dw,
                        stdin_is_tty=True,
                        stdout_is_tty=True,
                    ),
                )
            self.assertIn(
                "Required package 'wireguard-tools' (wg) is missing. Install via apt-get? [Y/n]: ",
                err_dw.getvalue(),
            )
            self.assertNotIn("dnf", err_dw.getvalue())

            runner_deb_qr = make_standard_runner(wg_installed=True, qrencode_installed=False)
            sys_deb_qr = make_system_adapter(
                root / "deb-qr", runner_deb_qr, is_root=True, os_id="ubuntu", os_version="24.04"
            )
            out_dp, err_dp = io.StringIO(), io.StringIO()
            ctx_dp = ExecutionContext.create(system=sys_deb_qr, stdout=out_dp, stderr=err_dp)
            write_sample_server(ctx_dp, with_peer=False)
            with self.assertRaises(ConflictError):
                run_interactive_peer_add(
                    ctx_dp,
                    io=PromptIO(
                        stdin=io.StringIO("dave\nY\n1\n3\n"),
                        stdout=out_dp,
                        stderr=err_dp,
                        stdin_is_tty=True,
                        stdout_is_tty=True,
                    ),
                )
            self.assertIn("[1] Install qrencode via apt-get", err_dp.getvalue())
            self.assertNotIn("dnf", err_dp.getvalue())

            # 3) --output-only and non-system --config-dir suppress dnf/apt-get prompts & execution.
            runner_sup = make_standard_runner(wg_installed=False, qrencode_installed=False)
            sys_sup = make_system_adapter(
                root / "sup-rocky", runner_sup, is_root=False, os_id="rocky", os_version="9.4"
            )
            for label, ctx_sup in (
                (
                    "output-only",
                    ExecutionContext.create(
                        output_only=True, system=sys_sup, stdout=io.StringIO(), stderr=io.StringIO()
                    ),
                ),
                (
                    "non-system",
                    ExecutionContext.create(
                        config_dir=root / "ns-sup",
                        system=sys_sup,
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                ),
            ):
                with self.assertRaises(WgEnvironmentError):
                    run_interactive_init(
                        ctx_sup,
                        io=PromptIO(
                            stdin=io.StringIO(""),
                            stdout=ctx_sup.stdout,
                            stderr=ctx_sup.stderr,
                            stdin_is_tty=True,
                            stdout_is_tty=True,
                        ),
                    )
                self.assertNotIn("dnf", ctx_sup.stderr.getvalue(), label)
                self.assertNotIn("apt-get", ctx_sup.stderr.getvalue(), label)

                write_sample_server(ctx_sup, with_peer=True, peer_name="alice")
                with self.assertRaises(WgEnvironmentError):
                    run_interactive_peer_qr(
                        ctx_sup,
                        name="alice",
                        io=PromptIO(
                            stdin=io.StringIO(""),
                            stdout=ctx_sup.stdout,
                            stderr=ctx_sup.stderr,
                            stdin_is_tty=True,
                            stdout_is_tty=True,
                        ),
                    )
                self.assertNotIn("dnf", ctx_sup.stderr.getvalue(), label)

            # Non-system --config-dir saved-QR and one-time QR exclude [1] Install qrencode via dnf.
            runner_sup_qr = make_standard_runner(wg_installed=True, qrencode_installed=False)
            sys_sup_qr = make_system_adapter(
                root / "sup-qr-rocky", runner_sup_qr, is_root=False, os_id="rocky", os_version="9.4"
            )
            ctx_ns_qr = ExecutionContext.create(
                config_dir=root / "ns-qr",
                system=sys_sup_qr,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            write_sample_server(ctx_ns_qr, with_peer=False)
            run_interactive_peer_add(
                ctx_ns_qr,
                io=PromptIO(
                    stdin=io.StringIO("erin\nY\n1\n1\ny\n"),
                    stdout=ctx_ns_qr.stdout,
                    stderr=ctx_ns_qr.stderr,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertNotIn("dnf", ctx_ns_qr.stderr.getvalue())
            self.assertFalse(
                any(c.args and c.args[0] in ("dnf", "apt-get") for c in runner_sup_qr.calls)
            )

            # 4) Status banner shows Firewall: firewalld, and interactive NONE -> FIREWALLD flow works.
            banner = format_status_banner(
                StatusSummary(
                    os_id="rocky",
                    os_version="9.4",
                    os_supported=True,
                    interface_name="wg0",
                    config_dir=Path("/etc/wireguard"),
                    config_exists=False,
                    firewall_backend=FirewallBackend.FIREWALLD,
                    ssh_ports=[22],
                )
            )
            self.assertIn("Firewall  : firewalld", banner)
            self.assertEqual(len(banner.splitlines()), 4)
            _assert_pure_ascii_7bit(self, banner)

            runner_off = make_standard_runner(
                has_firewalld=True,
                firewalld_active=False,
                has_ufw=False,
                has_nft=False,
                has_iptables=True,
                ssh_ports=(22,),
            )
            sys_off = make_system_adapter(
                root / "init-off-fwd", runner_off, is_root=True, os_id="rocky", os_version="9.4", ssh_ports=(22,)
            )
            out_off, err_off = io.StringIO(), io.StringIO()
            ctx_off = ExecutionContext.create(system=sys_off, stdout=out_off, stderr=err_off)
            res_off = run_interactive_init(
                ctx_off,
                io=PromptIO(
                    stdin=io.StringIO("\n\n\nn\n1\n\nY\n2\ny\nn\n"),
                    stdout=out_off,
                    stderr=err_off,
                    stdin_is_tty=True,
                    stdout_is_tty=True,
                ),
            )
            self.assertIsNotNone(res_off)
            assert res_off is not None
            self.assertTrue(res_off.firewall_applied)
            self.assertIn("Firewall setup:", err_off.getvalue())
            self.assertIn("Register SSH+WG rules and enable firewall", err_off.getvalue())
            self.assertTrue(
                any(c.args and c.args[0] == "firewall-offline-cmd" for c in runner_off.calls)
            )
            self.assertIn(("systemctl", "enable", "--now", "firewalld"), [c.args for c in runner_off.calls])

    def test_m18_phase_a_output_only_peer_add_missing_wg_package_wording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(wg_installed=False)
            system = make_system_adapter(
                root / "sys",
                runner,
                is_root=False,
                os_id="rocky",
                os_version="9.4",
            )
            custom_dir = root / "custom-wg"
            out, err = io.StringIO(), io.StringIO()
            ctx = ExecutionContext.create(
                config_dir=custom_dir,
                system=system,
                stdout=out,
                stderr=err,
            )
            _write_sample_server(ctx, with_peer=False)
            io_obj = PromptIO(
                stdin=io.StringIO(""),
                stdout=out,
                stderr=err,
                stdin_is_tty=True,
                stdout_is_tty=True,
            )
            with self.assertRaises(WgEnvironmentError) as exc_ctx:
                run_interactive_peer_add(ctx, io=io_obj)
            self.assertEqual(exc_ctx.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertIn("Missing required package(s) (wireguard-tools).", str(exc_ctx.exception))
            self.assertNotIn("Install via", err.getvalue())


if __name__ == "__main__":
    unittest.main()
