"""Unit tests for wg_setup.service pipelines, UndoStack rollback, SIGINT, and QR/list/show."""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import io
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    MockRunner as ConftestMockRunner,
    make_standard_runner,
    make_system_adapter,
    write_sample_server,
)
import wg_setup
from wg_setup.config import (
    load_server_config_file,
    render_client_config,
    render_server_config,
    save_client_config_file,
    save_server_config_file,
)
from wg_setup.crypto import ensure_secure_dir, read_secure_file
from wg_setup.models import (
    ClientConfig,
    ConflictError,
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    ExecutionError,
    ExitCode,
    FirewallBackend,
    NOT_STORED_SECRET_VALUE,
    PeerConfig,
    PreflightResult,
    QrFormat,
    REDACTED_VALUE,
    SSHDetectionResult,
    ServerConfig,
    ServerMetadata,
    TunnelMode,
    UndoStatus,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.service import (
    ExecutionContext,
    InitOptions,
    PeerAddOptions,
    PeerListRow,
    PeerQrOptions,
    PeerQrPrepared,
    PeerRemoveOptions,
    UNSET,
    UndoCheckpoint,
    UndoStack,
    WgInterruptedError,
    WgRollbackFailedError,
    WgRollbackSucceededError,
    _redact_inline_and_tracked,
    _restore_wireguard_selinux_context,
    _run_transaction,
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
    run_init,
    run_peer_add,
    run_peer_list,
    run_peer_qr,
    run_peer_remove,
    run_peer_show,
    verify_init,
    write_plan_summary,
)
from wg_setup.system import CommandResult, DryRunCommandRunner, SystemAdapter, SystemPaths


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
    """StringIO double with configurable .encoding for terminal QR tests."""

    def __init__(self, encoding: str = "utf-8") -> None:
        super().__init__()
        self._encoding = encoding

    @property
    def encoding(self) -> str:
        return self._encoding


@dataclass(frozen=True)
class RecordedCall:
    args: tuple[str, ...]
    input_text: str | None
    check: bool
    env: dict[str, str] | None
    redact_input: bool
    stream_to_stderr: object | None


class MockRunner:
    """Isolated CommandRunner double supporting queues, callbacks, and exact argv inspection."""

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
    tun_available: bool = True,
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
    else:
        paths.sshd_config.write_text("# empty sshd_config\n", encoding="utf-8")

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
        tun_available=tun_available,
        ipv6_available=ipv6_available,
        ssh_ports=ssh_ports,
    )

    real_stat = os.stat

    def fake_stat(path: Path | str) -> os.stat_result:
        if Path(path) == paths.tun_device:
            if not tun_available:
                raise FileNotFoundError(str(path))
            # Return synthetic character device st_mode (S_IFCHR | 0o666).
            return os.stat_result((stat.S_IFCHR | 0o666, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_stat(path)

    return SystemAdapter(
        runner=runner,
        paths=paths,
        geteuid=(lambda: 0) if is_root else (lambda: 1000),
        stat_fn=fake_stat,
    )


def _standard_system_runner(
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
        (SERVER_PRIV, SERVER_PUB),
        (PEER1_PRIV, PEER1_PUB),
        (PEER2_PRIV, PEER2_PUB),
        (_key(10), _key(11)),
        (_key(12), _key(13)),
    ]
    priv_to_pub = {priv: pub for priv, pub in key_pairs}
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

    def handle_wg_pubkey(_args: tuple[str, ...], *, input_text: str | None = None, **_kw: object) -> CommandResult:
        key = (input_text or "").strip()
        return CommandResult(("wg", "pubkey"), 0, f"{priv_to_pub.get(key, PEER1_PUB)}\n", "")

    def handle_wg_genpsk(_args: tuple[str, ...], **_kw: object) -> CommandResult:
        return CommandResult(("wg", "genpsk"), 0, f"{PEER1_PSK}\n", "")

    runner.set_response(["wg", "genkey"], handle_wg_genkey)
    runner.set_response(["wg", "pubkey"], handle_wg_pubkey)
    runner.set_response(["wg", "genpsk"], handle_wg_genpsk)

    runner.set_response(
        ["ip", "-4", "route", "show", "default"],
        CommandResult(("ip", "-4", "route", "show", "default"), 0, f"default via 192.0.2.1 dev {ext_nic}\n", ""),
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
        CommandResult(("ip", "-4", "route", "show"), 0, f"default via 192.0.2.1 dev {ext_nic}\n", ""),
    )
    runner.set_response(
        ["ip", "-6", "route", "show"],
        CommandResult(("ip", "-6", "route", "show"), 0, "", ""),
    )
    runner.set_response(
        ["wg", "show", "wg0"],
        CommandResult(("wg", "show", "wg0"), 0 if iface_up else 1, "interface: wg0\n" if iface_up else "", ""),
    )
    runner.set_response(
        ["ip", "link", "show", "wg0"],
        CommandResult(
            ("ip", "link", "show", "wg0"),
            0 if iface_up else 1,
            "4: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n" if iface_up else "",
            "",
        ),
    )
    runner.set_response(
        ["systemctl", "is-enabled", "wg-quick@wg0"],
        CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 0 if svc_enabled else 1, "enabled\n" if svc_enabled else "disabled\n", ""),
    )
    runner.set_response(
        ["systemctl", "is-active", "wg-quick@wg0"],
        CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 0 if iface_up else 3, "active\n" if iface_up else "inactive\n", ""),
    )
    runner.set_response(
        ["systemctl", "show", "ssh.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"],
        CommandResult(("systemctl", "show", "ssh.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"), 1, "", ""),
    )
    runner.set_response(
        ["systemctl", "show", "sshd.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"],
        CommandResult(("systemctl", "show", "sshd.socket", "-p", "ActiveState", "-p", "UnitFileState", "-p", "Listen"), 1, "", ""),
    )
    ss_lines = "\n".join(
        f'LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:* users:(("sshd",pid=100,fd=3))'
        for p in ssh_ports
    )
    runner.set_response(["ss", "-tlnp"], CommandResult(("ss", "-tlnp"), 0, ss_lines + ("\n" if ss_lines else ""), ""))
    runner.set_response(["ufw", "status"], CommandResult(("ufw", "status"), 0, "Status: inactive\n", ""))
    runner.set_response(["ufw", "--version"], CommandResult(("ufw", "--version"), 0, "ufw 0.36.2\n", ""))
    runner.set_response(["systemctl", "is-active", "--quiet", "nftables"], CommandResult(("systemctl", "is-active", "--quiet", "nftables"), 3, "", ""))
    runner.set_response(["systemctl", "is-enabled", "--quiet", "nftables"], CommandResult(("systemctl", "is-enabled", "--quiet", "nftables"), 1, "disabled\n", ""))
    runner.set_response(["nft", "list", "ruleset"], CommandResult(("nft", "list", "ruleset"), 0, "", ""))
    runner.set_response(["iptables", "-S"], CommandResult(("iptables", "-S"), 0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n", ""))
    runner.set_response(["ip6tables", "-S"], CommandResult(("ip6tables", "-S"), 0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n", ""))
    return runner


def _assert_pure_ascii(testcase: unittest.TestCase, text: str) -> None:
    testcase.assertTrue(text.isascii(), f"Expected pure 7-bit ASCII text, got: {text!r}")


def _assert_no_secrets(testcase: unittest.TestCase, text: str, *secrets_list: str) -> None:
    for secret in secrets_list:
        if secret:
            testcase.assertNotIn(secret, text)


class TestExceptionsAndExecutionContext(unittest.TestCase):
    def test_exception_hierarchy_ascii_redaction_and_all_unchanged(self) -> None:
        self.assertNotIn("WgRollbackSucceededError", wg_setup.__all__)
        self.assertNotIn("WgRollbackFailedError", wg_setup.__all__)
        self.assertNotIn("WgInterruptedError", wg_setup.__all__)

        e1 = WgRollbackSucceededError(f"failed with PrivateKey = {SERVER_PRIV} and non-ascii \ud55c\uae00")
        self.assertIsInstance(e1, ExecutionError)
        self.assertEqual(e1.exit_code, ExitCode.ROLLBACK_OK)
        _assert_pure_ascii(self, str(e1))
        _assert_no_secrets(self, str(e1), SERVER_PRIV)
        self.assertIn(REDACTED_VALUE, str(e1))

        e2 = WgRollbackFailedError(f"PresharedKey={PEER1_PSK}\nline2")
        self.assertIsInstance(e2, ExecutionError)
        self.assertEqual(e2.exit_code, ExitCode.ROLLBACK_FAILED)
        _assert_pure_ascii(self, str(e2))
        _assert_no_secrets(self, str(e2), PEER1_PSK)
        self.assertNotIn("\n", str(e2))

        e3 = WgInterruptedError("interrupted \x1b[31mred")
        self.assertEqual(e3.exit_code, ExitCode.SIGINT)
        _assert_pure_ascii(self, str(e3))
        self.assertNotIn("\x1b", str(e3))

        cp = UndoCheckpoint("step", "Undo \u2603", UndoStatus.ROLLBACK_FAILED, error=f"PrivateKey = {SERVER_PRIV}\nboom")
        line = cp.format_line()
        _assert_pure_ascii(self, line)
        _assert_no_secrets(self, line, SERVER_PRIV)
        self.assertTrue(line.startswith("[ROLLBACK FAILED] Undo ?: PrivateKey = ***REDACTED*** boom"))

    def test_execution_context_modes_and_implicit_notice_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = MockRunner()
            sys_adapter = _make_system_adapter(root, runner)
            stdout = io.StringIO()
            stderr = io.StringIO()

            sys_ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
            )
            self.assertFalse(sys_ctx.implicit_output_only)
            self.assertFalse(sys_ctx.output_only)
            self.assertTrue(sys_ctx.is_system_mode)
            self.assertFalse(sys_ctx.emit_implicit_output_only_notice())

            custom_dir = root / "custom-wg"
            imp_ctx = ExecutionContext.create(
                config_dir=custom_dir,
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
            )
            self.assertTrue(imp_ctx.implicit_output_only)
            self.assertTrue(imp_ctx.output_only)
            self.assertFalse(imp_ctx.is_system_mode)
            self.assertTrue(imp_ctx.emit_implicit_output_only_notice())
            self.assertFalse(imp_ctx.emit_implicit_output_only_notice())
            expected_msg = (
                f"[INFO] Non-system --config-dir '{custom_dir}' specified; "
                "enabling --output-only mode (host sysctl, firewall, systemd, and interface sync skipped).\n"
            )
            self.assertEqual(stderr.getvalue(), expected_msg)

            # Explicit --output-only suppresses implicit notice.
            err2 = io.StringIO()
            exp_ctx = ExecutionContext.create(
                config_dir=custom_dir,
                output_only=True,
                system=sys_adapter,
                stderr=err2,
            )
            self.assertFalse(exp_ctx.emit_implicit_output_only_notice())
            self.assertEqual(err2.getvalue(), "")

            # --dry-run overrides implicit --output-only and wraps runner.
            err3 = io.StringIO()
            dry_ctx = ExecutionContext.create(
                config_dir=custom_dir,
                dry_run=True,
                system=sys_adapter,
                stderr=err3,
            )
            self.assertTrue(dry_ctx.dry_run)
            self.assertIsInstance(dry_ctx.system.runner, DryRunCommandRunner)
            self.assertFalse(dry_ctx.emit_implicit_output_only_notice())
            self.assertEqual(err3.getvalue(), "")


class TestUndoStackAndTransactionLifecycle(unittest.TestCase):
    def test_lifo_order_continues_on_hook_failure_and_defers_sigint(self) -> None:
        order: list[str] = []
        stderr = io.StringIO()
        stack = UndoStack(secrets_to_redact=[SERVER_PRIV])
        stack.record("a", "first step", lambda: order.append("a"))
        stack.record_not_touched("b", "untouched package")

        def fail_with_secret() -> None:
            order.append("c")
            # Simulate SIGINT arriving mid-rollback on main thread.
            os.kill(os.getpid(), signal.SIGINT)
            raise RuntimeError(f"boom with PrivateKey = {SERVER_PRIV} and nonascii \u00e9")

        stack.record("c", "third step", fail_with_secret)
        stack.record("d", "fourth step", lambda: order.append("d"))

        orig_handler = signal.getsignal(signal.SIGINT)
        checkpoints = stack.rollback(stderr=stderr)
        self.assertIs(signal.getsignal(signal.SIGINT), orig_handler)
        self.assertEqual(order, ["d", "c", "a"])
        self.assertTrue(stack.has_failures)
        self.assertTrue(stack.sigint_deferred)
        self.assertEqual([cp.status for cp in checkpoints], [
            UndoStatus.ROLLED_BACK,
            UndoStatus.ROLLBACK_FAILED,
            UndoStatus.NOT_TOUCHED,
            UndoStatus.ROLLED_BACK,
        ])
        out = stderr.getvalue()
        _assert_pure_ascii(self, out)
        _assert_no_secrets(self, out, SERVER_PRIV)
        self.assertIn("[ROLLED BACK] fourth step", out)
        self.assertIn("[ROLLBACK FAILED] third step:", out)
        self.assertIn("[NOT TOUCHED] untouched package", out)
        self.assertIn("[ROLLED BACK] first step", out)

    def test_rollback_safe_in_worker_thread_and_with_sig_ign(self) -> None:
        stack_thread = UndoStack()
        stack_thread.record("t", "worker action", lambda: None)
        err_buf = io.StringIO()
        results: list[list[UndoCheckpoint]] = []

        def worker() -> None:
            results.append(stack_thread.rollback(stderr=err_buf))

        th = threading.Thread(target=worker)
        th.start()
        th.join()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0][0].status, UndoStatus.ROLLED_BACK)

        orig = signal.getsignal(signal.SIGINT)
        try:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            stack_ign = UndoStack()
            stack_ign.record("i", "sigign action", lambda: None)
            cps = stack_ign.rollback(stderr=io.StringIO())
            self.assertEqual(cps[0].status, UndoStatus.ROLLED_BACK)
            self.assertIs(signal.getsignal(signal.SIGINT), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGINT, orig)

    def test_transaction_sigint_and_rollback_failed_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(
                config_dir=sys_adapter.paths.default_config_dir,
                system=sys_adapter,
                stderr=stderr,
                snapshot_base_dir=root / "snaps",
            )

            # 1. KeyboardInterrupt before reversible action -> Exit 130 + cleanup.
            from wg_setup.service import _run_transaction

            with self.assertRaises(WgInterruptedError) as kb_early:
                _run_transaction(
                    ctx,
                    "early",
                    lambda _u, snap: (_ for _ in ()).throw(KeyboardInterrupt()),
                    config_dir_existed_before=False,
                )
            self.assertEqual(kb_early.exception.exit_code, ExitCode.SIGINT)
            self.assertEqual(list((root / "snaps").iterdir()) if (root / "snaps").exists() else [], [])

            # 2. KeyboardInterrupt after reversible action + clean rollback -> Exit 130.
            def body_kb_after(undo: UndoStack, snap: Path) -> None:
                ensure_secure_dir(snap, mode=0o700)
                undo.record("step", "undo step", lambda: None)
                raise KeyboardInterrupt()

            with self.assertRaises(WgInterruptedError) as kb_after:
                _run_transaction(
                    ctx,
                    "after",
                    body_kb_after,
                    config_dir_existed_before=False,
                )
            self.assertEqual(kb_after.exception.exit_code, ExitCode.SIGINT)
            self.assertEqual(list((root / "snaps").iterdir()), [])

            # 3. KeyboardInterrupt after reversible action + rollback failure -> Exit 6 wins over 130!
            def body_kb_rb_fail(undo: UndoStack, snap: Path) -> None:
                ensure_secure_dir(snap, mode=0o700)

                def bad_undo() -> None:
                    raise ExecutionError("undo broken")

                undo.record("step", "broken undo", bad_undo)
                raise KeyboardInterrupt()

            with self.assertRaises(WgRollbackFailedError) as rb_fail_ctx:
                _run_transaction(
                    ctx,
                    "rfail",
                    body_kb_rb_fail,
                    config_dir_existed_before=False,
                )
            self.assertEqual(rb_fail_ctx.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIsNotNone(rb_fail_ctx.exception.snapshot_dir)
            self.assertTrue(rb_fail_ctx.exception.snapshot_dir.exists())  # type: ignore[union-attr]
            self.assertIn(str(rb_fail_ctx.exception.snapshot_dir), stderr.getvalue())


class TestInitPipelineAndRollbacks(unittest.TestCase):
    def test_init_system_mode_happy_path_and_snapshot_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            runner.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 1, "", ""),  # preflight (inactive)
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),  # verify_init (active)
                ],
            )
            sys_adapter = _make_system_adapter(root, runner)
            stdout, stderr = io.StringIO(), io.StringIO()
            ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
                non_interactive=True,
            )
            res = run_init(ctx, InitOptions(enable_ipv6=True, enable_firewall=True))
            self.assertTrue(res.verified)
            self.assertTrue(res.sysctl_applied)
            self.assertTrue(res.firewall_applied)
            self.assertTrue(res.service_started)
            self.assertEqual(res.server_public_key, SERVER_PUB)
            self.assertEqual(stat.S_IMODE(os.lstat(ctx.config_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(ctx.clients_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(ctx.config_path).st_mode), 0o600)
            # Transaction snapshot must be cleaned up.
            tx_dirs = [p for p in ctx.config_dir.iterdir() if p.name.startswith(".wg-setup-tx-")]
            self.assertEqual(tx_dirs, [])
            loaded = load_server_config_file(ctx.config_path, require_metadata=True)
            self.assertEqual(loaded.metadata.ipv6_subnet, "fd42:42:42::/64")
            _assert_no_secrets(self, stdout.getvalue() + stderr.getvalue(), SERVER_PRIV)
            _assert_pure_ascii(self, stderr.getvalue())

    def test_init_rollbacks_at_sysctl_firewall_service_and_verify_with_empty_dir_cleanup(self) -> None:
        # 1. Step 4 sysctl failure cleans up files AND newly created empty config_dir.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            runner.set_response(["sysctl", "-p", str(root / "etc/sysctl.d/99-wg-setup.conf")], CommandResult(("sysctl",), 1, "", "sysctl error"))
            sys_adapter = _make_system_adapter(root, runner)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True, env={})
            with self.assertRaises(WgRollbackSucceededError) as err_ctx:
                run_init(ctx, InitOptions())
            self.assertEqual(err_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual([cp.name for cp in err_ctx.exception.checkpoints], ["restore_files"])
            self.assertEqual([cp.status for cp in err_ctx.exception.checkpoints], [UndoStatus.ROLLED_BACK])
            self.assertIn(("sysctl", "--system"), [c.args for c in runner.calls])
            self.assertFalse(ctx.config_dir.exists())
            self.assertIn("[ROLLED BACK]", stderr.getvalue())

        # 2. Step 5 firewall failure rolls back sysctl + files.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            runner.set_response(["iptables", "-P", "INPUT", "DROP"], CommandResult(("iptables",), 1, "", "fw fail"))
            sys_adapter = _make_system_adapter(root, runner)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True, env={})
            with self.assertRaises(WgRollbackSucceededError) as err_ctx:
                run_init(ctx, InitOptions(enable_firewall=True))
            self.assertEqual(err_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(
                [cp.name for cp in err_ctx.exception.checkpoints],
                ["firewall", "sysctl", "restore_files"],
            )
            self.assertTrue(all(cp.status == UndoStatus.ROLLED_BACK for cp in err_ctx.exception.checkpoints))
            call_args = [c.args for c in runner.calls]
            self.assertIn(("iptables-restore",), call_args)
            self.assertIn(("sysctl", "--system"), call_args)
            self.assertLess(call_args.index(("iptables-restore",)), call_args.index(("sysctl", "--system")))
            self.assertFalse(ctx.config_dir.exists())
            self.assertFalse(sys_adapter.paths.sysctl_conf_path.exists())

        # 3. Step 6 service enable/start failure rolls back firewall + sysctl + files.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            runner.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], CommandResult(("systemctl",), 1, "", "systemd fail"))
            sys_adapter = _make_system_adapter(root, runner)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True, env={})
            with self.assertRaises(WgRollbackSucceededError) as err_ctx:
                run_init(ctx, InitOptions(enable_firewall=True))
            self.assertEqual(err_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(
                [cp.name for cp in err_ctx.exception.checkpoints],
                ["service_start", "firewall", "sysctl", "restore_files"],
            )
            self.assertTrue(all(cp.status == UndoStatus.ROLLED_BACK for cp in err_ctx.exception.checkpoints))
            call_args = [c.args for c in runner.calls]
            self.assertIn(("iptables-restore",), call_args)
            self.assertIn(("sysctl", "--system"), call_args)
            self.assertLess(call_args.index(("iptables-restore",)), call_args.index(("sysctl", "--system")))
            self.assertFalse(ctx.config_dir.exists())

        # 4. Verify (wg show) failure rolls back Step 6 -> Step 5 -> Step 4 -> Step 3 in LIFO order.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=False)
            sys_adapter = _make_system_adapter(root, runner)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True, env={})
            with self.assertRaises(WgRollbackSucceededError) as err_ctx:
                run_init(ctx, InitOptions(enable_firewall=True))
            self.assertEqual(err_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(
                [cp.name for cp in err_ctx.exception.checkpoints],
                ["service_start", "firewall", "sysctl", "restore_files"],
            )
            self.assertTrue(all(cp.status == UndoStatus.ROLLED_BACK for cp in err_ctx.exception.checkpoints))
            call_args = [c.args for c in runner.calls]
            self.assertIn(("systemctl", "disable", "--now", "wg-quick@wg0"), call_args)
            self.assertIn(("iptables-restore",), call_args)
            self.assertIn(("sysctl", "--system"), call_args)
            idx_svc_rb = call_args.index(("systemctl", "disable", "--now", "wg-quick@wg0"))
            idx_ipt_rb = call_args.index(("iptables-restore",))
            idx_sys_rb = call_args.index(("sysctl", "--system"))
            self.assertLess(idx_svc_rb, idx_ipt_rb)
            self.assertLess(idx_ipt_rb, idx_sys_rb)
            self.assertFalse(ctx.config_dir.exists())

    def test_init_force_was_up_false_was_enabled_true_rollback_and_archive_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=False, svc_enabled=True)
            sys_adapter = _make_system_adapter(root, runner)
            old_server = ServerConfig(
                interface_name="wg0",
                addresses=["10.9.0.1/24"],
                listen_port=51820,
                private_key=SERVER_PRIV,
                metadata=ServerMetadata(endpoint="203.0.113.1", client_dir=str(sys_adapter.paths.default_config_dir / "clients")),
            )
            ensure_secure_dir(sys_adapter.paths.default_config_dir, mode=0o700)
            save_server_config_file(sys_adapter.paths.default_config_dir / "wg0.conf", old_server)
            ensure_secure_dir(sys_adapter.paths.default_config_dir / "clients", mode=0o700)
            (sys_adapter.paths.default_config_dir / "clients/oldpeer.conf").write_text("[Interface]\nPrivateKey = " + PEER1_PRIV + "\n", encoding="utf-8")
            os.chmod(sys_adapter.paths.default_config_dir / "clients/oldpeer.conf", 0o600)

            # Fail at Step 4 (sysctl) so Step 3 (files) and Step 2 (service state) must roll back in LIFO order.
            runner.set_response(
                ["sysctl", "-p", str(sys_adapter.paths.sysctl_conf_path)],
                CommandResult(("sysctl",), 1, "", "sysctl failure"),
            )

            # Without --force must raise ConflictError Exit 4.
            ctx_noforce = ExecutionContext.create(system=sys_adapter, stderr=io.StringIO(), non_interactive=True)
            with self.assertRaises(ConflictError) as nf_ctx:
                run_init(ctx_noforce, InitOptions(force=False))
            self.assertEqual(nf_ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # Track exact order of file restore vs systemctl enable.
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True)
            with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                run_init(ctx, InitOptions(force=True, subnet="10.10.0.0/24"))
            self.assertEqual(rb_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)

            # Old wg0.conf and clients/oldpeer.conf restored!
            restored_server = load_server_config_file(ctx.config_path)
            self.assertEqual(restored_server.addresses, ["10.9.0.1/24"])
            self.assertTrue((ctx.clients_dir / "oldpeer.conf").exists())

            # Archive under backups/wg0-<ts>/ must still exist with 0700/0600!
            archives = list(ctx.backups_dir.iterdir())
            self.assertEqual(len(archives), 1)
            self.assertTrue(archives[0].name.startswith("wg0-"))
            self.assertTrue((archives[0] / "wg0.conf").exists())
            self.assertTrue((archives[0] / "clients/oldpeer.conf").exists())

            # Verify restore_service_state enabled wg-quick@wg0 WITHOUT --now or start!
            call_args = [c.args for c in runner.calls]
            self.assertIn(("systemctl", "enable", "wg-quick@wg0"), call_args)
            self.assertNotIn(("systemctl", "enable", "--now", "wg-quick@wg0"), call_args)
            self.assertNotIn(("systemctl", "start", "wg-quick@wg0"), call_args)

            # Verify LIFO report order: restore_files before restore_service_state before archive_config [NOT TOUCHED].
            report_lines = [cp.format_line() for cp in rb_ctx.exception.checkpoints]
            idx_files = next(i for i, ln in enumerate(report_lines) if "Restore" in ln and "wg0.conf" in ln)
            idx_svc = next(i for i, ln in enumerate(report_lines) if "Restore wg-quick@wg0 state" in ln)
            idx_arch = next(i for i, ln in enumerate(report_lines) if "[NOT TOUCHED]" in ln and "Archived" in ln)
            self.assertLess(idx_files, idx_svc)
            self.assertLess(idx_svc, idx_arch)

    def test_init_then_first_peer_failure_preserves_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=False)
            # Make init verification succeed (wg show returns 0 after systemctl enable --now).
            runner.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 1, "", ""),  # preflight init
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),  # verify init
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),  # preflight peer add (up)
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),  # peer add rollback check
                ],
            )
            sys_adapter = _make_system_adapter(root, runner)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True)

            init_res = run_init(ctx, InitOptions())
            self.assertTrue(init_res.verified)
            init_conf_text = read_secure_file(ctx.config_path)

            # Now first peer add fails during wg syncconf -> peer add rolls back, init remains untouched!
            runner.set_response(
                ["wg", "syncconf", "wg0", str(ctx.config_dir / ".wg0.syncconf")],
                CommandResult(("wg", "syncconf"), 0, "", ""),
            )
            orig_run = runner.run

            def fail_syncconf(args: Sequence[str], **kw: object) -> CommandResult:
                if tuple(args[:2]) == ("wg", "syncconf"):
                    raise ExecutionError("syncconf rejected")
                return orig_run(args, **kw)

            with mock.patch.object(runner, "run", side_effect=fail_syncconf):
                with self.assertRaises(WgRollbackSucceededError):
                    run_peer_add(ctx, PeerAddOptions(name="alice"))

            self.assertEqual(read_secure_file(ctx.config_path), init_conf_text)
            self.assertFalse(ctx.client_config_path("alice").exists())

    def test_init_dry_run_missing_wg_non_root_and_output_only_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(wg_installed=False)
            sys_adapter = _make_system_adapter(root, runner, is_root=False, tun_available=False, os_id="arch", os_version="rolling")
            stdout, stderr = io.StringIO(), io.StringIO()
            custom_dir = root / "isolated-dir"
            ctx = ExecutionContext.create(
                config_dir=custom_dir,
                dry_run=True,
                output_only=True,
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
                non_interactive=True,
            )
            res = run_init(ctx, InitOptions(endpoint="203.0.113.5", auto_install_deps=True))
            self.assertTrue(res.dry_run)
            self.assertFalse(custom_dir.exists())
            out = stdout.getvalue()
            self.assertIn("[DRY-RUN: requires wireguard-tools (wg, wg-quick)]", out)
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, out)
            self.assertNotIn("apt-get", str([c.args for c in runner.calls]))
            self.assertEqual(stderr.getvalue(), "")

    def test_init_output_only_and_auto_install_deps_behavior(self) -> None:
        # 1. Implicit --output-only forbids apt-get even with --auto-install-deps.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(wg_installed=False)
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            ctx = ExecutionContext.create(
                config_dir=root / "non-sys",
                system=sys_adapter,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            with self.assertRaises(WgEnvironmentError) as env_ctx:
                run_init(ctx, InitOptions(endpoint="203.0.113.9", auto_install_deps=True))
            self.assertEqual(env_ctx.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner.calls))

        # 2. System mode --auto-install-deps: Preflight only detects, Execute installs to stderr,
        #    and rollback leaves [NOT TOUCHED] Installed packages retained.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(wg_installed=False)
            sys_adapter = _make_system_adapter(root, runner)
            stdout, stderr = io.StringIO(), io.StringIO()
            ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
                non_interactive=True,
            )
            opts = InitOptions(auto_install_deps=True)
            pre = preflight_init(ctx, opts)
            self.assertEqual(pre.missing_packages, ["wireguard-tools"])
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner.calls))

            plan = build_init_plan(ctx, opts, pre)
            self.assertIn("install_deps", [s.step_id for s in plan.execution_plan.steps])

            runner.set_response(
                ["apt-get", "install", "-y", "-qq", "wireguard-tools"],
                CommandResult(("apt-get",), 0, "Setting up wireguard-tools...\n", ""),
            )
            runner.set_response(
                ["sysctl", "-p", str(sys_adapter.paths.sysctl_conf_path)],
                CommandResult(("sysctl",), 1, "", "sysctl failed"),
            )

            with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                execute_init(ctx, opts, pre, plan)

            apt_calls = [c for c in runner.calls if c.args[0] == "apt-get"]
            self.assertEqual(len(apt_calls), 2)
            for call in apt_calls:
                self.assertEqual(call.env, {"DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"})
                self.assertIsNone(call.input_text)
                self.assertIs(call.stream_to_stderr, stderr)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("Setting up wireguard-tools...", stderr.getvalue())
            self.assertIn("[NOT TOUCHED] Installed packages retained: wireguard-tools", stderr.getvalue())
            self.assertTrue(
                any(cp.status == UndoStatus.NOT_TOUCHED and "wireguard-tools" in cp.description for cp in rb_ctx.exception.checkpoints)
            )


def _write_sample_server(
    ctx: ExecutionContext,
    *,
    tunnel_mode: TunnelMode = TunnelMode.FULL,
    allowed_ips: list[str] | None = None,
    dns: list[str] | None = None,
    endpoint: str = "2001:db8::1",
    ipv6_subnet: str | None = "fd42:42:42::/64",
    use_psk: bool = True,
    store_client_key: bool = True,
    peers: list[PeerConfig] | None = None,
) -> ServerConfig:
    if allowed_ips is None:
        if tunnel_mode == TunnelMode.FULL:
            allowed_ips = ["0.0.0.0/0", "::/0"] if ipv6_subnet else ["0.0.0.0/0"]
        else:
            allowed_ips = ["10.8.0.0/24", ipv6_subnet] if ipv6_subnet else ["10.8.0.0/24"]

    addresses = ["10.8.0.1/24"]
    if ipv6_subnet:
        addresses.append("fd42:42:42::1/64")

    server = ServerConfig(
        interface_name=ctx.interface_name,
        addresses=addresses,
        listen_port=51820,
        private_key=SERVER_PRIV,
        post_up=["iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE"],
        post_down=["iptables -t nat -D POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE 2>/dev/null || true"],
        metadata=ServerMetadata(
            version=1,
            tunnel_mode=tunnel_mode,
            allowed_ips=allowed_ips,
            dns=dns,
            endpoint=endpoint,
            client_dir=str(ctx.clients_dir),
            use_psk=use_psk,
            keepalive=25,
            store_client_key=store_client_key,
            ipv6_subnet=ipv6_subnet,
        ),
        peers=peers or [],
    )
    ensure_secure_dir(ctx.config_dir, mode=0o700)
    ensure_secure_dir(ctx.clients_dir, mode=0o700)
    save_server_config_file(ctx.config_path, server, config_dir=ctx.config_dir, check_managed_dir=True)
    return server


class TestPeerAddRemovePipelines(unittest.TestCase):
    def test_peer_add_ssot_inheritance_overrides_dns_none_and_ipv6_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            ctx = ExecutionContext.create(
                config_dir=root / "out-cfg",
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(
                ctx,
                tunnel_mode=TunnelMode.FULL,
                dns=["1.1.1.1"],
                endpoint="2001:db8::1",
                ipv6_subnet="fd42:42:42::/64",
            )

            # 1. full + --allowed-ips must raise ValidationError Exit 2.
            with self.assertRaises(ValidationError) as conflict_ctx:
                run_peer_add(ctx, PeerAddOptions(name="bad", allowed_ips="192.168.10.0/24"))
            self.assertEqual(conflict_ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # 2. full -> split without --allowed-ips recalculates to VPN subnets, DNS=none omits DNS line.
            res1 = run_peer_add(ctx, PeerAddOptions(name="alice", tunnel_mode=TunnelMode.SPLIT, dns=None))
            self.assertEqual(res1.client_config.allowed_ips, ["10.8.0.0/24", "fd42:42:42::/64"])
            self.assertIsNone(res1.client_config.dns)
            alice_text = read_secure_file(ctx.client_config_path("alice"))
            self.assertNotIn("DNS =", alice_text)
            self.assertIn("Endpoint = [2001:db8::1]:51820", alice_text)

            # 3. split SSOT + --allowed-ips merges [vpn_v4, vpn_v6, custom].
            _write_sample_server(
                ctx,
                tunnel_mode=TunnelMode.SPLIT,
                allowed_ips=["10.8.0.0/24", "fd42:42:42::/64", "192.168.1.0/24"],
                dns=None,
                endpoint="2001:db8::1",
                ipv6_subnet="fd42:42:42::/64",
            )
            res2 = run_peer_add(ctx, PeerAddOptions(name="bob", allowed_ips="172.16.0.0/16"))
            self.assertEqual(
                res2.client_config.allowed_ips,
                ["10.8.0.0/24", "fd42:42:42::/64", "172.16.0.0/16"],
            )
            bob_text = read_secure_file(ctx.client_config_path("bob"))
            self.assertNotIn("DNS =", bob_text)

    def test_peer_add_dry_run_wg_missing_and_wg_present_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case A: wg missing -> <DRY_RUN_SERVER_PUBLIC_KEY>
            runner_nowg = _standard_system_runner(wg_installed=False, qrencode_installed=False)
            sys_nowg = _make_system_adapter(root, runner_nowg, is_root=False)
            out_a, err_a = io.StringIO(), io.StringIO()
            ctx_a = ExecutionContext.create(
                config_dir=root / "cfg-a",
                dry_run=True,
                system=sys_nowg,
                stdout=out_a,
                stderr=err_a,
                non_interactive=True,
            )
            _write_sample_server(ctx_a, dns=["1.1.1.1"], endpoint="vpn.example.com", ipv6_subnet=None)
            res_a = run_peer_add(ctx_a, PeerAddOptions(name="alice", qr=True))
            self.assertTrue(res_a.dry_run)
            self.assertFalse(ctx_a.client_config_path("alice").exists())
            self.assertIn(DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER, out_a.getvalue())
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, out_a.getvalue())
            self.assertIn("[DRY-RUN: requires wireguard-tools (wg)]", out_a.getvalue())
            self.assertIn("[DRY-RUN: requires qrencode]", out_a.getvalue())
            _assert_no_secrets(self, out_a.getvalue() + err_a.getvalue(), SERVER_PRIV)

            # Case B: wg present -> DryRunCommandRunner delegates wg pubkey cleanly.
            runner_wg = _standard_system_runner(wg_installed=True)
            sys_wg = _make_system_adapter(root, runner_wg, is_root=False)
            out_b = io.StringIO()
            ctx_b = ExecutionContext.create(
                config_dir=root / "cfg-b",
                dry_run=True,
                system=sys_wg,
                stdout=out_b,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx_b, dns=["1.1.1.1"], endpoint="203.0.113.10", ipv6_subnet=None)
            run_peer_add(ctx_b, PeerAddOptions(name="alice"))
            self.assertIn(SERVER_PUB, out_b.getvalue())
            self.assertEqual(ctx_b.system.runner.recorded_commands, [])  # type: ignore[attr-defined]

    def test_peer_add_output_dual_save_no_store_validation_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            out_dir = root / "exports"
            out_dir.mkdir()
            ctx = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx, endpoint="203.0.113.10", ipv6_subnet=None)

            # --no-store-client-key without --qr or --output in --non-interactive -> Exit 2.
            with self.assertRaises(ValidationError) as ns_ctx:
                run_peer_add(ctx, PeerAddOptions(name="bad", store_client_key=False))
            self.assertEqual(ns_ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # Bad --output targets -> Exit 2 / Exit 4.
            with self.assertRaises(ValidationError):
                run_peer_add(ctx, PeerAddOptions(name="bad2", output_path=f"{out_dir}/"))
            with self.assertRaises(ConflictError):
                run_peer_add(ctx, PeerAddOptions(name="bad3", output_path=str(ctx.clients_dir / "bad3.conf")))

            # Dual save: both clients/alice.conf and external output written with 0600.
            ext1 = out_dir / "alice.conf"
            run_peer_add(ctx, PeerAddOptions(name="alice", output_path=ext1))
            self.assertEqual(stat.S_IMODE(os.lstat(ctx.client_config_path("alice")).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(ext1).st_mode), 0o600)
            self.assertEqual(read_secure_file(ctx.client_config_path("alice")), read_secure_file(ext1))

            # --no-store-client-key + --output saves ONLY external file.
            ext2 = out_dir / "bob.conf"
            res2 = run_peer_add(ctx, PeerAddOptions(name="bob", store_client_key=False, output_path=ext2))
            self.assertIsNone(res2.client_config_path)
            self.assertFalse(ctx.client_config_path("bob").exists())
            self.assertTrue(ext2.exists())

            # --output --force overwrite followed by QR failure rolls back external file too!
            ext2.write_text("OLD_EXT_CONTENT\n", encoding="utf-8")
            os.chmod(ext2, 0o600)
            runner.set_response(["qrencode", "-t", "ASCII"], CommandResult(("qrencode",), 1, "", "qr error"))
            before_srv = read_secure_file(ctx.config_path)
            with self.assertRaises(WgRollbackSucceededError):
                run_peer_add(
                    ctx,
                    PeerAddOptions(
                        name="carol",
                        store_client_key=False,
                        output_path=ext2,
                        force=True,
                        qr=True,
                        qr_format=QrFormat.ASCII,
                    ),
                )
            self.assertEqual(read_secure_file(ext2), "OLD_EXT_CONTENT\n")
            self.assertEqual(read_secure_file(ctx.config_path), before_srv)

    def test_peer_add_and_remove_live_syncconf_temp_cleanup_and_onetime_qr_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True)
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            stdout, stderr = EncodedStringIO("utf-8"), io.StringIO()
            ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
                non_interactive=True,
                env={"TERM": "xterm-256color"},
            )
            _write_sample_server(ctx, endpoint="203.0.113.10", ipv6_subnet=None)

            captured_syncconf: list[tuple[tuple[str, ...], str]] = []

            def handle_syncconf(args: tuple[str, ...], **_kw: object) -> CommandResult:
                tmp_file = Path(args[3])
                self.assertEqual(stat.S_IMODE(os.lstat(tmp_file).st_mode), 0o600)
                self.assertRegex(tmp_file.name, r"^\.wg0\.syncconf\.[0-9a-f]+\.tmp$")
                captured_syncconf.append((args, read_secure_file(tmp_file)))
                return CommandResult(args, 0, "", "")

            # MockRunner matches exact tuple, so intercept via runner.run wrapper.
            orig_run = runner.run
            fail_qr = [False]

            def custom_run(args: Sequence[str], **kw: object) -> CommandResult:
                if tuple(args[:2]) == ("wg", "syncconf"):
                    return handle_syncconf(tuple(args), **kw)
                if args[0] == "qrencode":
                    if fail_qr[0]:
                        raise ExecutionError("qrencode failed")
                    return CommandResult(tuple(args), 0, "QR_OUTPUT_DATA\n", "")
                return orig_run(args, **kw)

            with mock.patch.object(runner, "run", side_effect=custom_run):
                # 1. Successful peer add with live wg syncconf + QR.
                add_res = run_peer_add(ctx, PeerAddOptions(name="alice", qr=True))
                self.assertTrue(add_res.syncconf_applied)
                self.assertTrue(add_res.qr_printed)
                self.assertEqual(len(captured_syncconf), 1)
                stripped_sent = captured_syncconf[0][1]
                self.assertNotIn("PostUp", stripped_sent)
                self.assertNotIn("Address =", stripped_sent)
                self.assertNotIn("# WG_SETUP_", stripped_sent)
                # Temp syncconf file must be unlinked in finally.
                self.assertFalse(Path(captured_syncconf[0][0][3]).exists())
                self.assertIn("QR_OUTPUT_DATA", stdout.getvalue())
                self.assertIn("[WARN] QR encodes client PrivateKey; clear terminal after scanning.", stderr.getvalue())

                # 2. One-time QR failure rolls back files AND re-syncs live interface!
                fail_qr[0] = True
                before_bob = read_secure_file(ctx.config_path)
                with self.assertRaises(WgRollbackSucceededError):
                    run_peer_add(ctx, PeerAddOptions(name="bob", qr=True))
                self.assertEqual(read_secure_file(ctx.config_path), before_bob)
                self.assertFalse(ctx.client_config_path("bob").exists())
                self.assertEqual(len(captured_syncconf), 3)  # 1 (alice) + 1 (bob fwd) + 1 (bob rollback)
                self.assertNotIn(PEER2_PUB, captured_syncconf[2][1])

                # 3. peer remove active interface -> removes peer + file + wg syncconf.
                with self.assertRaises(ValidationError):
                    run_peer_remove(ctx, PeerRemoveOptions(name="alice", yes=False))
                rem_res = run_peer_remove(ctx, PeerRemoveOptions(name="alice", yes=True))
                self.assertTrue(rem_res.syncconf_applied)
                self.assertTrue(rem_res.verified)
                self.assertFalse(ctx.client_config_path("alice").exists())
                self.assertEqual(len(load_server_config_file(ctx.config_path).peers), 0)

    def test_peer_remove_unmanaged_and_down_interface_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=False)
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(
                system=sys_adapter,
                stderr=stderr,
                non_interactive=True,
            )
            _write_sample_server(
                ctx,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[
                    PeerConfig(
                        public_key=UNMANAGED_PUB,
                        managed=False,
                        allowed_ips=["10.8.0.5/32"],
                        raw_lines=["[Peer]", f"PublicKey = {UNMANAGED_PUB}", "AllowedIPs = 10.8.0.5/32"],
                    ),
                    PeerConfig(
                        public_key=PEER1_PUB,
                        name="alice",
                        managed=True,
                        allowed_ips=["10.8.0.2/32"],
                    ),
                ],
            )
            with self.assertRaises(ConflictError):
                run_peer_remove(ctx, PeerRemoveOptions(name="unknown", yes=True))
            rem = run_peer_remove(ctx, PeerRemoveOptions(name="alice", yes=True))
            self.assertFalse(rem.syncconf_applied)
            self.assertIn("[WARN] Interface 'wg0' not synchronized", stderr.getvalue())


class TestPeerListShowQrAndStatus(unittest.TestCase):
    def test_status_summary_peer_list_and_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True, svc_enabled=True, ssh_ports=(22, 2222))
            sys_adapter = _make_system_adapter(root, runner, is_root=True, ssh_ports=(22, 2222))
            stdout, stderr = io.StringIO(), io.StringIO()
            ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
                non_interactive=True,
            )
            _write_sample_server(
                ctx,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[
                    PeerConfig(
                        public_key=PEER1_PUB,
                        name="alice",
                        managed=True,
                        preshared_key=PEER1_PSK,
                        allowed_ips=["10.8.0.2/32"],
                    ),
                    PeerConfig(
                        public_key=PEER2_PUB,
                        name="bob",
                        managed=True,
                        allowed_ips=["10.8.0.3/32"],
                    ),
                    PeerConfig(
                        public_key=UNMANAGED_PUB,
                        managed=False,
                        allowed_ips=["10.8.0.9/32"],
                        raw_lines=["[Peer]", f"PublicKey = {UNMANAGED_PUB}", "AllowedIPs = 10.8.0.9/32"],
                    ),
                ],
            )
            (ctx.clients_dir / "alice.conf").write_text(
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nPresharedKey = {PEER1_PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n",
                encoding="utf-8",
            )
            os.chmod(ctx.clients_dir / "alice.conf", 0o600)
            (ctx.clients_dir / "ghost.conf").write_text(f"[Interface]\nPrivateKey = {PEER2_PRIV}\n", encoding="utf-8")
            os.chmod(ctx.clients_dir / "ghost.conf", 0o600)

            summary = get_status_summary(ctx)
            self.assertEqual(summary.managed_peers, 2)
            self.assertEqual(summary.unmanaged_peers, 1)
            self.assertEqual(summary.ssh_ports, [22, 2222])
            self.assertTrue(summary.interface_active)

            list_res = run_peer_list(ctx)
            self.assertEqual(
                list_res.rows,
                [
                    PeerListRow("alice", "10.8.0.2/32", True, True),
                    PeerListRow("bob", "10.8.0.3/32", True, False),
                    PeerListRow("(unmanaged)", "10.8.0.9/32", False, False),
                ],
            )
            self.assertEqual(list_res.orphan_files, ["ghost.conf"])
            table = stdout.getvalue()
            _assert_pure_ascii(self, table)
            self.assertIn("NAME", table)
            self.assertIn("KEY_STORED", table)
            self.assertIn("(unmanaged)", table)
            self.assertIn("ghost.conf", stderr.getvalue())
            self.assertIn("unmanaged", stderr.getvalue().lower())
            _assert_no_secrets(self, table + stderr.getvalue(), SERVER_PRIV, PEER1_PRIV, PEER1_PSK, PEER2_PRIV)

    def test_peer_show_masked_unstored_metadata_and_reveal_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            out1 = io.StringIO()
            ctx = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_adapter,
                stdout=out1,
                stderr=io.StringIO(),
            )
            _write_sample_server(
                ctx,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[
                    PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, preshared_key=PEER1_PSK, allowed_ips=["10.8.0.2/32"]),
                    PeerConfig(public_key=PEER2_PUB, name="bob", managed=True, preshared_key=PEER2_PSK, allowed_ips=["10.8.0.3/32"]),
                ],
            )
            (ctx.clients_dir / "alice.conf").write_text(
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nPresharedKey = {PEER1_PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n",
                encoding="utf-8",
            )
            os.chmod(ctx.clients_dir / "alice.conf", 0o600)
            # Orphan file must still raise Exit 4 when peer isn't registered in wg0.conf!
            (ctx.clients_dir / "orphan.conf").write_text(f"[Interface]\nPrivateKey = {PEER2_PRIV}\n", encoding="utf-8")
            with self.assertRaises(ConflictError):
                run_peer_show(ctx, "orphan")

            masked = run_peer_show(ctx, "alice", reveal_secrets=False)
            self.assertIn(f"PrivateKey = {REDACTED_VALUE}", masked)
            self.assertIn(f"PresharedKey = {REDACTED_VALUE}", masked)
            _assert_no_secrets(self, masked, PEER1_PRIV, PEER1_PSK)

            # Unstored peer shows <NOT STORED ON SERVER> on default show, Exit 4 on reveal_secrets.
            ctx2 = ExecutionContext.create(config_dir=root / "cfg", system=sys_adapter, stdout=io.StringIO(), stderr=io.StringIO())
            meta = run_peer_show(ctx2, "bob", reveal_secrets=False)
            self.assertIn(f"PrivateKey = {NOT_STORED_SECRET_VALUE}", meta)
            self.assertIn(f"PresharedKey = {REDACTED_VALUE}", meta)
            with self.assertRaises(ConflictError):
                run_peer_show(ctx2, "bob", reveal_secrets=True)

            # Two-step prepare_peer_show + render_peer_show(reveal_secrets=True).
            ctx3 = ExecutionContext.create(config_dir=root / "cfg", system=sys_adapter, stdout=io.StringIO(), stderr=io.StringIO())
            prep = prepare_peer_show(ctx3, "alice", reveal_secrets=False)
            plain = render_peer_show(ctx3, prep, reveal_secrets=True)
            self.assertIn(PEER1_PRIV, plain)

    def test_peer_qr_format_stdin_pipe_no_argv_secrets_and_mode_boundaries(self) -> None:
        self.assertEqual(resolve_qrencode_format(QrFormat.AUTO, stdout=EncodedStringIO("utf-8"), env={"TERM": "xterm-256color"}), "ansiutf8")
        self.assertEqual(resolve_qrencode_format(QrFormat.AUTO, stdout=EncodedStringIO("ascii"), env={"TERM": "xterm-256color"}), "ASCII")
        self.assertEqual(resolve_qrencode_format(QrFormat.AUTO, stdout=EncodedStringIO("utf-8"), env={"TERM": "dumb"}), "ASCII")
        self.assertEqual(resolve_qrencode_format(QrFormat.UTF8, stdout=EncodedStringIO("ascii"), env={"TERM": "dumb"}), "ansiutf8")
        self.assertEqual(resolve_qrencode_format(QrFormat.ASCII, stdout=EncodedStringIO("utf-8"), env={"TERM": "xterm"}), "ASCII")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(qrencode_installed=True)
            runner.set_response(["qrencode", "-t", "ansiutf8"], CommandResult(("qrencode", "-t", "ansiutf8"), 0, "FAKE_QR\n", ""))
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            stdout, stderr = EncodedStringIO("utf-8"), io.StringIO()
            ctx = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_adapter,
                stdout=stdout,
                stderr=stderr,
                env={"TERM": "xterm-256color"},
            )
            _write_sample_server(
                ctx,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, allowed_ips=["10.8.0.2/32"])],
            )
            client_cfg_body = (
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n"
            )
            (ctx.clients_dir / "alice.conf").write_text(client_cfg_body, encoding="utf-8")
            os.chmod(ctx.clients_dir / "alice.conf", 0o600)

            qr_res = run_peer_qr(ctx, PeerQrOptions(name="alice"))
            self.assertEqual(qr_res.qrencode_type, "ansiutf8")
            self.assertEqual(stdout.getvalue(), "FAKE_QR\n")
            self.assertIn("[WARN] QR encodes client PrivateKey; clear terminal after scanning.", stderr.getvalue())

            qr_calls = [c for c in runner.calls if c.args[0] == "qrencode"]
            self.assertEqual(len(qr_calls), 1)
            self.assertEqual(qr_calls[0].args, ("qrencode", "-t", "ansiutf8"))
            self.assertEqual(qr_calls[0].input_text, client_cfg_body)
            self.assertTrue(qr_calls[0].redact_input)
            _assert_no_secrets(self, " ".join(qr_calls[0].args), PEER1_PRIV, SERVER_PRIV)

            # Non-system --config-dir with missing qrencode forbids apt-get even with --auto-install-deps -> Exit 3.
            runner_noqr = _standard_system_runner(qrencode_installed=False)
            sys_noqr = _make_system_adapter(root, runner_noqr, is_root=True)
            ctx_nonsys = ExecutionContext.create(config_dir=root / "cfg", system=sys_noqr, stdout=io.StringIO(), stderr=io.StringIO())
            with self.assertRaises(WgEnvironmentError) as qr_env:
                run_peer_qr(ctx_nonsys, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertEqual(qr_env.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_noqr.calls))

            # --dry-run --auto-install-deps does NOT run apt-get and prints masked preview to stdout (Exit 0).
            dry_out = io.StringIO()
            ctx_dry = ExecutionContext.create(
                config_dir=root / "cfg",
                dry_run=True,
                system=sys_noqr,
                stdout=dry_out,
                stderr=io.StringIO(),
            )
            dry_qr = run_peer_qr(ctx_dry, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertTrue(dry_qr.dry_run)
            self.assertIn("[DRY-RUN: requires qrencode]", dry_out.getvalue())
            _assert_no_secrets(self, dry_out.getvalue(), PEER1_PRIV)

            # System mode --auto-install-deps installs qrencode to stderr and prints QR only to stdout.
            runner_sys_qr = _standard_system_runner(qrencode_installed=False)
            runner_sys_qr.set_response(["apt-get", "install", "-y", "-qq", "qrencode"], CommandResult(("apt-get",), 0, "Installing qrencode...\n", ""))
            runner_sys_qr.set_response(["qrencode", "-t", "ASCII"], CommandResult(("qrencode", "-t", "ASCII"), 0, "ASCII_QR\n", ""))
            sys_qr_adapter = _make_system_adapter(root, runner_sys_qr, is_root=True)
            sys_out, sys_err = EncodedStringIO("ascii"), io.StringIO()
            ctx_sys_qr = ExecutionContext.create(
                system=sys_qr_adapter,
                stdout=sys_out,
                stderr=sys_err,
            )
            _write_sample_server(
                ctx_sys_qr,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, allowed_ips=["10.8.0.2/32"])],
            )
            (ctx_sys_qr.clients_dir / "alice.conf").write_text(client_cfg_body, encoding="utf-8")
            os.chmod(ctx_sys_qr.clients_dir / "alice.conf", 0o600)
            run_peer_qr(ctx_sys_qr, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertEqual(sys_out.getvalue(), "ASCII_QR\n")
            self.assertIn("Installing qrencode...", sys_err.getvalue())


class TestAdditionalEdgeCases(unittest.TestCase):
    def test_init_missing_public_ip_without_endpoint_and_plan_formatting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(public_ip="192.168.1.50")  # RFC1918 -> not public
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_adapter, stdout=io.StringIO(), stderr=io.StringIO())
            pre = preflight_init(ctx, InitOptions())
            self.assertIsNone(pre.public_ip)
            with self.assertRaises(ValidationError) as ep_ctx:
                build_init_plan(ctx, InitOptions(), pre)
            self.assertEqual(ep_ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            plan = build_init_plan(ctx, InitOptions(endpoint="vpn.example.com"), pre)
            summary_only = format_execution_plan(plan.execution_plan, detailed=False)
            detailed = format_execution_plan(plan.execution_plan, detailed=True)
            _assert_pure_ascii(self, summary_only)
            _assert_pure_ascii(self, detailed)
            self.assertNotIn("Rendered Config Previews", summary_only)
            self.assertIn("Rendered Config Previews", detailed)
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, detailed)

            buf = io.StringIO()
            write_plan_summary(ctx, plan.execution_plan, stream=buf, detailed=False)
            self.assertEqual(buf.getvalue(), summary_only)

    def test_init_force_was_up_true_was_enabled_false_and_rollback_failed_preserves_archive_and_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True, svc_enabled=False)
            runner.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),  # preflight: up
                    CommandResult(("wg", "show", "wg0"), 1, "", ""),  # step 6 undo check: down
                    CommandResult(("wg", "show", "wg0"), 1, "", ""),  # step 2 restore_service_state check: down -> calls systemctl start
                ],
            )
            runner.set_response(["ip", "link", "show", "wg0"], CommandResult(("ip", "link", "show", "wg0"), 1, "", ""))
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            old_server = ServerConfig(
                interface_name="wg0",
                addresses=["10.9.0.1/24"],
                listen_port=51820,
                private_key=SERVER_PRIV,
                metadata=ServerMetadata(endpoint="93.184.216.34", client_dir=str(sys_adapter.paths.default_config_dir / "clients")),
            )
            ensure_secure_dir(sys_adapter.paths.default_config_dir, mode=0o700)
            save_server_config_file(sys_adapter.paths.default_config_dir / "wg0.conf", old_server)

            # Step 6 fails AND restoring service state also fails -> Exit 6 preserving archive + snapshot.
            runner.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], CommandResult(("systemctl",), 1, "", "start fail"))
            runner.set_response(["systemctl", "start", "wg-quick@wg0"], CommandResult(("systemctl",), 1, "", "restore start fail"))
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True)
            with self.assertRaises(WgRollbackFailedError) as rb_ctx:
                run_init(ctx, InitOptions(force=True))
            self.assertEqual(rb_ctx.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIsNotNone(rb_ctx.exception.snapshot_dir)
            self.assertIsNotNone(rb_ctx.exception.archive_dir)
            self.assertTrue(rb_ctx.exception.snapshot_dir.exists())  # type: ignore[union-attr]
            self.assertTrue(rb_ctx.exception.archive_dir.exists())  # type: ignore[union-attr]
            self.assertIn(str(rb_ctx.exception.snapshot_dir), stderr.getvalue())
            self.assertIn(str(rb_ctx.exception.archive_dir), stderr.getvalue())

    def test_peer_add_print_stdout_failure_and_peer_remove_verify_failure_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True)
            sys_adapter = _make_system_adapter(root, runner, is_root=True)

            class FailingStdout(io.StringIO):
                def write(self, s: str) -> int:
                    raise BrokenPipeError("stdout closed")

            ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=FailingStdout(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx, endpoint="93.184.216.34", ipv6_subnet=None)
            before = read_secure_file(ctx.config_path)

            with self.assertRaises(WgRollbackSucceededError):
                run_peer_add(ctx, PeerAddOptions(name="alice", store_client_key=False, print_stdout=True))
            self.assertEqual(read_secure_file(ctx.config_path), before)

            # Now test peer remove rollback after wg syncconf when verify_peer_remove fails!
            ctx_ok = ExecutionContext.create(
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            run_peer_add(ctx_ok, PeerAddOptions(name="alice"))
            with_alice = read_secure_file(ctx_ok.config_path)
            self.assertTrue(ctx_ok.client_config_path("alice").exists())

            # preflight wg show -> 0 (up), verify wg show -> 1 (fail) -> triggers rollback & syncconf re-sync!
            runner.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),
                    CommandResult(("wg", "show", "wg0"), 1, "", "verify failed"),
                ],
            )
            syncconf_before = len([c for c in runner.calls if c.args[:2] == ("wg", "syncconf")])
            with self.assertRaises(WgRollbackSucceededError):
                run_peer_remove(ctx_ok, PeerRemoveOptions(name="alice", yes=True))
            syncconf_after = len([c for c in runner.calls if c.args[:2] == ("wg", "syncconf")])
            self.assertEqual(syncconf_after - syncconf_before, 2)  # forward remove + rollback restore!
            self.assertEqual(read_secure_file(ctx_ok.config_path), with_alice)
            self.assertTrue(ctx_ok.client_config_path("alice").exists())


class TestM12AuditRegressions(unittest.TestCase):
    def test_m12_p1_03_orphan_client_config_no_store_removal_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            ctx = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx, endpoint="203.0.113.10", ipv6_subnet=None)

            orphan_path = ctx.client_config_path("alice")
            orphan_body = (
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.99/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n"
            )
            orphan_path.write_text(orphan_body, encoding="utf-8")
            os.chmod(orphan_path, 0o600)

            # Preflight warnings differentiate store=True vs store=False.
            pre_replace = preflight_peer_add(ctx, PeerAddOptions(name="alice", store_client_key=True))
            self.assertTrue(
                any("exists and will be replaced." in w for w in pre_replace.env.warnings)
            )
            pre_remove = preflight_peer_add(
                ctx,
                PeerAddOptions(name="alice", store_client_key=False, print_stdout=True),
            )
            self.assertTrue(
                any(
                    "exists and will be removed (--no-store-client-key)." in w
                    for w in pre_remove.env.warnings
                )
            )

            # 1. If one-time delivery (--qr) fails, rollback MUST restore the pre-existing orphan file cleanly.
            runner.set_response(["qrencode", "-t", "ASCII"], CommandResult(("qrencode",), 1, "", "qr error"))
            before_srv = read_secure_file(ctx.config_path)
            with self.assertRaises(WgRollbackSucceededError):
                run_peer_add(
                    ctx,
                    PeerAddOptions(
                        name="alice",
                        store_client_key=False,
                        qr=True,
                        qr_format=QrFormat.ASCII,
                    ),
                )
            self.assertTrue(orphan_path.exists())
            self.assertEqual(stat.S_IMODE(os.lstat(orphan_path).st_mode), 0o600)
            self.assertEqual(read_secure_file(orphan_path), orphan_body)
            self.assertEqual(read_secure_file(ctx.config_path), before_srv)

            # 2. Successful peer add with --no-store-client-key unlinks the orphan file.
            out_dir = root / "exports"
            out_dir.mkdir()
            ext_out = out_dir / "alice-one-time.conf"
            res = run_peer_add(
                ctx,
                PeerAddOptions(name="alice", store_client_key=False, output_path=ext_out),
            )
            self.assertIsNone(res.client_config_path)
            self.assertFalse(orphan_path.exists())
            self.assertTrue(ext_out.exists())

            list_res = run_peer_list(ctx)
            self.assertEqual(list_res.orphan_files, [])
            self.assertEqual(list_res.rows, [PeerListRow("alice", "10.8.0.2/32", True, False)])

            with self.assertRaises(ConflictError) as qr_err:
                run_peer_qr(ctx, PeerQrOptions(name="alice"))
            self.assertEqual(qr_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            with self.assertRaises(ConflictError) as show_err:
                run_peer_show(ctx, "alice", reveal_secrets=True)
            self.assertEqual(show_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_m12_p2_23_build_init_plan_recomputes_routes_firewall_nat_and_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(
                has_iptables=True,
                has_ip6tables=False,
                has_nft=False,
                has_ufw=False,
                ssh_ports=(22,),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True, ssh_ports=(22,))
            ctx = ExecutionContext.create(
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )

            pre = preflight_init(ctx, InitOptions(endpoint="203.0.113.10"))
            self.assertTrue(
                any("leaving host firewall unchanged" in w for w in pre.warnings)
            )

            # Two-stage caller enables firewall + IPv6 + custom port + extra SSH port, while ip6tables/nft are missing.
            with self.assertRaises(WgEnvironmentError) as nat_err:
                build_init_plan(
                    ctx,
                    InitOptions(
                        endpoint="203.0.113.10",
                        enable_firewall=True,
                        enable_ipv6=True,
                        port=51821,
                        ssh_ports=[2222],
                    ),
                    pre,
                )
            self.assertEqual(nat_err.exception.exit_code, ExitCode.ENV_ERROR)

            # With ip6tables available, build_init_plan recomputes FirewallPlan and refreshes warnings.
            runner_v6 = _standard_system_runner(
                has_iptables=True,
                has_ip6tables=True,
                has_nft=False,
                ssh_ports=(22,),
            )
            sys_v6 = _make_system_adapter(root, runner_v6, is_root=True, ssh_ports=(22,))
            ctx_v6 = ExecutionContext.create(
                system=sys_v6,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            pre_v6 = preflight_init(ctx_v6, InitOptions(endpoint="203.0.113.10"))
            plan_v6 = build_init_plan(
                ctx_v6,
                InitOptions(
                    endpoint="203.0.113.10",
                    enable_firewall=True,
                    enable_ipv6=True,
                    port=51821,
                    ssh_ports=[2222],
                ),
                pre_v6,
            )
            self.assertIsNotNone(plan_v6.firewall_plan)
            assert plan_v6.firewall_plan is not None
            self.assertTrue(plan_v6.firewall_plan.modify_firewall)
            self.assertEqual(plan_v6.firewall_plan.wg_port, 51821)
            self.assertEqual(plan_v6.firewall_plan.ssh_ports, [22, 2222])
            self.assertTrue(plan_v6.firewall_plan.ipv6_enabled)
            self.assertEqual(plan_v6.nat_tool, "iptables")
            self.assertFalse(
                any("leaving host firewall unchanged" in w for w in plan_v6.execution_plan.warnings)
            )

            # Changing subnet in build_init_plan to a conflicting host route must raise ConflictError (Exit 4).
            runner_v6.set_response(
                ["ip", "-4", "route", "show"],
                CommandResult(
                    ("ip", "-4", "route", "show"),
                    0,
                    "default via 192.0.2.1 dev eth0\n10.99.0.0/24 dev eth0 proto kernel scope link src 10.99.0.5\n",
                    "",
                ),
            )
            with self.assertRaises(ConflictError) as route_err:
                build_init_plan(
                    ctx_v6,
                    InitOptions(endpoint="203.0.113.10", subnet="10.99.0.0/24"),
                    pre_v6,
                )
            self.assertEqual(route_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # Dry-run two-stage caller switching to enable_firewall + no backend + IPv6 refreshes dry_run_requirements.
            runner_dry = _standard_system_runner(
                has_iptables=False,
                has_ip6tables=False,
                has_nft=False,
                has_ufw=False,
                ssh_ports=(22,),
            )
            sys_dry = _make_system_adapter(root, runner_dry, is_root=False, ssh_ports=(22,))
            ctx_dry = ExecutionContext.create(
                dry_run=True,
                system=sys_dry,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            pre_dry = preflight_init(ctx_dry, InitOptions(endpoint="203.0.113.10"))
            plan_dry = build_init_plan(
                ctx_dry,
                InitOptions(
                    endpoint="203.0.113.10",
                    enable_firewall=True,
                    enable_ipv6=True,
                    port=51821,
                    ssh_ports=[2222],
                ),
                pre_dry,
            )
            self.assertIn(
                "firewall backend (ufw, firewalld, nftables, or iptables)",
                plan_dry.execution_plan.dry_run_requirements,
            )
            self.assertIn(
                "NAT tool (iptables/ip6tables or nft)",
                plan_dry.execution_plan.dry_run_requirements,
            )

    def test_m12_p2_24_relative_config_dir_normalized_to_absolute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            orig_cwd = os.getcwd()
            try:
                os.chdir(root)
                ctx = ExecutionContext.create(
                    config_dir="./wg-out",
                    snapshot_base_dir="./snaps",
                    system=sys_adapter,
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                    non_interactive=True,
                )
                self.assertTrue(ctx.config_dir.is_absolute())
                self.assertEqual(ctx.config_dir, Path(os.path.abspath("wg-out")))
                self.assertIsNotNone(ctx.snapshot_base_dir)
                assert ctx.snapshot_base_dir is not None
                self.assertTrue(ctx.snapshot_base_dir.is_absolute())
                self.assertTrue(ctx.implicit_output_only)

                run_init(ctx, InitOptions(endpoint="203.0.113.10"))
                raw_conf = read_secure_file(ctx.config_path)
                self.assertIn(f"# WG_SETUP_CLIENT_DIR={ctx.clients_dir}", raw_conf)
                loaded = load_server_config_file(ctx.config_path, require_metadata=True)
                self.assertTrue(Path(loaded.metadata.client_dir).is_absolute())

                rel_sub = os.path.relpath(root / "rel-sub-out", root)
                ctx_rel = ExecutionContext.create(
                    config_dir=rel_sub,
                    system=sys_adapter,
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                    non_interactive=True,
                )
                self.assertTrue(ctx_rel.config_dir.is_absolute())
                self.assertTrue(ctx_rel.implicit_output_only)
            finally:
                os.chdir(orig_cwd)

    def test_m12_p2_25_redact_inline_preserves_placeholders_and_masks_u2028(self) -> None:
        self.assertEqual(
            _redact_inline_and_tracked(f"PrivateKey = {NOT_STORED_SECRET_VALUE}\n"),
            f"PrivateKey = {NOT_STORED_SECRET_VALUE}\n",
        )
        self.assertEqual(
            _redact_inline_and_tracked(f"msg: PrivateKey = {NOT_STORED_SECRET_VALUE} ok\n"),
            f"msg: PrivateKey = {NOT_STORED_SECRET_VALUE} ok\n",
        )
        self.assertEqual(
            _redact_inline_and_tracked(f"PrivateKey = {DRY_RUN_KEY_PLACEHOLDER}\n"),
            f"PrivateKey = {DRY_RUN_KEY_PLACEHOLDER}\n",
        )
        self.assertEqual(
            _redact_inline_and_tracked(f"err: PresharedKey={DRY_RUN_KEY_PLACEHOLDER}\n"),
            f"err: PresharedKey={DRY_RUN_KEY_PLACEHOLDER}\n",
        )

        # Inline PrivateKey/PresharedKey redaction in messages.
        self.assertEqual(
            _redact_inline_and_tracked(f"failed PrivateKey={SERVER_PRIV} and PresharedKey = {PEER1_PSK}"),
            f"failed PrivateKey = {REDACTED_VALUE} and PresharedKey = {REDACTED_VALUE}",
        )
        self.assertEqual(
            _redact_inline_and_tracked(f"msg: PrivateKey = {SERVER_PRIV} failed"),
            f"msg: PrivateKey = {REDACTED_VALUE} failed",
        )
        self.assertEqual(
            _redact_inline_and_tracked(f"PrivateKey = {SERVER_PRIV} trailing\n"),
            f"PrivateKey = {REDACTED_VALUE}\n",
        )

        # Unicode line separator (\u2028) and vertical tab (\x0b) must NEVER split or leak suffix.
        redacted_line = _redact_inline_and_tracked("PrivateKey = secret\u2028leaked\n")
        self.assertEqual(redacted_line, f"PrivateKey = {REDACTED_VALUE}\n")
        self.assertNotIn("leaked", redacted_line)

        redacted_inline = _redact_inline_and_tracked("err: PrivateKey = secret\u2028leaked\n")
        self.assertEqual(redacted_inline, f"err: PrivateKey = {REDACTED_VALUE}\n")
        self.assertNotIn("leaked", redacted_inline)

        redacted_vtab = _redact_inline_and_tracked("err: PresharedKey = secret\x0bleaked\n")
        self.assertEqual(redacted_vtab, f"err: PresharedKey = {REDACTED_VALUE}\n")
        self.assertNotIn("leaked", redacted_vtab)

        # Empty directive followed by newline must not eat next line.
        self.assertEqual(
            _redact_inline_and_tracked("msg: PrivateKey = \nPublicKey = keepme\n"),
            "msg: PrivateKey = \nPublicKey = keepme\n",
        )

    def test_m12_p2_26_concurrent_output_creation_not_deleted_by_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            out_dir = root / "exports"
            out_dir.mkdir()
            ext_target = out_dir / "race.conf"
            ctx = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx, endpoint="203.0.113.10", ipv6_subnet=None)
            before_srv = read_secure_file(ctx.config_path)

            real_save = save_client_config_file

            def racing_save(path: str | Path, client: ClientConfig, **kwargs: object) -> Path:
                if Path(path) == ext_target and not kwargs.get("check_managed_dir", False):
                    Path(path).write_text("CONCURRENT_PROCESS_FILE\n", encoding="utf-8")
                    os.chmod(path, 0o600)
                return real_save(path, client, **kwargs)  # type: ignore[arg-type]

            with mock.patch("wg_setup.service.save_client_config_file", side_effect=racing_save):
                with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                    run_peer_add(
                        ctx,
                        PeerAddOptions(name="alice", output_path=ext_target, force=False),
                    )
            self.assertIsInstance(rb_ctx.exception.cause_error, ConflictError)
            # Server config & clients/alice.conf rolled back, concurrent external file preserved!
            self.assertEqual(read_secure_file(ctx.config_path), before_srv)
            self.assertFalse(ctx.client_config_path("alice").exists())
            self.assertTrue(ext_target.exists())
            self.assertEqual(read_secure_file(ext_target), "CONCURRENT_PROCESS_FILE\n")

    def test_m12_p2_27_execute_peer_qr_direct_guards_auto_install_and_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            client_text = (
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n"
            )

            # (a) Missing qrencode + auto_install_deps=False -> Exit 3, zero apt-get calls.
            runner_a = _standard_system_runner(qrencode_installed=False)
            sys_a = _make_system_adapter(root, runner_a, is_root=True)
            ctx_a = ExecutionContext.create(system=sys_a, stdout=io.StringIO(), stderr=io.StringIO())
            prepared_false = PeerQrPrepared(
                peer_name="alice",
                client_config_path=ctx_a.client_config_path("alice"),
                client_config_text=client_text,
                qrencode_type="ASCII",
                qrencode_installed=False,
                missing_packages=["qrencode"],
                dry_run=False,
                auto_install_deps=False,
            )
            with self.assertRaises(WgEnvironmentError) as err_a:
                execute_peer_qr(ctx_a, prepared_false)
            self.assertEqual(err_a.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_a.calls))

            with self.assertRaises(WgEnvironmentError) as err_a2:
                execute_peer_qr(ctx_a, prepared_false, PeerQrOptions(name="alice", auto_install_deps=False))
            self.assertEqual(err_a2.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_a.calls))

            # (b) Missing qrencode + auto_install_deps=True + non-root -> Exit 3, zero apt-get calls.
            runner_b = _standard_system_runner(qrencode_installed=False)
            sys_b = _make_system_adapter(root, runner_b, is_root=False)
            ctx_b = ExecutionContext.create(system=sys_b, stdout=io.StringIO(), stderr=io.StringIO())
            prepared_true = PeerQrPrepared(
                peer_name="alice",
                client_config_path=ctx_b.client_config_path("alice"),
                client_config_text=client_text,
                qrencode_type="ASCII",
                qrencode_installed=False,
                missing_packages=["qrencode"],
                dry_run=False,
                auto_install_deps=True,
            )
            with self.assertRaises(WgEnvironmentError) as err_b:
                execute_peer_qr(ctx_b, prepared_true, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertEqual(err_b.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_b.calls))

    def test_m12_p2_28_init_route_conflicts_and_force_ignores_own_interface(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            runner.set_response(
                ["ip", "-4", "route", "show"],
                CommandResult(
                    ("ip", "-4", "route", "show"),
                    0,
                    "default via 192.0.2.1 dev eth0\n10.8.0.0/24 dev eth0 proto kernel scope link src 10.8.0.10\n",
                    "",
                ),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_adapter, stderr=io.StringIO(), non_interactive=True)
            with self.assertRaises(ConflictError) as live_err:
                run_init(ctx, InitOptions())
            self.assertEqual(live_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            dry_ctx = ExecutionContext.create(
                dry_run=True,
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            with self.assertRaises(ConflictError) as dry_err:
                run_init(dry_ctx, InitOptions())
            self.assertEqual(dry_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

        # init --force ignores routes on its own interface (wg0) for both IPv4 and IPv6.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True, svc_enabled=True)
            runner.set_response(
                ["ip", "-4", "route", "show"],
                CommandResult(
                    ("ip", "-4", "route", "show"),
                    0,
                    "default via 192.0.2.1 dev eth0\n10.8.0.0/24 dev wg0 proto kernel scope link src 10.8.0.1\n",
                    "",
                ),
            )
            runner.set_response(
                ["ip", "-6", "route", "show"],
                CommandResult(
                    ("ip", "-6", "route", "show"),
                    0,
                    "fd42:42:42::/64 dev wg0 proto kernel metric 256\n",
                    "",
                ),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_adapter, stderr=io.StringIO(), non_interactive=True)
            _write_sample_server(ctx, endpoint="93.184.216.34", ipv6_subnet="fd42:42:42::/64")
            res = run_init(ctx, InitOptions(enable_ipv6=True, force=True))
            self.assertTrue(res.verified)
            self.assertIsNotNone(res.archive_dir)

    def test_m12_p2_28_init_force_was_up_rollbacks_and_exit6_matrix(self) -> None:
        # 1. was_up=True, was_enabled=False -> clean rollback (Exit 5) runs systemctl start (not enable --now).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True, svc_enabled=False)
            runner.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),  # preflight: up
                    CommandResult(("wg", "show", "wg0"), 1, "", ""),  # rollback check: down
                ],
            )
            runner.set_response(["ip", "link", "show", "wg0"], CommandResult(("ip", "link", "show", "wg0"), 1, "", ""))
            runner.set_response(
                ["sysctl", "-p", str(root / "etc/sysctl.d/99-wg-setup.conf")],
                CommandResult(("sysctl",), 1, "", "sysctl fail"),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_adapter, stderr=io.StringIO(), non_interactive=True)
            _write_sample_server(ctx, endpoint="93.184.216.34", ipv6_subnet=None)
            old_conf = read_secure_file(ctx.config_path)

            with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                run_init(ctx, InitOptions(force=True, subnet="10.11.0.0/24"))
            self.assertEqual(rb_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(read_secure_file(ctx.config_path), old_conf)
            calls = [c.args for c in runner.calls]
            self.assertIn(("systemctl", "start", "wg-quick@wg0"), calls)
            self.assertNotIn(("systemctl", "enable", "--now", "wg-quick@wg0"), calls)

        # 2. was_up=True, was_enabled=True -> clean rollback (Exit 5) runs systemctl enable --now.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True, svc_enabled=True)
            runner.set_response(
                ["sysctl", "-p", str(root / "etc/sysctl.d/99-wg-setup.conf")],
                CommandResult(("sysctl",), 1, "", "sysctl fail"),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_adapter, stderr=io.StringIO(), non_interactive=True)
            _write_sample_server(ctx, endpoint="93.184.216.34", ipv6_subnet=None)
            old_conf = read_secure_file(ctx.config_path)

            with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                run_init(ctx, InitOptions(force=True, subnet="10.11.0.0/24"))
            self.assertEqual(rb_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(read_secure_file(ctx.config_path), old_conf)
            calls = [c.args for c in runner.calls]
            self.assertIn(("systemctl", "disable", "--now", "wg-quick@wg0"), calls)
            self.assertIn(("systemctl", "enable", "--now", "wg-quick@wg0"), calls)

        # 3. was_up=True, was_enabled=True -> Exit 6 preserves both tx_snapshot_dir and archive_dir.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(iface_up=True, svc_enabled=True)
            runner.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl",), 1, "", "enable --now fail"),
            )
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(system=sys_adapter, stderr=stderr, non_interactive=True)
            _write_sample_server(ctx, endpoint="93.184.216.34", ipv6_subnet=None)

            with self.assertRaises(WgRollbackFailedError) as rb_fail:
                run_init(ctx, InitOptions(force=True))
            self.assertEqual(rb_fail.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIsNotNone(rb_fail.exception.snapshot_dir)
            self.assertIsNotNone(rb_fail.exception.archive_dir)
            assert rb_fail.exception.snapshot_dir is not None
            assert rb_fail.exception.archive_dir is not None
            self.assertTrue(rb_fail.exception.snapshot_dir.exists())
            self.assertTrue(rb_fail.exception.archive_dir.exists())
            self.assertIn(str(rb_fail.exception.snapshot_dir), stderr.getvalue())
            self.assertIn(str(rb_fail.exception.archive_dir), stderr.getvalue())

    def test_m12_p2_28_normal_failure_with_deferred_sigint_during_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(
                config_dir=sys_adapter.paths.default_config_dir,
                system=sys_adapter,
                stderr=io.StringIO(),
                snapshot_base_dir=root / "snaps",
            )
            orig_handler = signal.getsignal(signal.SIGINT)

            # 1. Execution failure + SIGINT during clean rollback -> Exit 130.
            def body_clean_sigint(undo: UndoStack, snap: Path) -> None:
                ensure_secure_dir(snap, mode=0o700)

                def undo_ok() -> None:
                    os.kill(os.getpid(), signal.SIGINT)

                undo.record("step", "undo ok with sigint", undo_ok)
                raise ExecutionError("normal execution failure")

            with self.assertRaises(WgInterruptedError) as int_ctx:
                _run_transaction(
                    ctx,
                    "sigint-clean",
                    body_clean_sigint,
                    config_dir_existed_before=False,
                )
            self.assertEqual(int_ctx.exception.exit_code, ExitCode.SIGINT)
            self.assertIs(signal.getsignal(signal.SIGINT), orig_handler)
            self.assertEqual(list((root / "snaps").iterdir()), [])

            # 2. Execution failure + SIGINT during failed rollback -> Exit 6 takes priority over 130.
            def body_fail_sigint(undo: UndoStack, snap: Path) -> None:
                ensure_secure_dir(snap, mode=0o700)

                def undo_bad() -> None:
                    os.kill(os.getpid(), signal.SIGINT)
                    raise ExecutionError("rollback hook broke")

                undo.record("step", "undo fail with sigint", undo_bad)
                raise ExecutionError("normal execution failure")

            with self.assertRaises(WgRollbackFailedError) as rb_ctx:
                _run_transaction(
                    ctx,
                    "sigint-fail",
                    body_fail_sigint,
                    config_dir_existed_before=False,
                )
            self.assertEqual(rb_ctx.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIs(signal.getsignal(signal.SIGINT), orig_handler)
            self.assertIsNotNone(rb_ctx.exception.snapshot_dir)
            assert rb_ctx.exception.snapshot_dir is not None
            self.assertTrue(rb_ctx.exception.snapshot_dir.exists())

    def test_m12_p2_28_init_output_only_and_dry_run_system_mode_edges(self) -> None:
        # 1. init --output-only happy path and verify_init failure rollback.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(wg_installed=True)
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            stderr = io.StringIO()
            ctx = ExecutionContext.create(
                output_only=True,
                system=sys_adapter,
                stderr=stderr,
                non_interactive=True,
            )
            res = run_init(ctx, InitOptions(endpoint="203.0.113.10", enable_firewall=True))
            self.assertTrue(res.verified)
            self.assertFalse(res.sysctl_applied)
            self.assertFalse(res.firewall_applied)
            self.assertFalse(res.service_started)
            self.assertFalse(
                any(c.args[0] in ("sysctl", "systemctl", "iptables", "ufw", "nft") for c in runner.calls)
            )
            self.assertFalse(any(c.args[:2] == ("wg", "show") for c in runner.calls))

            # verify_init failure rollback cleans up files and newly created config_dir.
            ctx_fail = ExecutionContext.create(
                config_dir=root / "out-fail",
                system=sys_adapter,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            with mock.patch("wg_setup.service.verify_init", side_effect=ExecutionError("verify boom")):
                with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                    run_init(ctx_fail, InitOptions(endpoint="203.0.113.10"))
            self.assertEqual(rb_ctx.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertFalse(ctx_fail.config_dir.exists())

        # 2. --dry-run system mode: missing NAT tools, SSH-block Exit 4, validation Exit 2.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_nonat = _standard_system_runner(
                wg_installed=False,
                has_iptables=False,
                has_ip6tables=False,
                has_nft=False,
                has_ufw=False,
                ssh_ports=(22,),
            )
            sys_nonat = _make_system_adapter(root, runner_nonat, is_root=False, ssh_ports=(22,))
            out = io.StringIO()
            ctx_nonat = ExecutionContext.create(
                dry_run=True,
                system=sys_nonat,
                stdout=out,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            dry_res = run_init(ctx_nonat, InitOptions(endpoint="203.0.113.10"))
            self.assertTrue(dry_res.dry_run)
            self.assertIn("[DRY-RUN: requires NAT tool (iptables/ip6tables or nft)]", out.getvalue())

            # SSH-block under --dry-run + --enable-firewall -> ConflictError Exit 4.
            runner_nossh = _standard_system_runner(has_iptables=True, ssh_ports=())
            sys_nossh = _make_system_adapter(root, runner_nossh, is_root=False, ssh_ports=())
            sys_nossh.paths.sshd_config.unlink()
            ctx_nossh = ExecutionContext.create(
                dry_run=True,
                system=sys_nossh,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
                env={},
            )
            with self.assertRaises(ConflictError) as ssh_err:
                run_init(ctx_nossh, InitOptions(endpoint="203.0.113.10", enable_firewall=True))
            self.assertEqual(ssh_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # Validation errors under --dry-run -> ValidationError Exit 2.
            with self.assertRaises(ValidationError) as v1:
                run_init(ctx_nossh, InitOptions(endpoint="203.0.113.10", subnet="10.8.0.0/31"))
            self.assertEqual(v1.exception.exit_code, ExitCode.USAGE_ERROR)
            with self.assertRaises(ValidationError) as v2:
                run_init(
                    ctx_nossh,
                    InitOptions(
                        endpoint="203.0.113.10",
                        tunnel_mode=TunnelMode.FULL,
                        allowed_ips="192.168.1.0/24",
                    ),
                )
            self.assertEqual(v2.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_m12_p2_28_peer_remove_output_only_no_wg_active_missing_wg_and_unmanaged_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_nowg = _standard_system_runner(wg_installed=False, iface_up=False)
            sys_nowg = _make_system_adapter(root, runner_nowg, is_root=False)
            ctx = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_nowg,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            unmanaged_raw = [
                "[Peer]",
                "# manual friend comment",
                f"PublicKey = {UNMANAGED_PUB}",
                "AllowedIPs = 10.8.0.99/32",
                "PersistentKeepalive = 15",
            ]
            _write_sample_server(
                ctx,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[
                    PeerConfig(
                        public_key=UNMANAGED_PUB,
                        managed=False,
                        allowed_ips=["10.8.0.99/32"],
                        raw_lines=unmanaged_raw,
                    ),
                    PeerConfig(
                        public_key=PEER1_PUB,
                        name="alice",
                        managed=True,
                        allowed_ips=["10.8.0.2/32"],
                    ),
                ],
            )
            (ctx.clients_dir / "alice.conf").write_text(f"[Interface]\nPrivateKey = {PEER1_PRIV}\n", encoding="utf-8")
            os.chmod(ctx.clients_dir / "alice.conf", 0o600)

            rem = run_peer_remove(ctx, PeerRemoveOptions(name="alice", yes=True))
            self.assertTrue(rem.verified)
            self.assertFalse(rem.syncconf_applied)
            self.assertFalse(ctx.client_config_path("alice").exists())
            updated_text = read_secure_file(ctx.config_path)
            for line in unmanaged_raw:
                self.assertIn(line, updated_text)
            self.assertNotIn("alice", updated_text)

            # Explicit --output-only on system config_dir also succeeds without wg.
            ctx_exp = ExecutionContext.create(
                output_only=True,
                system=sys_nowg,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(
                ctx_exp,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[
                    PeerConfig(
                        public_key=UNMANAGED_PUB,
                        managed=False,
                        allowed_ips=["10.8.0.99/32"],
                        raw_lines=unmanaged_raw,
                    ),
                    PeerConfig(
                        public_key=PEER1_PUB,
                        name="alice",
                        managed=True,
                        allowed_ips=["10.8.0.2/32"],
                    ),
                ],
            )
            rem_exp = run_peer_remove(ctx_exp, PeerRemoveOptions(name="alice", yes=True))
            self.assertTrue(rem_exp.verified)
            self.assertFalse(rem_exp.syncconf_applied)
            updated_exp = read_secure_file(ctx_exp.config_path)
            for line in unmanaged_raw:
                self.assertIn(line, updated_exp)

        # System mode with active interface + missing wg -> WgEnvironmentError Exit 3.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_up_nowg = _standard_system_runner(wg_installed=False, iface_up=True)
            sys_up = _make_system_adapter(root, runner_up_nowg, is_root=True)
            ctx_sys = ExecutionContext.create(system=sys_up, stderr=io.StringIO(), non_interactive=True)
            _write_sample_server(
                ctx_sys,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, allowed_ips=["10.8.0.2/32"])],
            )
            with self.assertRaises(WgEnvironmentError) as env_ctx:
                run_peer_remove(ctx_sys, PeerRemoveOptions(name="alice", yes=True))
            self.assertEqual(env_ctx.exception.exit_code, ExitCode.ENV_ERROR)

    def test_m12_p2_28_peer_add_auto_install_deps_modes(self) -> None:
        # 1. Non-system --config-dir blocks apt-get even with --auto-install-deps -> Exit 3.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner(wg_installed=False, qrencode_installed=False)
            sys_adapter = _make_system_adapter(root, runner, is_root=True)
            ctx_ns = ExecutionContext.create(
                config_dir=root / "non-sys",
                system=sys_adapter,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx_ns, endpoint="203.0.113.10", ipv6_subnet=None)
            with self.assertRaises(WgEnvironmentError) as err_ns:
                run_peer_add(ctx_ns, PeerAddOptions(name="alice", auto_install_deps=True))
            self.assertEqual(err_ns.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner.calls))

            # 2. --dry-run --auto-install-deps in system mode makes zero apt-get calls -> Exit 0.
            ctx_dry = ExecutionContext.create(
                dry_run=True,
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(ctx_dry, endpoint="203.0.113.10", ipv6_subnet=None)
            dry_res = run_peer_add(ctx_dry, PeerAddOptions(name="alice", qr=True, auto_install_deps=True))
            self.assertTrue(dry_res.dry_run)
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner.calls))

            # 3. System mode installs at Execute start and leaves [NOT TOUCHED] on rollback.
            runner.set_response(
                ["apt-get", "install", "-y", "-qq", "wireguard-tools", "qrencode"],
                CommandResult(("apt-get",), 0, "Installed wireguard-tools and qrencode\n", ""),
            )
            runner.set_response(["qrencode", "-t", "ASCII"], CommandResult(("qrencode",), 1, "", "qr fail"))
            stderr_sys = io.StringIO()
            ctx_sys = ExecutionContext.create(
                system=sys_adapter,
                stdout=io.StringIO(),
                stderr=stderr_sys,
                non_interactive=True,
            )
            opts = PeerAddOptions(name="alice", qr=True, qr_format=QrFormat.ASCII, auto_install_deps=True)
            pre = preflight_peer_add(ctx_sys, opts)
            plan = build_peer_add_plan(ctx_sys, opts, pre)
            self.assertIn("install_deps", [s.step_id for s in plan.execution_plan.steps])
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner.calls))

            with self.assertRaises(WgRollbackSucceededError) as rb_ctx:
                execute_peer_add(ctx_sys, opts, pre, plan)
            self.assertEqual(len([c for c in runner.calls if c.args[0] == "apt-get"]), 2)
            self.assertIn("Installed wireguard-tools and qrencode", stderr_sys.getvalue())
            self.assertIn("[NOT TOUCHED] Installed packages retained:", stderr_sys.getvalue())
            self.assertTrue(any(cp.status == UndoStatus.NOT_TOUCHED for cp in rb_ctx.exception.checkpoints))

    def test_m12_p2_28_peer_add_ssot_policies_and_conflict_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _standard_system_runner()
            sys_adapter = _make_system_adapter(root, runner, is_root=False)
            ctx_uninit = ExecutionContext.create(
                config_dir=root / "empty-cfg",
                system=sys_adapter,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            # Uninitialized server -> ConflictError Exit 4.
            with self.assertRaises(ConflictError) as uninit_err:
                run_peer_add(ctx_uninit, PeerAddOptions(name="alice"))
            self.assertEqual(uninit_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # split SSOT inheritance, multi-CIDR CSV, use_psk=False, keepalive=0.
            ctx = ExecutionContext.create(
                config_dir=root / "split-cfg",
                system=sys_adapter,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            _write_sample_server(
                ctx,
                tunnel_mode=TunnelMode.SPLIT,
                allowed_ips=["10.8.0.0/24", "192.168.50.0/24"],
                dns=None,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                use_psk=False,
            )
            res_inherit = run_peer_add(ctx, PeerAddOptions(name="alice", keepalive=0))
            self.assertEqual(res_inherit.client_config.allowed_ips, ["10.8.0.0/24", "192.168.50.0/24"])
            self.assertIsNone(res_inherit.peer_config.preshared_key)
            self.assertEqual(res_inherit.client_config.persistent_keepalive, 0)
            self.assertFalse(any(c.args == ("wg", "genpsk") for c in runner.calls))
            alice_conf = read_secure_file(ctx.client_config_path("alice"))
            self.assertNotIn("PresharedKey", alice_conf)
            self.assertNotIn("PersistentKeepalive", alice_conf)

            # Duplicate peer -> ConflictError Exit 4.
            with self.assertRaises(ConflictError) as dup_err:
                run_peer_add(ctx, PeerAddOptions(name="alice"))
            self.assertEqual(dup_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # Multi-CIDR CSV override.
            res_csv = run_peer_add(
                ctx,
                PeerAddOptions(name="bob", allowed_ips="172.16.0.0/16,192.168.10.0/24"),
            )
            self.assertEqual(
                res_csv.client_config.allowed_ips,
                ["10.8.0.0/24", "172.16.0.0/16", "192.168.10.0/24"],
            )

            # IP exhaustion on /30 subnet -> ConflictError Exit 4.
            ctx_small = ExecutionContext.create(
                config_dir=root / "small-cfg",
                system=sys_adapter,
                stderr=io.StringIO(),
                non_interactive=True,
            )
            ensure_secure_dir(ctx_small.config_dir, mode=0o700)
            ensure_secure_dir(ctx_small.clients_dir, mode=0o700)
            save_server_config_file(
                ctx_small.config_path,
                ServerConfig(
                    interface_name="wg0",
                    addresses=["10.8.0.1/30"],
                    listen_port=51820,
                    private_key=SERVER_PRIV,
                    metadata=ServerMetadata(
                        endpoint="203.0.113.10",
                        client_dir=str(ctx_small.clients_dir),
                        allowed_ips=["0.0.0.0/0"],
                    ),
                    peers=[PeerConfig(public_key=PEER1_PUB, name="first", managed=True, allowed_ips=["10.8.0.2/32"])],
                ),
            )
            with self.assertRaises(ConflictError) as exh_err:
                run_peer_add(ctx_small, PeerAddOptions(name="second"))
            self.assertEqual(exh_err.exception.exit_code, ExitCode.CONFLICT_ERROR)

    def test_m12_p2_28_peer_show_qr_and_list_remaining_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_nowg = _standard_system_runner(wg_installed=False, qrencode_installed=False)
            sys_nowg = _make_system_adapter(root, runner_nowg, is_root=True)
            ctx_cfg = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_nowg,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            _write_sample_server(
                ctx_cfg,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[
                    PeerConfig(
                        public_key=PEER1_PUB,
                        name="alice",
                        managed=True,
                        preshared_key=PEER1_PSK,
                        allowed_ips=["10.8.0.2/32"],
                    ),
                    PeerConfig(
                        public_key=PEER2_PUB,
                        name="bob",
                        managed=True,
                        allowed_ips=["10.8.0.3/32"],
                    ),
                    PeerConfig(
                        public_key=UNMANAGED_PUB,
                        managed=False,
                        allowed_ips=["10.8.0.9/32"],
                        raw_lines=["[Peer]", f"PublicKey = {UNMANAGED_PUB}", "AllowedIPs = 10.8.0.9/32"],
                    ),
                ],
            )
            (ctx_cfg.clients_dir / "alice.conf").write_text(
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nPresharedKey = {PEER1_PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n",
                encoding="utf-8",
            )
            os.chmod(ctx_cfg.clients_dir / "alice.conf", 0o600)

            # 1. peer show --reveal-secrets --dry-run MUST output masked text, never plaintext!
            dry_out = io.StringIO()
            ctx_dry = ExecutionContext.create(
                config_dir=root / "cfg",
                dry_run=True,
                system=sys_nowg,
                stdout=dry_out,
                stderr=io.StringIO(),
            )
            shown_dry = run_peer_show(ctx_dry, "alice", reveal_secrets=True)
            self.assertIn(f"PrivateKey = {REDACTED_VALUE}", shown_dry)
            self.assertIn(f"PresharedKey = {REDACTED_VALUE}", shown_dry)
            _assert_no_secrets(self, dry_out.getvalue(), PEER1_PRIV, PEER1_PSK)

            prep = prepare_peer_show(ctx_dry, "alice", reveal_secrets=False)
            rendered_dry = render_peer_show(ctx_dry, prep, reveal_secrets=True)
            self.assertIn(f"PrivateKey = {REDACTED_VALUE}", rendered_dry)
            _assert_no_secrets(self, rendered_dry, PEER1_PRIV, PEER1_PSK)

            # 2. Unstored-key peer show with missing wg: Exit 3 live vs <DRY_RUN_SERVER_PUBLIC_KEY> dry-run.
            with self.assertRaises(WgEnvironmentError) as show_wg_err:
                run_peer_show(ctx_cfg, "bob")
            self.assertEqual(show_wg_err.exception.exit_code, ExitCode.ENV_ERROR)

            dry_unstored = run_peer_show(ctx_dry, "bob")
            self.assertIn(f"PublicKey = {DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER}", dry_unstored)
            self.assertIn(f"PrivateKey = {NOT_STORED_SECRET_VALUE}", dry_unstored)

            # 3. peer qr unregistered/unmanaged/orphan & unstored-key -> ConflictError Exit 4.
            with self.assertRaises(ConflictError) as qr_unknown:
                run_peer_qr(ctx_cfg, PeerQrOptions(name="unknown"))
            self.assertEqual(qr_unknown.exception.exit_code, ExitCode.CONFLICT_ERROR)

            (ctx_cfg.clients_dir / "ghost.conf").write_text(
                f"[Interface]\nPrivateKey = {PEER2_PRIV}\n",
                encoding="utf-8",
            )
            os.chmod(ctx_cfg.clients_dir / "ghost.conf", 0o600)
            with self.assertRaises(ConflictError) as qr_orphan:
                run_peer_qr(ctx_cfg, PeerQrOptions(name="ghost"))
            self.assertEqual(qr_orphan.exception.exit_code, ExitCode.CONFLICT_ERROR)

            with self.assertRaises(ConflictError) as qr_unstored:
                run_peer_qr(ctx_cfg, PeerQrOptions(name="bob"))
            self.assertEqual(qr_unstored.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # 4. peer qr system-mode --dry-run --auto-install-deps: zero apt-get, empty stderr.
            sys_out, sys_err = io.StringIO(), io.StringIO()
            ctx_sys_dry = ExecutionContext.create(
                dry_run=True,
                system=sys_nowg,
                stdout=sys_out,
                stderr=sys_err,
            )
            _write_sample_server(
                ctx_sys_dry,
                endpoint="203.0.113.10",
                ipv6_subnet=None,
                peers=[PeerConfig(public_key=PEER1_PUB, name="alice", managed=True, allowed_ips=["10.8.0.2/32"])],
            )
            (ctx_sys_dry.clients_dir / "alice.conf").write_text(
                f"[Interface]\nPrivateKey = {PEER1_PRIV}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {SERVER_PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n",
                encoding="utf-8",
            )
            os.chmod(ctx_sys_dry.clients_dir / "alice.conf", 0o600)
            qr_sys_dry = run_peer_qr(ctx_sys_dry, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertTrue(qr_sys_dry.dry_run)
            self.assertEqual(sys_err.getvalue(), "")
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_nowg.calls))
            self.assertIn("[DRY-RUN: requires qrencode]", sys_out.getvalue())

            # 5. peer list ignores symlink and non-regular .conf entries in clients/ safely.
            os.symlink(ctx_cfg.clients_dir / "alice.conf", ctx_cfg.clients_dir / "bob.conf")
            (ctx_cfg.clients_dir / "dir.conf").mkdir()
            list_out, list_err = io.StringIO(), io.StringIO()
            ctx_list = ExecutionContext.create(
                config_dir=root / "cfg",
                system=sys_nowg,
                stdout=list_out,
                stderr=list_err,
            )
            list_res = run_peer_list(ctx_list)
            bob_row = next(r for r in list_res.rows if r.name == "bob")
            self.assertFalse(bob_row.key_stored)
            self.assertIn("Ignored unsafe non-regular client config entry/entries", list_err.getvalue())
            self.assertIn("bob.conf", list_err.getvalue())
            self.assertIn("dir.conf", list_err.getvalue())


class TestM17ServiceRhelFirewalldAndSelinux(unittest.TestCase):
    def test_m17_firewalld_preflight_plan_and_os_family_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) output_only preflight explicitly sets has_firewalld=False even if host has firewalld.
            runner_oo = make_standard_runner(has_firewalld=True, firewalld_active=True)
            sys_oo = make_system_adapter(
                root / "oo", runner_oo, is_root=False, os_id="rocky", os_version="9.4"
            )
            ctx_oo = ExecutionContext.create(
                config_dir=root / "oo-out",
                system=sys_oo,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            pre_oo = preflight_init(ctx_oo, InitOptions(endpoint="203.0.113.10"))
            self.assertFalse(pre_oo.has_firewalld)

            # 2) Rocky 9 inactive firewalld + ufw/nft/iptables available -> enable_firewall prioritizes FIREWALLD.
            runner_rocky = make_standard_runner(
                has_firewalld=True,
                firewalld_active=False,
                has_ufw=True,
                has_nft=True,
                has_iptables=True,
            )
            sys_rocky = make_system_adapter(
                root / "rocky", runner_rocky, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_rocky = ExecutionContext.create(
                system=sys_rocky,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            opts_fw = InitOptions(endpoint="203.0.113.10", enable_firewall=True)
            pre_rocky = preflight_init(ctx_rocky, opts_fw)
            self.assertTrue(pre_rocky.has_firewalld)
            self.assertEqual(pre_rocky.firewall_backend, FirewallBackend.NONE)
            plan_rocky = build_init_plan(ctx_rocky, opts_fw, pre_rocky)
            assert plan_rocky.firewall_plan is not None
            self.assertEqual(plan_rocky.firewall_plan.target_backend, FirewallBackend.FIREWALLD)
            self.assertEqual(plan_rocky.firewall_plan.os_family, "rhel")
            self.assertTrue(
                any(cmd.startswith("firewall-offline-cmd ") for cmd in plan_rocky.firewall_plan.commands_preview)
            )
            self.assertEqual(
                plan_rocky.firewall_plan.commands_preview[-1],
                "systemctl enable --now firewalld",
            )

            # 3) Debian 12 with same available tools prioritizes UFW over firewalld.
            sys_deb = make_system_adapter(
                root / "deb", runner_rocky, is_root=True, os_id="debian", os_version="12"
            )
            ctx_deb = ExecutionContext.create(
                system=sys_deb,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
            )
            pre_deb = preflight_init(ctx_deb, opts_fw)
            plan_deb = build_init_plan(ctx_deb, opts_fw, pre_deb)
            assert plan_deb.firewall_plan is not None
            self.assertEqual(plan_deb.firewall_plan.target_backend, FirewallBackend.UFW)
            self.assertEqual(plan_deb.firewall_plan.os_family, "debian")

            # 4) Manual PreflightResult without _firewall_state propagates has_firewalld, os_family, and paths.
            manual_pre = PreflightResult(
                is_root=True,
                os_id="rocky",
                os_version="9.4",
                os_supported=True,
                tun_available=True,
                wg_installed=True,
                wg_quick_installed=True,
                external_nic="eth0",
                public_ip="203.0.113.10",
                firewall_backend=FirewallBackend.NONE,
                has_firewalld=True,
                has_ufw=True,
                has_nft=False,
                has_iptables=True,
                ssh_detection=SSHDetectionResult(ports=[22]),
            )
            manual_plan = build_init_plan(ctx_rocky, opts_fw, manual_pre)
            assert manual_plan.firewall_plan is not None
            self.assertEqual(manual_plan.firewall_plan.target_backend, FirewallBackend.FIREWALLD)
            self.assertEqual(manual_plan.firewall_plan.os_family, "rhel")

            manual_nft_pre = PreflightResult(
                is_root=True,
                os_id="rhel",
                os_version="9.4",
                os_supported=True,
                tun_available=True,
                wg_installed=True,
                wg_quick_installed=True,
                external_nic="eth0",
                public_ip="203.0.113.10",
                firewall_backend=FirewallBackend.NONE,
                has_nft=True,
                has_firewalld=False,
                ssh_detection=SSHDetectionResult(ports=[22]),
            )
            manual_nft_plan = build_init_plan(
                ctx_rocky, InitOptions(endpoint="203.0.113.10", enable_firewall=True), manual_nft_pre
            )
            assert manual_nft_plan.firewall_plan is not None
            self.assertEqual(manual_nft_plan.firewall_plan.target_backend, FirewallBackend.NFTABLES)
            self.assertEqual(manual_nft_plan.firewall_plan.os_family, "rhel")
            self.assertTrue(
                any(
                    str(ctx_rocky.system.paths.nftables_sysconfig_conf) in cmd
                    for cmd in manual_nft_plan.firewall_plan.commands_preview
                )
            )

            manual_active_fwd_pre = PreflightResult(
                is_root=True,
                os_id="rocky",
                os_version="9.4",
                os_supported=True,
                tun_available=True,
                wg_installed=True,
                wg_quick_installed=True,
                external_nic="eth0",
                public_ip="203.0.113.10",
                firewall_backend=FirewallBackend.FIREWALLD,
                has_firewalld=True,
                has_nft=True,
                ssh_detection=SSHDetectionResult(ports=[22]),
            )
            manual_active_fwd_plan = build_init_plan(
                ctx_rocky, InitOptions(endpoint="203.0.113.10"), manual_active_fwd_pre
            )
            assert manual_active_fwd_plan.firewall_plan is not None
            self.assertEqual(
                manual_active_fwd_plan.firewall_plan.target_backend, FirewallBackend.FIREWALLD
            )
            self.assertFalse(manual_active_fwd_plan.firewall_plan.enabling_from_inactive)
            self.assertEqual(manual_active_fwd_plan.firewall_plan.os_family, "rhel")

            # 5) None of ufw/firewalld/nft/iptables installed -> live Exit 3 message + dry-run requirement.
            runner_nofw = make_standard_runner(
                has_ufw=False,
                has_firewalld=False,
                has_nft=False,
                has_iptables=False,
                has_ip6tables=False,
            )
            sys_nofw = make_system_adapter(
                root / "nofw", runner_nofw, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_nofw_live = ExecutionContext.create(
                system=sys_nofw, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            with self.assertRaises(WgEnvironmentError) as nofw_err:
                preflight_init(ctx_nofw_live, opts_fw)
            self.assertEqual(nofw_err.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertEqual(
                str(nofw_err.exception),
                "Cannot enable firewall: none of 'ufw', 'firewalld', 'nft', or 'iptables' is installed.",
            )

            ctx_nofw_dry = ExecutionContext.create(
                dry_run=True, system=sys_nofw, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            pre_nofw_dry = preflight_init(ctx_nofw_dry, opts_fw)
            plan_nofw_dry = build_init_plan(ctx_nofw_dry, opts_fw, pre_nofw_dry)
            self.assertIn(
                "firewall backend (ufw, firewalld, nftables, or iptables)",
                plan_nofw_dry.execution_plan.dry_run_requirements,
            )
            assert plan_nofw_dry.firewall_plan is not None
            self.assertEqual(plan_nofw_dry.firewall_plan.os_family, "rhel")

    def test_m17_dnf_plan_commands_and_dry_run_supported_os_label(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner_miss = make_standard_runner(wg_installed=False, qrencode_installed=False)

            # 1) Rocky 9 init & peer add install_deps PlanSteps use dnf install -y -q.
            sys_rocky = make_system_adapter(
                root / "rocky", runner_miss, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_rocky = ExecutionContext.create(
                system=sys_rocky, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            init_opts = InitOptions(endpoint="203.0.113.10", auto_install_deps=True)
            pre_init_r = preflight_init(ctx_rocky, init_opts)
            plan_init_r = build_init_plan(ctx_rocky, init_opts, pre_init_r)
            step_init_r = next(s for s in plan_init_r.execution_plan.steps if s.step_id == "install_deps")
            self.assertEqual(step_init_r.commands, ["dnf install -y -q wireguard-tools"])

            write_sample_server(ctx_rocky, with_peer=False)
            pa_opts = PeerAddOptions(name="alice", qr=True, auto_install_deps=True)
            pre_pa_r = preflight_peer_add(ctx_rocky, pa_opts)
            self.assertEqual((pre_pa_r.env.os_id, pre_pa_r.env.os_version, pre_pa_r.env.os_supported), ("rocky", "9.4", True))
            plan_pa_r = build_peer_add_plan(ctx_rocky, pa_opts, pre_pa_r)
            step_pa_r = next(s for s in plan_pa_r.execution_plan.steps if s.step_id == "install_deps")
            self.assertEqual(step_pa_r.commands, ["dnf install -y -q wireguard-tools qrencode"])

            # 2) Ubuntu 24.04 preserves apt-get update -qq + apt-get install -y -qq.
            sys_ubu = make_system_adapter(
                root / "ubu", runner_miss, is_root=True, os_id="ubuntu", os_version="24.04"
            )
            ctx_ubu = ExecutionContext.create(
                system=sys_ubu, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            pre_init_u = preflight_init(ctx_ubu, init_opts)
            plan_init_u = build_init_plan(ctx_ubu, init_opts, pre_init_u)
            step_init_u = next(s for s in plan_init_u.execution_plan.steps if s.step_id == "install_deps")
            self.assertEqual(
                step_init_u.commands,
                ["apt-get update -qq", "apt-get install -y -qq wireguard-tools"],
            )

            write_sample_server(ctx_ubu, with_peer=False)
            pre_pa_u = preflight_peer_add(ctx_ubu, pa_opts)
            self.assertEqual((pre_pa_u.env.os_id, pre_pa_u.env.os_version, pre_pa_u.env.os_supported), ("ubuntu", "24.04", True))
            plan_pa_u = build_peer_add_plan(ctx_ubu, pa_opts, pre_pa_u)
            step_pa_u = next(s for s in plan_pa_u.execution_plan.steps if s.step_id == "install_deps")
            self.assertEqual(
                step_pa_u.commands,
                ["apt-get update -qq", "apt-get install -y -qq wireguard-tools qrencode"],
            )

            # 3) Unsupported OS dry-run requirement displays full v0.2.0 supported OS label.
            sys_el8 = make_system_adapter(
                root / "el8", runner_miss, is_root=False, os_id="centos", os_version="8"
            )
            ctx_el8 = ExecutionContext.create(
                dry_run=True, system=sys_el8, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            pre_el8 = preflight_init(ctx_el8, InitOptions(endpoint="203.0.113.10"))
            plan_el8 = build_init_plan(ctx_el8, InitOptions(endpoint="203.0.113.10"), pre_el8)
            self.assertIn(
                "supported OS (Ubuntu 22.04/24.04, Debian 12, "
                "RHEL/Rocky/AlmaLinux/Oracle Linux/CentOS Stream 9/10, Fedora 40+)",
                plan_el8.execution_plan.dry_run_requirements,
            )

    def test_m17_selinux_restorecon_wiring_and_mode_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) Live init + peer add + peer remove under SELinux Enforcing.
            live1_fwd_dir = SystemPaths.under_root(root / "live1").firewalld_dir
            runner1 = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                firewalld_dir=live1_fwd_dir,
                selinux_mode="Enforcing",
                has_restorecon=True,
                iface_up=True,
            )
            sys1 = make_system_adapter(
                root / "live1", runner1, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx1 = ExecutionContext.create(
                system=sys1, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            init_res = run_init(ctx1, InitOptions(endpoint="203.0.113.10"))
            self.assertTrue(init_res.verified)
            rc_calls1 = [c.args for c in runner1.calls if c.args and c.args[0] == "restorecon"]
            self.assertIn(
                ("restorecon", str(ctx1.config_dir), str(ctx1.config_path), str(ctx1.clients_dir)),
                rc_calls1,
            )
            self.assertIn(("restorecon", str(sys1.paths.sysctl_conf_path)), rc_calls1)
            self.assertIn(("restorecon", "-R", str(sys1.paths.firewalld_dir)), rc_calls1)

            # peer add with stored client config relabels BEFORE wg syncconf, never external --output.
            runner1.calls.clear()
            ext_dir = ensure_secure_dir(root / "ext-out", mode=0o700)
            ext_path = ext_dir / "alice-ext.conf"
            run_peer_add(ctx1, PeerAddOptions(name="alice", output_path=ext_path))
            args1 = [c.args for c in runner1.calls]
            pa_rc_idx = args1.index(
                (
                    "restorecon",
                    str(ctx1.config_dir),
                    str(ctx1.config_path),
                    str(ctx1.clients_dir),
                    str(ctx1.client_config_path("alice")),
                )
            )
            sync_idx = next(i for i, a in enumerate(args1) if a[:2] == ("wg", "syncconf"))
            self.assertLess(pa_rc_idx, sync_idx)
            self.assertFalse(any(str(ext_path) in a for a in args1 if a and a[0] == "restorecon"))

            # peer add with store_client_key=False omits non-existent clients/bob.conf.
            runner1.calls.clear()
            run_peer_add(
                ctx1,
                PeerAddOptions(name="bob", store_client_key=False, print_stdout=True),
            )
            bob_rc = [c.args for c in runner1.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(bob_rc, [("restorecon", str(ctx1.config_dir), str(ctx1.config_path))])

            # peer remove unlinks alice.conf and NEVER passes unlinked file to restorecon.
            runner1.calls.clear()
            run_peer_remove(ctx1, PeerRemoveOptions(name="alice", yes=True))
            rm_rc = [c.args for c in runner1.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(rm_rc, [("restorecon", str(ctx1.config_dir), str(ctx1.config_path))])
            self.assertFalse(ctx1.client_config_path("alice").exists())

            # 2) init --force archive restorecon + rollback relabeling on existing pre-run files & symlinks skipped.
            runner_rb = make_standard_runner(
                has_firewalld=False,
                selinux_mode="Enforcing",
                has_restorecon=True,
                iface_up=True,
            )
            sys_rb = make_system_adapter(
                root / "rb", runner_rb, is_root=True, os_id="rocky", os_version="9.4"
            )
            sys_rb.paths.sysctl_conf_path.parent.mkdir(parents=True, exist_ok=True)
            sys_rb.paths.sysctl_conf_path.write_text("net.ipv4.ip_forward = 1\n", encoding="utf-8")
            ctx_rb = ExecutionContext.create(
                system=sys_rb, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            write_sample_server(ctx_rb, with_peer=True, peer_name="alice")
            runner_rb.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "boom"),
            )
            with self.assertRaises(WgRollbackSucceededError):
                run_init(ctx_rb, InitOptions(endpoint="203.0.113.10", force=True))
            rb_rc = [c.args for c in runner_rb.calls if c.args and c.args[0] == "restorecon"]
            archives = list(ctx_rb.backups_dir.glob("wg0-*"))
            self.assertEqual(len(archives), 1)
            self.assertIn(("restorecon", "-R", str(ctx_rb.backups_dir), str(archives[0])), rb_rc)
            self.assertIn(
                (
                    "restorecon",
                    str(ctx_rb.config_dir),
                    str(ctx_rb.config_path),
                    str(ctx_rb.clients_dir),
                    str(ctx_rb.client_config_path("alice")),
                ),
                rb_rc,
            )
            self.assertIn(("restorecon", str(sys_rb.paths.sysctl_conf_path)), rb_rc)

            # Symlink & missing targets passed to _restore_wireguard_selinux_context are safely skipped.
            sym_path = root / "rb-symlink.conf"
            os.symlink(ctx_rb.client_config_path("alice"), sym_path)
            runner_rb.calls.clear()
            _restore_wireguard_selinux_context(
                ctx_rb,
                include_config_dir=True,
                include_config_file=True,
                include_clients_dir=True,
                extra_files=[ctx_rb.client_config_path("alice"), sym_path, root / "missing.conf"],
            )
            helper_rc = [c.args for c in runner_rb.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(
                helper_rc,
                [
                    (
                        "restorecon",
                        str(ctx_rb.config_dir),
                        str(ctx_rb.config_path),
                        str(ctx_rb.clients_dir),
                        str(ctx_rb.client_config_path("alice")),
                    )
                ],
            )

            # 3) Fresh init rollback (config_dir & sysctl_conf did NOT exist before): never calls restorecon during undo!
            runner_fresh = make_standard_runner(
                has_firewalld=False,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            runner_fresh.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "boom"),
            )
            sys_fresh = make_system_adapter(
                root / "fresh", runner_fresh, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_fresh = ExecutionContext.create(
                system=sys_fresh, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            with self.assertRaises(WgRollbackSucceededError):
                run_init(ctx_fresh, InitOptions(endpoint="203.0.113.10"))
            # Forward wrote config + sysctl (2 restorecon calls); undo deleted them so 0 extra restorecon calls.
            fresh_rc = [c.args for c in runner_fresh.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(len(fresh_rc), 2)
            self.assertFalse(ctx_fresh.config_dir.exists())
            self.assertFalse(sys_fresh.paths.sysctl_conf_path.exists())

            # 4) peer add rollback restores orphan or unlinks new client file safely without relabeling unlinked file.
            runner_pa_rb = make_standard_runner(
                selinux_mode="Enforcing",
                has_restorecon=True,
                iface_up=True,
            )
            sys_pa_rb = make_system_adapter(
                root / "pa-rb", runner_pa_rb, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_pa_rb = ExecutionContext.create(
                system=sys_pa_rb, stdout=io.StringIO(), stderr=io.StringIO(), non_interactive=True
            )
            write_sample_server(ctx_pa_rb, with_peer=False)
            runner_pa_rb.set_response(
                ["qrencode", "-t", "ASCII"],
                CommandResult(("qrencode", "-t", "ASCII"), 1, "", "qr fail"),
            )
            with self.assertRaises(WgRollbackSucceededError):
                run_peer_add(
                    ctx_pa_rb,
                    PeerAddOptions(name="carol", qr=True, qr_format=QrFormat.ASCII),
                )
            pa_rb_rc = [c.args for c in runner_pa_rb.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(len(pa_rb_rc), 2)
            self.assertIn(str(ctx_pa_rb.client_config_path("carol")), pa_rb_rc[0])
            self.assertNotIn(str(ctx_pa_rb.client_config_path("carol")), pa_rb_rc[1])

            # 5) peer remove rollback restores alice.conf and relabels it.
            write_sample_server(ctx_pa_rb, with_peer=True, peer_name="alice")
            runner_pa_rb.calls.clear()
            # Trigger failure on the forward wg syncconf, then succeed on rollback wg syncconf.
            with mock.patch("wg_setup.service._sync_live_interface", side_effect=[ExecutionError("sync boom"), None]):
                with self.assertRaises(WgRollbackSucceededError):
                    run_peer_remove(ctx_pa_rb, PeerRemoveOptions(name="alice", yes=True))
            rm_rb_rc = [c.args for c in runner_pa_rb.calls if c.args and c.args[0] == "restorecon"]
            self.assertEqual(
                rm_rb_rc,
                [
                    ("restorecon", str(ctx_pa_rb.config_dir), str(ctx_pa_rb.config_path)),
                    (
                        "restorecon",
                        str(ctx_pa_rb.config_dir),
                        str(ctx_pa_rb.config_path),
                        str(ctx_pa_rb.clients_dir),
                        str(ctx_pa_rb.client_config_path("alice")),
                    ),
                ],
            )

            # 6) Mode guards: --dry-run, --output-only, and non-system --config-dir NEVER invoke restorecon or getenforce.
            for label, kwargs in (
                ("dry_run", {"dry_run": True}),
                ("output_only", {"output_only": True}),
                ("non_system", {"config_dir": root / "custom-isolated"}),
            ):
                runner_g = make_standard_runner(
                    has_firewalld=True,
                    firewalld_active=True,
                    selinux_mode="Enforcing",
                    has_restorecon=True,
                )
                sys_g = make_system_adapter(
                    root / f"guard-{label}",
                    runner_g,
                    is_root=(label != "non_system"),
                    os_id="rocky",
                    os_version="9.4",
                )
                ctx_g = ExecutionContext.create(
                    system=sys_g,
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                    non_interactive=True,
                    **kwargs,
                )
                run_init(ctx_g, InitOptions(endpoint="203.0.113.10"))
                if label == "dry_run":
                    write_sample_server(ctx_g, with_peer=True, peer_name="alice")
                    run_peer_add(ctx_g, PeerAddOptions(name="bob"))
                else:
                    run_peer_add(ctx_g, PeerAddOptions(name="alice"))
                run_peer_remove(ctx_g, PeerRemoveOptions(name="alice", yes=True))
                forbidden = [
                    c.args for c in runner_g.calls if c.args and c.args[0] in ("restorecon", "getenforce")
                ]
                self.assertEqual(forbidden, [], f"Unexpected SELinux call in {label}: {forbidden}")

    def test_m17_firewalld_and_rhel_nftables_undostack_rollbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # (1) Rocky 9 NONE -> FIREWALLD fails mid-apply at Step 5 (systemctl enable --now firewalld rc=1).
            root1 = root / "rocky-fwd-inactive"
            fwd_dir1 = SystemPaths.under_root(root1).firewalld_dir
            ensure_secure_dir(fwd_dir1, mode=0o750)
            ensure_secure_dir(fwd_dir1 / "zones", mode=0o750)
            public_xml1 = fwd_dir1 / "zones" / "public.xml"
            public_xml1.write_text("<zone><short>Public</short></zone>\n", encoding="utf-8")
            os.chmod(public_xml1, 0o644)

            runner1 = make_standard_runner(
                has_firewalld=True,
                firewalld_active=False,
                firewalld_dir=fwd_dir1,
                has_nft=True,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            xml_existed_during_disable: list[tuple[bool, bool]] = []

            def _on_disable_fwd(args: tuple[str, ...], **_kw: object) -> CommandResult:
                xml_existed_during_disable.append(
                    (
                        (fwd_dir1 / "zones" / "wg-setup-wg0.xml").exists(),
                        (fwd_dir1 / "policies" / "wg-fwd-wg0.xml").exists(),
                    )
                )
                return CommandResult(args, 0, "", "")

            runner1.set_response(["systemctl", "disable", "--now", "firewalld"], _on_disable_fwd)
            runner1.set_response(
                ["systemctl", "enable", "--now", "firewalld"],
                CommandResult(("systemctl", "enable", "--now", "firewalld"), 1, "", "firewalld enable failed"),
            )
            sys1 = make_system_adapter(root1, runner1, is_root=True, os_id="rocky", os_version="9.4")
            stderr1 = io.StringIO()
            ctx1 = ExecutionContext.create(
                system=sys1, stdout=io.StringIO(), stderr=stderr1, non_interactive=True, env={}
            )
            with self.assertRaises(WgRollbackSucceededError) as rb1:
                run_init(ctx1, InitOptions(endpoint="203.0.113.10", enable_firewall=True))
            self.assertEqual(rb1.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(
                [cp.name for cp in rb1.exception.checkpoints],
                ["firewall", "sysctl", "restore_files"],
            )
            self.assertTrue(all(cp.status == UndoStatus.ROLLED_BACK for cp in rb1.exception.checkpoints))
            self.assertEqual(xml_existed_during_disable, [(True, True)])
            self.assertFalse((fwd_dir1 / "zones" / "wg-setup-wg0.xml").exists())
            self.assertFalse((fwd_dir1 / "policies" / "wg-fwd-wg0.xml").exists())
            self.assertEqual(
                public_xml1.read_text(encoding="utf-8"),
                "<zone><short>Public</short></zone>\n",
            )
            calls1 = [c.args for c in runner1.calls]
            idx_disable_fwd1 = calls1.index(("systemctl", "disable", "--now", "firewalld"))
            idx_restorecon_pub1 = calls1.index(("restorecon", str(public_xml1)))
            idx_sysctl_sys1 = calls1.index(("sysctl", "--system"))
            self.assertLess(idx_disable_fwd1, idx_restorecon_pub1)
            self.assertLess(idx_restorecon_pub1, idx_sysctl_sys1)
            self.assertFalse(sys1.paths.sysctl_conf_path.exists())
            self.assertFalse(ctx1.config_dir.exists())

            # (2a) Active FIREWALLD init --force (was_up=True, was_enabled=True) failing at verify -> Exit 5.
            root2a = root / "rocky-fwd-active-ok"
            fwd_dir2a = SystemPaths.under_root(root2a).firewalld_dir
            ensure_secure_dir(fwd_dir2a, mode=0o750)
            ensure_secure_dir(fwd_dir2a / "zones", mode=0o750)
            public_xml2a = fwd_dir2a / "zones" / "public.xml"
            public_xml2a.write_text("<zone><short>Public</short></zone>\n", encoding="utf-8")
            os.chmod(public_xml2a, 0o644)

            runner2a = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                firewalld_dir=fwd_dir2a,
                has_nft=True,
                iface_up=True,
                svc_enabled=True,
            )
            runner2a.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),
                    CommandResult(("wg", "show", "wg0"), 1, "", "verify down"),
                ],
            )
            sys2a = make_system_adapter(root2a, runner2a, is_root=True, os_id="rocky", os_version="9.4")
            stderr2a = io.StringIO()
            ctx2a = ExecutionContext.create(
                system=sys2a, stdout=io.StringIO(), stderr=stderr2a, non_interactive=True, env={}
            )
            write_sample_server(ctx2a, with_peer=True, peer_name="alice")
            old_wg_conf2a = read_secure_file(ctx2a.config_path)
            old_alice_conf2a = read_secure_file(ctx2a.client_config_path("alice"))

            with self.assertRaises(WgRollbackSucceededError) as rb2a:
                run_init(ctx2a, InitOptions(endpoint="203.0.113.10", force=True, subnet="10.12.0.0/24"))
            self.assertEqual(rb2a.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(
                [cp.name for cp in rb2a.exception.checkpoints],
                [
                    "service_start",
                    "firewall",
                    "sysctl",
                    "restore_files",
                    "restore_service_state",
                    "archive_config",
                ],
            )
            self.assertEqual(
                [cp.status for cp in rb2a.exception.checkpoints],
                [
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.NOT_TOUCHED,
                ],
            )
            self.assertIn("[NOT TOUCHED] Archived existing configuration retained at", stderr2a.getvalue())
            archives2a = list(ctx2a.backups_dir.iterdir())
            self.assertEqual(len(archives2a), 1)
            self.assertTrue((archives2a[0] / "wg0.conf").exists())
            self.assertTrue((archives2a[0] / "clients" / "alice.conf").exists())
            self.assertEqual(read_secure_file(ctx2a.config_path), old_wg_conf2a)
            self.assertEqual(read_secure_file(ctx2a.client_config_path("alice")), old_alice_conf2a)
            self.assertFalse((fwd_dir2a / "zones" / "wg-setup-wg0.xml").exists())
            self.assertFalse((fwd_dir2a / "policies" / "wg-fwd-wg0.xml").exists())
            calls2a = [c.args for c in runner2a.calls]
            self.assertEqual(calls2a.count(("firewall-cmd", "--reload")), 2)
            self.assertEqual(calls2a.count(("systemctl", "enable", "--now", "wg-quick@wg0")), 2)
            self.assertEqual(calls2a.count(("systemctl", "disable", "--now", "wg-quick@wg0")), 2)

            # (2b) Active FIREWALLD init --force where rollback firewall-cmd --reload fails -> Exit 6.
            root2b = root / "rocky-fwd-active-fail"
            fwd_dir2b = SystemPaths.under_root(root2b).firewalld_dir
            ensure_secure_dir(fwd_dir2b, mode=0o750)
            ensure_secure_dir(fwd_dir2b / "zones", mode=0o750)
            public_xml2b = fwd_dir2b / "zones" / "public.xml"
            public_xml2b.write_text("<zone><short>Public</short></zone>\n", encoding="utf-8")
            os.chmod(public_xml2b, 0o644)

            runner2b = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                firewalld_dir=fwd_dir2b,
                has_nft=True,
                iface_up=True,
                svc_enabled=True,
            )
            runner2b.queue_responses(
                ["wg", "show", "wg0"],
                [
                    CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),
                    CommandResult(("wg", "show", "wg0"), 1, "", "verify down"),
                ],
            )
            runner2b.queue_responses(
                ["firewall-cmd", "--reload"],
                [
                    CommandResult(("firewall-cmd", "--reload"), 0, "success\n", ""),
                    CommandResult(("firewall-cmd", "--reload"), 1, "", "reload failed"),
                ],
            )
            sys2b = make_system_adapter(root2b, runner2b, is_root=True, os_id="rocky", os_version="9.4")
            stderr2b = io.StringIO()
            ctx2b = ExecutionContext.create(
                system=sys2b, stdout=io.StringIO(), stderr=stderr2b, non_interactive=True, env={}
            )
            write_sample_server(ctx2b, with_peer=True, peer_name="alice")
            old_wg_conf2b = read_secure_file(ctx2b.config_path)
            old_alice_conf2b = read_secure_file(ctx2b.client_config_path("alice"))

            with self.assertRaises(WgRollbackFailedError) as rb2b:
                run_init(ctx2b, InitOptions(endpoint="203.0.113.10", force=True, subnet="10.12.0.0/24"))
            self.assertEqual(rb2b.exception.exit_code, ExitCode.ROLLBACK_FAILED)
            self.assertIsNotNone(rb2b.exception.snapshot_dir)
            self.assertIsNotNone(rb2b.exception.archive_dir)
            assert rb2b.exception.snapshot_dir is not None
            assert rb2b.exception.archive_dir is not None
            self.assertTrue(rb2b.exception.snapshot_dir.exists())
            self.assertTrue(rb2b.exception.archive_dir.exists())
            self.assertEqual(
                [cp.name for cp in rb2b.exception.checkpoints],
                [
                    "service_start",
                    "firewall",
                    "sysctl",
                    "restore_files",
                    "restore_service_state",
                    "archive_config",
                ],
            )
            self.assertEqual(
                [cp.status for cp in rb2b.exception.checkpoints],
                [
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLBACK_FAILED,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.ROLLED_BACK,
                    UndoStatus.NOT_TOUCHED,
                ],
            )
            self.assertIn("[ROLLBACK FAILED]", stderr2b.getvalue())
            self.assertEqual(read_secure_file(ctx2b.config_path), old_wg_conf2b)
            self.assertEqual(read_secure_file(ctx2b.client_config_path("alice")), old_alice_conf2b)
            self.assertFalse(sys2b.paths.sysctl_conf_path.exists())
            self.assertEqual(
                [c.args for c in runner2b.calls].count(("systemctl", "enable", "--now", "wg-quick@wg0")),
                2,
            )

            # (3) RHEL 9 NONE -> NFTABLES failing at verify -> Exit 5, sysconfig nftables unlinked.
            root3 = root / "rhel-nftables-rb"
            runner3 = make_standard_runner(
                has_firewalld=False,
                has_nft=True,
                nft_active=False,
                has_iptables=False,
                has_ip6tables=False,
                iface_up=False,
            )
            sys3 = make_system_adapter(root3, runner3, is_root=True, os_id="rhel", os_version="9.4")
            runner3.set_response(
                ["wg", "show", "wg0"],
                CommandResult(("wg", "show", "wg0"), 1, "", "verify down"),
            )
            nft_conf_existed_before_disable: list[bool] = []

            def _on_disable_nft(args: tuple[str, ...], **_kw: object) -> CommandResult:
                nft_conf_existed_before_disable.append(sys3.paths.nftables_sysconfig_conf.exists())
                return CommandResult(args, 0, "", "")

            runner3.set_response(["systemctl", "disable", "--now", "nftables"], _on_disable_nft)
            stderr3 = io.StringIO()
            ctx3 = ExecutionContext.create(
                system=sys3, stdout=io.StringIO(), stderr=stderr3, non_interactive=True, env={}
            )
            with self.assertRaises(WgRollbackSucceededError) as rb3:
                run_init(ctx3, InitOptions(endpoint="203.0.113.10", enable_firewall=True))
            self.assertEqual(rb3.exception.exit_code, ExitCode.ROLLBACK_OK)
            self.assertEqual(
                [cp.name for cp in rb3.exception.checkpoints],
                ["service_start", "firewall", "sysctl", "restore_files"],
            )
            self.assertTrue(all(cp.status == UndoStatus.ROLLED_BACK for cp in rb3.exception.checkpoints))
            self.assertEqual(nft_conf_existed_before_disable, [True])
            self.assertFalse(sys3.paths.nftables_sysconfig_conf.exists())
            self.assertFalse(sys3.paths.nftables_conf.exists())
            self.assertFalse(sys3.paths.sysctl_conf_path.exists())
            self.assertFalse(ctx3.config_dir.exists())
            calls3 = [c.args for c in runner3.calls]
            idx_wg_disable3 = calls3.index(("systemctl", "disable", "--now", "wg-quick@wg0"))
            idx_nft_disable3 = calls3.index(("systemctl", "disable", "--now", "nftables"))
            idx_nft_restore3 = calls3.index(("nft", "-f", "-"))
            idx_sysctl_sys3 = calls3.index(("sysctl", "--system"))
            self.assertLess(idx_wg_disable3, idx_nft_disable3)
            self.assertLess(idx_nft_disable3, idx_nft_restore3)
            self.assertLess(idx_nft_restore3, idx_sysctl_sys3)

    def test_m17_dnf_execution_rollback_not_touched_and_rhel_peer_qr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # (1) Rocky 9 execute_init with auto_install_deps=True and sysctl failure.
            runner1 = make_standard_runner(
                wg_installed=False,
                has_firewalld=True,
                firewalld_active=True,
            )
            sys1 = make_system_adapter(
                root / "init-dnf", runner1, is_root=True, os_id="rocky", os_version="9.4"
            )
            runner1.set_response(
                ["sysctl", "-p", str(sys1.paths.sysctl_conf_path)],
                CommandResult(("sysctl",), 1, "", "sysctl fail"),
            )
            stdout1, stderr1 = io.StringIO(), io.StringIO()
            ctx1 = ExecutionContext.create(
                system=sys1, stdout=stdout1, stderr=stderr1, non_interactive=True, env={}
            )
            opts1 = InitOptions(endpoint="203.0.113.10", auto_install_deps=True)
            pre1 = preflight_init(ctx1, opts1)
            self.assertEqual(pre1.missing_packages, ["wireguard-tools"])
            self.assertFalse(any(c.args[0] == "dnf" for c in runner1.calls))
            plan1 = build_init_plan(ctx1, opts1, pre1)
            step1 = next(s for s in plan1.execution_plan.steps if s.step_id == "install_deps")
            self.assertEqual(step1.commands, ["dnf install -y -q wireguard-tools"])

            with self.assertRaises(WgRollbackSucceededError) as rb1:
                execute_init(ctx1, opts1, pre1, plan1)
            self.assertEqual(rb1.exception.exit_code, ExitCode.ROLLBACK_OK)

            dnf_calls1 = [c for c in runner1.calls if c.args and c.args[0] == "dnf"]
            self.assertEqual(len(dnf_calls1), 1)
            self.assertEqual(dnf_calls1[0].args, ("dnf", "install", "-y", "-q", "wireguard-tools"))
            self.assertEqual(dnf_calls1[0].env, {"LC_ALL": "C"})
            self.assertIsNone(dnf_calls1[0].input_text)
            self.assertIs(dnf_calls1[0].stream_to_stderr, stderr1)
            self.assertEqual(stdout1.getvalue(), "")
            self.assertEqual(runner1.which("wg"), "/usr/bin/wg")
            self.assertEqual(runner1.which("wg-quick"), "/usr/bin/wg-quick")
            self.assertIn("Installed: wireguard-tools", stderr1.getvalue())
            self.assertIn(
                "[NOT TOUCHED] Installed packages retained: wireguard-tools",
                stderr1.getvalue(),
            )
            self.assertEqual(
                [(cp.name, cp.status) for cp in rb1.exception.checkpoints],
                [
                    ("restore_files", UndoStatus.ROLLED_BACK),
                    ("install_deps", UndoStatus.NOT_TOUCHED),
                ],
            )

            # (2) Rocky 9 execute_peer_add with qr=True, auto_install_deps=True where qrencode fails.
            runner2 = make_standard_runner(
                wg_installed=False,
                qrencode_installed=False,
                iface_up=True,
            )
            runner2.set_response(
                ["qrencode", "-t", "ASCII"],
                CommandResult(("qrencode", "-t", "ASCII"), 1, "", "qrencode fail"),
            )
            sys2 = make_system_adapter(
                root / "pa-dnf", runner2, is_root=True, os_id="rocky", os_version="9.4"
            )
            stdout2, stderr2 = EncodedStringIO("ascii"), io.StringIO()
            ctx2 = ExecutionContext.create(
                system=sys2, stdout=stdout2, stderr=stderr2, non_interactive=True, env={}
            )
            write_sample_server(ctx2, with_peer=False)
            pa_opts = PeerAddOptions(
                name="alice",
                qr=True,
                qr_format=QrFormat.ASCII,
                auto_install_deps=True,
            )
            pre2 = preflight_peer_add(ctx2, pa_opts)
            self.assertEqual(pre2.env.missing_packages, ["wireguard-tools", "qrencode"])
            plan2 = build_peer_add_plan(ctx2, pa_opts, pre2)

            with self.assertRaises(WgRollbackSucceededError) as rb2:
                execute_peer_add(ctx2, pa_opts, pre2, plan2)
            self.assertEqual(rb2.exception.exit_code, ExitCode.ROLLBACK_OK)

            dnf_calls2 = [c for c in runner2.calls if c.args and c.args[0] == "dnf"]
            self.assertEqual(len(dnf_calls2), 1)
            self.assertEqual(
                dnf_calls2[0].args,
                ("dnf", "install", "-y", "-q", "wireguard-tools", "qrencode"),
            )
            self.assertEqual(dnf_calls2[0].env, {"LC_ALL": "C"})
            self.assertIsNone(dnf_calls2[0].input_text)
            self.assertIs(dnf_calls2[0].stream_to_stderr, stderr2)
            self.assertEqual(stdout2.getvalue(), "")
            self.assertIn("Installed: wireguard-tools qrencode", stderr2.getvalue())
            self.assertIn(
                "[NOT TOUCHED] Installed packages retained: wireguard-tools, qrencode",
                stderr2.getvalue(),
            )
            self.assertEqual(
                [(cp.name, cp.status) for cp in rb2.exception.checkpoints],
                [
                    ("restore_peer_add", UndoStatus.ROLLED_BACK),
                    ("install_deps", UndoStatus.NOT_TOUCHED),
                ],
            )
            self.assertEqual(load_server_config_file(ctx2.config_path).peers, [])
            self.assertFalse(ctx2.client_config_path("alice").exists())

            # (3) Rocky 9 run_peer_qr mode guards and system auto-install behavior.
            runner_qr_dry = make_standard_runner(qrencode_installed=False)
            sys_qr = make_system_adapter(
                root / "qr-rocky", runner_qr_dry, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_qr_seed = ExecutionContext.create(
                system=sys_qr, stdout=io.StringIO(), stderr=io.StringIO(), env={}
            )
            write_sample_server(ctx_qr_seed, with_peer=True, peer_name="alice")

            # (3a) --dry-run: Exit 0, zero dnf calls.
            dry_qr_out, dry_qr_err = EncodedStringIO("ascii"), io.StringIO()
            ctx_qr_dry = ExecutionContext.create(
                dry_run=True,
                system=sys_qr,
                stdout=dry_qr_out,
                stderr=dry_qr_err,
                env={},
            )
            qr_dry_res = run_peer_qr(ctx_qr_dry, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertTrue(qr_dry_res.dry_run)
            self.assertFalse(any(c.args[0] == "dnf" for c in runner_qr_dry.calls))
            self.assertIn("[DRY-RUN: requires qrencode]", dry_qr_out.getvalue())
            _assert_no_secrets(self, dry_qr_out.getvalue(), PEER1_PRIV, PEER1_PSK)

            # (3b) --output-only: Exit 3, zero dnf calls.
            ctx_qr_oo = ExecutionContext.create(
                output_only=True,
                system=sys_qr,
                stdout=EncodedStringIO("ascii"),
                stderr=io.StringIO(),
                env={},
            )
            with self.assertRaises(WgEnvironmentError) as qr_oo_err:
                run_peer_qr(ctx_qr_oo, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertEqual(qr_oo_err.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "dnf" for c in runner_qr_dry.calls))

            # (3c) Non-system --config-dir: Exit 3, zero dnf calls.
            custom_qr_dir = root / "qr-nonsys-cfg"
            ctx_qr_ns_seed = ExecutionContext.create(
                config_dir=custom_qr_dir,
                system=sys_qr,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                env={},
            )
            write_sample_server(ctx_qr_ns_seed, with_peer=True, peer_name="alice")
            ctx_qr_ns = ExecutionContext.create(
                config_dir=custom_qr_dir,
                system=sys_qr,
                stdout=EncodedStringIO("ascii"),
                stderr=io.StringIO(),
                env={},
            )
            with self.assertRaises(WgEnvironmentError) as qr_ns_err:
                run_peer_qr(ctx_qr_ns, PeerQrOptions(name="alice", auto_install_deps=True))
            self.assertEqual(qr_ns_err.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertFalse(any(c.args[0] == "dnf" for c in runner_qr_dry.calls))

            # (3d) System mode with auto_install_deps=True: dnf output on stderr, QR only on stdout.
            runner_qr_sys = make_standard_runner(qrencode_installed=False)
            sys_qr_sys = make_system_adapter(
                root / "qr-rocky-sys", runner_qr_sys, is_root=True, os_id="rocky", os_version="9.4"
            )
            qr_sys_out, qr_sys_err = EncodedStringIO("ascii"), io.StringIO()
            ctx_qr_sys = ExecutionContext.create(
                system=sys_qr_sys,
                stdout=qr_sys_out,
                stderr=qr_sys_err,
                env={},
            )
            write_sample_server(ctx_qr_sys, with_peer=True, peer_name="alice")
            qr_sys_res = run_peer_qr(
                ctx_qr_sys,
                PeerQrOptions(name="alice", auto_install_deps=True),
            )
            self.assertFalse(qr_sys_res.dry_run)
            self.assertEqual(qr_sys_out.getvalue(), "### QR-ASCII ###\n")
            self.assertEqual(qr_sys_res.qr_output, "### QR-ASCII ###\n")
            self.assertIn("Installed: qrencode", qr_sys_err.getvalue())
            self.assertIn(
                "[WARN] QR encodes client PrivateKey; clear terminal after scanning.",
                qr_sys_err.getvalue(),
            )
            qr_dnf_calls = [c for c in runner_qr_sys.calls if c.args and c.args[0] == "dnf"]
            self.assertEqual(len(qr_dnf_calls), 1)
            self.assertEqual(qr_dnf_calls[0].args, ("dnf", "install", "-y", "-q", "qrencode"))
            self.assertEqual(qr_dnf_calls[0].env, {"LC_ALL": "C"})
            self.assertIsNone(qr_dnf_calls[0].input_text)
            self.assertIs(qr_dnf_calls[0].stream_to_stderr, qr_sys_err)

            # (4) Rocky 9 vs Fedora 41 dnf install failure -> Exit 3, EPEL/CRB guidance contrast.
            runner_r_fail = make_standard_runner(wg_installed=False)
            runner_r_fail.set_response(
                ["dnf", "install", "-y", "-q", "wireguard-tools"],
                CommandResult(
                    ("dnf", "install", "-y", "-q", "wireguard-tools"),
                    1,
                    "",
                    "No match for argument: wireguard-tools\n",
                ),
            )
            sys_r_fail = make_system_adapter(
                root / "rocky-dnf-fail", runner_r_fail, is_root=True, os_id="rocky", os_version="9.4"
            )
            err_r_fail = io.StringIO()
            ctx_r_fail = ExecutionContext.create(
                system=sys_r_fail, stdout=io.StringIO(), stderr=err_r_fail, non_interactive=True, env={}
            )
            with self.assertRaises(WgEnvironmentError) as exc_r_fail:
                run_init(ctx_r_fail, InitOptions(endpoint="203.0.113.10", auto_install_deps=True))
            self.assertEqual(exc_r_fail.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertIn("EPEL", str(exc_r_fail.exception))
            self.assertIn("CRB", str(exc_r_fail.exception))
            self.assertIn("CRB and EPEL", err_r_fail.getvalue())
            self.assertIn(
                "dnf config-manager --set-enabled crb && dnf install -y epel-release",
                err_r_fail.getvalue(),
            )

            runner_f_fail = make_standard_runner(wg_installed=False)
            runner_f_fail.set_response(
                ["dnf", "install", "-y", "-q", "wireguard-tools"],
                CommandResult(
                    ("dnf", "install", "-y", "-q", "wireguard-tools"),
                    1,
                    "",
                    "Metadata download failed\n",
                ),
            )
            sys_f_fail = make_system_adapter(
                root / "fedora-dnf-fail", runner_f_fail, is_root=True, os_id="fedora", os_version="41"
            )
            err_f_fail = io.StringIO()
            ctx_f_fail = ExecutionContext.create(
                system=sys_f_fail, stdout=io.StringIO(), stderr=err_f_fail, non_interactive=True, env={}
            )
            with self.assertRaises(WgEnvironmentError) as exc_f_fail:
                run_init(ctx_f_fail, InitOptions(endpoint="203.0.113.10", auto_install_deps=True))
            self.assertEqual(exc_f_fail.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertNotIn("EPEL", str(exc_f_fail.exception))
            self.assertNotIn("CRB", str(exc_f_fail.exception))
            self.assertNotIn("EPEL", err_f_fail.getvalue())
            self.assertNotIn("CRB", err_f_fail.getvalue())


class TestM18AuditRemediation(unittest.TestCase):
    def test_m18_p06_01_dry_run_nat_fallback_and_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # (a) Rocky 9 dry-run with active firewalld, nft absent, iptables/ip6tables present:
            # fallback to iptables NAT succeeds with non-fatal warning and WITHOUT NAT dry-run requirement.
            runner_fb = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                has_nft=False,
                has_iptables=True,
                has_ip6tables=True,
            )
            sys_fb = make_system_adapter(
                root / "fb", runner_fb, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_fb = ExecutionContext.create(
                dry_run=True,
                system=sys_fb,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
                env={},
            )
            opts_fb = InitOptions(endpoint="203.0.113.10", enable_ipv6=True)
            pre_fb = preflight_init(ctx_fb, opts_fb)
            plan_fb = build_init_plan(ctx_fb, opts_fb, pre_fb)
            self.assertEqual(plan_fb.nat_tool, "iptables")
            assert plan_fb.firewall_plan is not None
            self.assertEqual(plan_fb.firewall_plan.target_backend, FirewallBackend.FIREWALLD)
            self.assertIn(
                "Target firewall is firewalld, but 'nft' was not found; "
                "falling back to 'iptables' NAT rules.",
                plan_fb.execution_plan.warnings,
            )
            self.assertNotIn(
                "NAT tool (iptables/ip6tables or nft)",
                plan_fb.execution_plan.dry_run_requirements,
            )

            # (b) When BOTH nft and iptables/ip6tables are absent under dry-run:
            # NAT requirement IS present and nat_tool falls back gracefully for preview.
            runner_none = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                has_nft=False,
                has_iptables=False,
                has_ip6tables=False,
            )
            sys_none = make_system_adapter(
                root / "none", runner_none, is_root=True, os_id="rocky", os_version="9.4"
            )
            ctx_none = ExecutionContext.create(
                dry_run=True,
                system=sys_none,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
                env={},
            )
            opts_none = InitOptions(endpoint="203.0.113.10")
            pre_none = preflight_init(ctx_none, opts_none)
            plan_none = build_init_plan(ctx_none, opts_none, pre_none)
            self.assertEqual(plan_none.nat_tool, "iptables")
            self.assertIn(
                "NAT tool (iptables/ip6tables or nft)",
                plan_none.execution_plan.dry_run_requirements,
            )
            self.assertIn(
                "No supported NAT tool ('iptables' or 'nft') was found on PATH.",
                plan_none.execution_plan.warnings,
            )

    def test_m18_conftest_strict_mock_fidelity(self) -> None:
        # 1. firewall-offline-cmd --permanent ... is rejected (rc=2).
        runner_off = make_standard_runner(has_firewalld=True, firewalld_active=False)
        res_off_perm = runner_off.run(
            ["firewall-offline-cmd", "--permanent", "--get-zones"],
            check=False,
        )
        self.assertEqual(res_off_perm.returncode, 2)

        # 2. firewall-cmd --new-zone=... without --permanent is rejected (rc=2).
        runner_act = make_standard_runner(has_firewalld=True, firewalld_active=True)
        res_no_perm = runner_act.run(
            ["firewall-cmd", "--new-zone=wg-setup-wg0"],
            check=False,
        )
        self.assertEqual(res_no_perm.returncode, 2)

        # 3. ANY/HOST exclusivity on policy ingress/egress zones rejects conflicting additions (rc=124).
        self.assertEqual(
            runner_act.run(["firewall-cmd", "--permanent", "--new-policy=pol-any"], check=False).returncode,
            0,
        )
        self.assertEqual(
            runner_act.run(
                ["firewall-cmd", "--permanent", "--policy=pol-any", "--add-ingress-zone=ANY"],
                check=False,
            ).returncode,
            0,
        )
        res_any_then_named = runner_act.run(
            ["firewall-cmd", "--permanent", "--policy=pol-any", "--add-ingress-zone=public"],
            check=False,
        )
        self.assertEqual(res_any_then_named.returncode, 124)
        self.assertIn("ZONE_CONFLICT", res_any_then_named.stderr)

        self.assertEqual(
            runner_act.run(["firewall-cmd", "--permanent", "--new-policy=pol-named"], check=False).returncode,
            0,
        )
        self.assertEqual(
            runner_act.run(
                ["firewall-cmd", "--permanent", "--policy=pol-named", "--add-ingress-zone=public"],
                check=False,
            ).returncode,
            0,
        )
        res_named_then_any = runner_act.run(
            ["firewall-cmd", "--permanent", "--policy=pol-named", "--add-ingress-zone=ANY"],
            check=False,
        )
        self.assertEqual(res_named_then_any.returncode, 124)
        self.assertIn("ZONE_CONFLICT", res_named_then_any.stderr)
        res_named_then_host = runner_act.run(
            ["firewall-cmd", "--permanent", "--policy=pol-named", "--add-ingress-zone=HOST"],
            check=False,
        )
        self.assertEqual(res_named_then_host.returncode, 124)
        self.assertIn("ZONE_CONFLICT", res_named_then_host.stderr)

        # 4. --new-policy defaults target to CONTINUE and --info-policy emits target/ingress-zones/egress-zones.
        self.assertEqual(
            runner_act.run(["firewall-cmd", "--permanent", "--new-policy=pol-info"], check=False).returncode,
            0,
        )
        info_res = runner_act.run(
            ["firewall-cmd", "--permanent", "--info-policy=pol-info"],
            check=False,
        )
        self.assertEqual(info_res.returncode, 0)
        self.assertIn("  target: CONTINUE", info_res.stdout)
        self.assertIn("  ingress-zones:", info_res.stdout)
        self.assertIn("  egress-zones:", info_res.stdout)

        # 5. which_map[bin] = None causes MockRunner.run to raise WgEnvironmentError even with an outcome.
        custom_runner = ConftestMockRunner(
            responses={("customtool", "--check"): CommandResult(("customtool", "--check"), 0, "ok\n", "")},
            which_map={"customtool": None},
        )
        with self.assertRaises(WgEnvironmentError):
            custom_runner.run(["customtool", "--check"], check=False)

        no_nft_runner = make_standard_runner(has_nft=False)
        with self.assertRaises(WgEnvironmentError):
            no_nft_runner.run(["nft", "list", "ruleset"], check=False)

        # 6. dnf config-manager and dnf install without -y/--assumeyes fail/raise in handle_dnf.
        dnf_runner = make_standard_runner(wg_installed=False)
        res_cfg_mgr = dnf_runner.run(
            ["dnf", "config-manager", "--set-enabled", "crb"],
            env={"LC_ALL": "C"},
            check=False,
        )
        self.assertEqual(res_cfg_mgr.returncode, 1)
        self.assertIn("No such command: config-manager", res_cfg_mgr.stderr)
        with self.assertRaises(ExecutionError):
            dnf_runner.run(
                ["dnf", "config-manager", "--set-enabled", "crb"],
                env={"LC_ALL": "C"},
                check=True,
            )

        res_no_yes = dnf_runner.run(
            ["dnf", "install", "wireguard-tools"],
            env={"LC_ALL": "C"},
            check=False,
        )
        self.assertEqual(res_no_yes.returncode, 1)
        self.assertIn("Operation aborted.", res_no_yes.stderr)
        self.assertIsNone(dnf_runner.which("wg"))
        with self.assertRaises(ExecutionError):
            dnf_runner.run(
                ["dnf", "install", "wireguard-tools"],
                env={"LC_ALL": "C"},
                check=True,
            )

    def test_m18_phase_a_init_plan_ipv6_endpoint_and_ssh_ports_formatting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(
                has_firewalld=True,
                firewalld_active=True,
                ssh_ports=(22, 2222),
            )
            system = make_system_adapter(
                root,
                runner,
                is_root=True,
                os_id="rocky",
                os_version="9.4",
                ssh_ports=(22, 2222),
            )
            ctx = ExecutionContext.create(
                system=system,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                non_interactive=True,
                dry_run=True,
            )
            options = InitOptions(endpoint="2001:db8::1", port=51820)
            preflight = preflight_init(ctx, options)
            plan = build_init_plan(ctx, options, preflight)

            self.assertIn("Endpoint: [2001:db8::1]:51820", plan.execution_plan.summary_lines)
            fw_steps = [s for s in plan.execution_plan.steps if s.step_id == "firewall"]
            self.assertEqual(len(fw_steps), 1)
            self.assertEqual(
                fw_steps[0].description,
                "Configure firewalld firewall rules (SSH ports 22, 2222, UDP 51820)",
            )
            self.assertNotIn("[22, 2222]", fw_steps[0].description)


if __name__ == "__main__":
    unittest.main()
