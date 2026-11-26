"""Unit tests for wg_setup.system command runners, paths, and OS/runtime adapters."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import FrozenInstanceError, dataclass
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from wg_setup.models import (
    ExecutionError,
    ExitCode,
    REDACTED_VALUE,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.system import (
    CommandResult,
    CommandRunner,
    DryRunCommandRunner,
    DryRunRecord,
    SUPPORTED_OS_VERSIONS,
    SubprocessCommandRunner,
    SystemAdapter,
    SystemPaths,
    _DEFAULT_READONLY_PREFIXES,
    _redact_sensitive_output,
)


@dataclass(frozen=True)
class RecordedMockCall:
    """Captured invocation metadata in MockRunner."""

    args: tuple[str, ...]
    input_text: str | None
    check: bool
    env: dict[str, str] | None
    redact_input: bool
    stream_to_stderr: object | None


class MockRunner:
    """Isolated in-memory CommandRunner test double."""

    def __init__(
        self,
        *,
        responses: Mapping[tuple[str, ...], CommandResult | Exception] | None = None,
        which_map: Mapping[str, str | None] | None = None,
        default_returncode: int = 1,
    ) -> None:
        self._queues: dict[tuple[str, ...], deque[CommandResult | Exception | Callable[..., CommandResult]]] = {}
        self._sticky: dict[tuple[str, ...], CommandResult | Exception | Callable[..., CommandResult]] = {}
        if responses:
            for key, val in responses.items():
                self._sticky[tuple(key)] = val
        self.which_map: dict[str, str | None] = dict(which_map) if which_map is not None else {}
        self.default_returncode = default_returncode
        self.calls: list[RecordedMockCall] = []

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
            RecordedMockCall(
                args=args_tuple,
                input_text=input_text,
                check=check,
                env=dict(env) if env is not None else None,
                redact_input=redact_input,
                stream_to_stderr=stream_to_stderr,
            )
        )

        outcome: CommandResult | Exception | Callable[..., CommandResult]
        queue = self._queues.get(args_tuple)
        if queue:
            outcome = queue.popleft()
        elif args_tuple in self._sticky:
            outcome = self._sticky[args_tuple]
        else:
            outcome = CommandResult(args=args_tuple, returncode=self.default_returncode, stdout="", stderr="")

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


class TestSystemPathsAndCommandResult(unittest.TestCase):
    def test_system_paths_defaults(self) -> None:
        paths = SystemPaths()
        self.assertEqual(paths.default_config_dir, Path("/etc/wireguard"))
        self.assertEqual(paths.os_release, Path("/etc/os-release"))
        self.assertEqual(paths.tun_device, Path("/dev/net/tun"))
        self.assertEqual(paths.sysctl_conf_path, Path("/etc/sysctl.d/99-wg-setup.conf"))
        self.assertEqual(paths.sshd_config, Path("/etc/ssh/sshd_config"))
        self.assertEqual(paths.sshd_config_d, Path("/etc/ssh/sshd_config.d"))
        self.assertEqual(
            paths.ssh_socket_units,
            (
                Path("/etc/systemd/system/ssh.socket"),
                Path("/usr/lib/systemd/system/ssh.socket"),
                Path("/lib/systemd/system/ssh.socket"),
            ),
        )
        self.assertEqual(paths.ssh_socket_d, Path("/etc/systemd/system/ssh.socket.d"))
        self.assertEqual(
            paths.sockets_target_wants_ssh,
            Path("/etc/systemd/system/sockets.target.wants/ssh.socket"),
        )
        self.assertEqual(paths.nftables_conf, Path("/etc/nftables.conf"))
        self.assertEqual(paths.ufw_user_rules, Path("/etc/ufw/user.rules"))
        self.assertEqual(paths.ufw_user6_rules, Path("/etc/ufw/user6.rules"))
        self.assertEqual(paths.ufw_default_conf, Path("/etc/default/ufw"))
        self.assertEqual(paths.ipv6_disable_proc, Path("/proc/sys/net/ipv6/conf/all/disable_ipv6"))
        self.assertEqual(paths.proc_if_inet6, Path("/proc/net/if_inet6"))

    def test_system_paths_under_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            self.assertEqual(paths.default_config_dir, root / "etc/wireguard")
            self.assertEqual(paths.os_release, root / "etc/os-release")
            self.assertEqual(paths.tun_device, root / "dev/net/tun")
            self.assertEqual(paths.sysctl_conf_path, root / "etc/sysctl.d/99-wg-setup.conf")
            self.assertEqual(paths.sshd_config, root / "etc/ssh/sshd_config")
            self.assertEqual(paths.sshd_config_d, root / "etc/ssh/sshd_config.d")
            self.assertEqual(
                paths.ssh_socket_units,
                (
                    root / "etc/systemd/system/ssh.socket",
                    root / "usr/lib/systemd/system/ssh.socket",
                    root / "lib/systemd/system/ssh.socket",
                ),
            )
            self.assertEqual(paths.ssh_socket_d, root / "etc/systemd/system/ssh.socket.d")
            self.assertEqual(
                paths.sockets_target_wants_ssh,
                root / "etc/systemd/system/sockets.target.wants/ssh.socket",
            )
            self.assertEqual(paths.nftables_conf, root / "etc/nftables.conf")
            self.assertEqual(paths.ufw_user_rules, root / "etc/ufw/user.rules")
            self.assertEqual(paths.ufw_user6_rules, root / "etc/ufw/user6.rules")
            self.assertEqual(paths.ufw_default_conf, root / "etc/default/ufw")
            self.assertEqual(paths.ipv6_disable_proc, root / "proc/sys/net/ipv6/conf/all/disable_ipv6")
            self.assertEqual(paths.proc_if_inet6, root / "proc/net/if_inet6")

    def test_command_result_frozen_and_protocol_conformance(self) -> None:
        res = CommandResult(args=("wg", "show"), returncode=0)
        self.assertEqual(res.stdout, "")
        self.assertEqual(res.stderr, "")
        with self.assertRaises(FrozenInstanceError):
            res.returncode = 1  # type: ignore[misc]

        self.assertIsInstance(SubprocessCommandRunner(), CommandRunner)
        self.assertIsInstance(DryRunCommandRunner(), CommandRunner)
        self.assertIsInstance(MockRunner(), CommandRunner)

    def test_supported_os_versions_constant(self) -> None:
        self.assertEqual(SUPPORTED_OS_VERSIONS["ubuntu"], frozenset({"22.04", "24.04"}))
        self.assertEqual(SUPPORTED_OS_VERSIONS["debian"], frozenset({"12"}))


class TestSubprocessCommandRunner(unittest.TestCase):
    def test_validates_empty_and_control_char_args(self) -> None:
        called = False

        def fake_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal called
            called = True
            return subprocess.CompletedProcess([], 0, "", "")

        runner = SubprocessCommandRunner(subprocess_run=fake_run)
        invalid_cases: list[object] = [
            [],
            (),
            "wg show",
            ["wg", 123],
            ["wg", "show\n"],
            ["wg", "show\x00"],
            ["wg", "show\r"],
            ["wg", "show\t"],
            ["wg", "show\x7f"],
            ["wg", "show\x85"],
        ]
        for bad_args in invalid_cases:
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(ValidationError) as ctx:
                    runner.run(bad_args)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)
        self.assertFalse(called)

    def test_subprocess_kwargs_without_and_with_input_text_and_env_merge(self) -> None:
        captured_calls: list[tuple[list[str], dict[str, object]]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            captured_calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

        runner = SubprocessCommandRunner(
            default_env={"WG_DEFAULT": "1", "OVERRIDE_ME": "from_default"},
            subprocess_run=fake_run,
        )

        with mock.patch.dict(os.environ, {"BASE_ENV": "base", "OVERRIDE_ME": "from_os"}, clear=False):
            res1 = runner.run(["wg", "show"], env={"OVERRIDE_ME": "from_call"})
            res2 = runner.run(["wg", "pubkey"], input_text="PRIVKEY123\n")

        self.assertEqual(res1.stdout, "ok\n")
        self.assertEqual(res2.stdout, "ok\n")

        cmd1, kw1 = captured_calls[0]
        self.assertEqual(cmd1, ["wg", "show"])
        self.assertIs(kw1["shell"], False)
        self.assertIs(kw1["check"], False)
        self.assertIs(kw1["capture_output"], True)
        self.assertIs(kw1["text"], True)
        self.assertEqual(kw1["encoding"], "utf-8")
        self.assertEqual(kw1["errors"], "replace")
        self.assertEqual(kw1["stdin"], subprocess.DEVNULL)
        self.assertIsNone(kw1["input"])
        self.assertEqual(kw1["env"]["BASE_ENV"], "base")  # type: ignore[index]
        self.assertEqual(kw1["env"]["WG_DEFAULT"], "1")  # type: ignore[index]
        self.assertEqual(kw1["env"]["OVERRIDE_ME"], "from_call")  # type: ignore[index]

        cmd2, kw2 = captured_calls[1]
        self.assertEqual(cmd2, ["wg", "pubkey"])
        self.assertNotIn("stdin", kw2)
        self.assertEqual(kw2["input"], "PRIVKEY123\n")

    def test_file_not_found_and_os_value_errors(self) -> None:
        def raise_fnf(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("No such file")

        runner_fnf = SubprocessCommandRunner(subprocess_run=raise_fnf)
        with self.assertRaises(WgEnvironmentError) as ctx_fnf:
            runner_fnf.run(["wg", "show"])
        self.assertEqual(ctx_fnf.exception.exit_code, ExitCode.ENV_ERROR)

        secret = "SUPER_SECRET_KEY_VALUE"

        def raise_oserror(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise OSError(f"boom while handling {secret}")

        runner_err = SubprocessCommandRunner(subprocess_run=raise_oserror)
        with self.assertRaises(ExecutionError) as ctx_err:
            runner_err.run(["wg", "pubkey"], input_text=secret, redact_input=True)
        self.assertEqual(ctx_err.exception.exit_code, ExitCode.RUNTIME_ERROR)
        self.assertNotIn(secret, str(ctx_err.exception))
        self.assertIn(REDACTED_VALUE, str(ctx_err.exception))

        def raise_valerror(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise ValueError(f"bad value {secret}")

        runner_val = SubprocessCommandRunner(subprocess_run=raise_valerror)
        with self.assertRaises(ExecutionError) as ctx_val:
            runner_val.run(["wg", "pubkey"], input_text=secret, redact_input=True)
        self.assertNotIn(secret, str(ctx_val.exception))
        self.assertIn(REDACTED_VALUE, str(ctx_val.exception))

    def test_redaction_on_success_and_failure_and_stream_isolation(self) -> None:
        secret = "cGFzc3dvcmRrZXkxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="

        def fake_ok(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="DERIVED_PUBLIC_KEY\n",
                stderr=f"warn: PrivateKey = {secret} and {secret}\n",
            )

        class FlushTrackingStringIO(io.StringIO):
            def __init__(self) -> None:
                super().__init__()
                self.flush_count = 0

            def flush(self) -> None:
                self.flush_count += 1
                super().flush()

        stream_buf = FlushTrackingStringIO()
        real_stdout = io.StringIO()
        real_stderr = io.StringIO()
        runner_ok = SubprocessCommandRunner(subprocess_run=fake_ok)
        with mock.patch("sys.stdout", real_stdout), mock.patch("sys.stderr", real_stderr):
            res = runner_ok.run(
                ["wg", "pubkey"],
                input_text=f"{secret}\n",
                redact_input=True,
                stream_to_stderr=stream_buf,
            )
        self.assertEqual(res.stdout, "DERIVED_PUBLIC_KEY\n")
        self.assertNotIn(secret, res.stderr)
        self.assertIn(REDACTED_VALUE, res.stderr)
        self.assertEqual(real_stdout.getvalue(), "")
        self.assertEqual(real_stderr.getvalue(), "")
        self.assertEqual(stream_buf.flush_count, 1)
        self.assertIn("DERIVED_PUBLIC_KEY\n", stream_buf.getvalue())
        self.assertNotIn(secret, stream_buf.getvalue())

        def fake_fail(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout=f"echoed secret: {secret}\n",
                stderr=f"error parsing PresharedKey={secret} token {secret}\n",
            )

        fail_stream = io.StringIO()
        runner_fail = SubprocessCommandRunner(subprocess_run=fake_fail)
        res_unchecked = runner_fail.run(
            ["wg", "pubkey"],
            input_text=f"{secret}\n",
            check=False,
            redact_input=True,
            stream_to_stderr=fail_stream,
        )
        self.assertNotIn(secret, res_unchecked.stdout)
        self.assertNotIn(secret, res_unchecked.stderr)
        self.assertIn(REDACTED_VALUE, res_unchecked.stdout)
        self.assertIn(REDACTED_VALUE, res_unchecked.stderr)
        self.assertNotIn(secret, fail_stream.getvalue())

        with self.assertRaises(ExecutionError) as ctx:
            runner_fail.run(["wg", "pubkey"], input_text=f"{secret}\n", check=True, redact_input=True)
        err_msg = str(ctx.exception)
        self.assertNotIn(secret, err_msg)
        self.assertNotIn("echoed secret", err_msg)
        self.assertIn(REDACTED_VALUE, err_msg)

    def test_redact_sensitive_output_multiline_short_tokens_and_headers(self) -> None:
        cfg_input = (
            "[Interface]\n"
            "# WG_SETUP_ENDPOINT=vpn.example.com\n"
            "; some comment = untouched_comment_val\n"
            "PrivateKey = PRIV_KEY_SECRET_1234\n"
            "Address = 10.8.0.2/24\n"
            "[Peer]\n"
            "PresharedKey = PSK_SECRET_5678\n"
        )
        noisy_err = (
            "Error in [Interface] # WG_SETUP_ENDPOINT=vpn.example.com "
            "near PRIV_KEY_SECRET_1234 and PSK_SECRET_5678 and 10.8.0.2/24 "
            "line Address = 10.8.0.2/24 and untouched_comment_val"
        )
        redacted = _redact_sensitive_output(noisy_err, cfg_input)
        self.assertIn("[Interface]", redacted)
        self.assertIn("vpn.example.com", redacted)
        self.assertIn("untouched_comment_val", redacted)
        self.assertNotIn("PRIV_KEY_SECRET_1234", redacted)
        self.assertNotIn("PSK_SECRET_5678", redacted)
        self.assertNotIn("10.8.0.2/24", redacted)

        # Short <4-char single token uses word boundary and does not corrupt larger words.
        short_redacted = _redact_sensitive_output("unable to parse cab abc cabc abc", "abc\n")
        self.assertEqual(short_redacted, f"unable to parse cab {REDACTED_VALUE} cabc {REDACTED_VALUE}")

        # Idempotent when input contains substring of REDACTED_VALUE (e.g. "RED").
        idempotent = _redact_sensitive_output("PrivateKey = secretkey\nerr: RED tool", "RED")
        self.assertEqual(idempotent, f"PrivateKey = {REDACTED_VALUE}\nerr: {REDACTED_VALUE} tool")

    def test_which_delegates(self) -> None:
        runner = SubprocessCommandRunner(which_fn=lambda name: f"/usr/bin/{name}" if name == "wg" else None)
        self.assertEqual(runner.which("wg"), "/usr/bin/wg")
        self.assertIsNone(runner.which("missing"))


class TestDryRunCommandRunner(unittest.TestCase):
    def test_records_without_delegate_and_redacts_input(self) -> None:
        runner = DryRunCommandRunner()
        res1 = runner.run(["wg", "pubkey"], input_text="SECRET_PRIV_KEY", redact_input=True)
        res2 = runner.run(["sysctl", "-p", "/etc/sysctl.d/99-wg-setup.conf"], input_text="plain", env={"A": "1"})

        self.assertEqual(res1, CommandResult(args=("wg", "pubkey"), returncode=0, stdout="", stderr=""))
        self.assertEqual(
            runner.recorded_commands,
            [
                "[DRY-RUN] wg pubkey",
                "[DRY-RUN] sysctl -p /etc/sysctl.d/99-wg-setup.conf",
            ],
        )
        self.assertEqual(len(runner.recorded_calls), 2)
        call1, call2 = runner.recorded_calls
        self.assertIsInstance(call1, DryRunRecord)
        self.assertIsNone(call1.input_text)
        self.assertTrue(call1.redact_input)
        self.assertEqual(call2.input_text, "plain")
        self.assertEqual(call2.env, {"A": "1"})
        with self.assertRaises(FrozenInstanceError):
            call1.redact_input = False  # type: ignore[misc]

    def test_delegates_readonly_prefixes_only_when_input_is_none(self) -> None:
        delegate = MockRunner(
            responses={
                ("wg", "show", "wg0"): CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),
                ("ip", "-4", "route", "show"): CommandResult(("ip", "-4", "route", "show"), 0, "default\n", ""),
            },
            which_map={"wg": "/usr/bin/wg", "qrencode": "/usr/bin/qrencode"},
        )
        runner = DryRunCommandRunner(
            read_delegate=delegate,
            which_map={"qrencode": None, "nft": "/usr/sbin/nft"},
        )

        # Read-only commands with input_text=None are delegated and NOT recorded.
        res_wg = runner.run(["wg", "show", "wg0"])
        res_ip = runner.run(["ip", "-4", "route", "show"])
        self.assertEqual(res_wg.stdout, "interface: wg0\n")
        self.assertEqual(res_ip.stdout, "default\n")
        self.assertEqual(runner.recorded_commands, [])
        self.assertEqual(len(delegate.calls), 2)

        # Read-only prefix WITH input_text is NOT delegated and IS recorded.
        runner.run(["wg", "show", "wg0"], input_text="unexpected", redact_input=True)
        self.assertEqual(runner.recorded_commands, ["[DRY-RUN] wg show wg0"])
        self.assertIsNone(runner.recorded_calls[0].input_text)
        self.assertEqual(len(delegate.calls), 2)

        # Mutating commands (including dangerous flags on otherwise read-only binaries) are never delegated.
        runner.run(["wg", "syncconf", "wg0", "/tmp/.wg0.tmp"])
        runner.run(["systemctl", "enable", "--now", "wg-quick@wg0"])
        runner.run(["ip", "route", "add", "10.9.0.0/24", "dev", "wg0"])
        runner.run(["sysctl", "-n", "-w", "net.ipv4.ip_forward=1"])
        runner.run(["ss", "-K", "dport", "=", "22"])
        runner.run(["iptables-save", "-f", "/tmp/rules"])
        self.assertEqual(
            runner.recorded_commands[1:],
            [
                "[DRY-RUN] wg syncconf wg0 /tmp/.wg0.tmp",
                "[DRY-RUN] systemctl enable --now wg-quick@wg0",
                "[DRY-RUN] ip route add 10.9.0.0/24 dev wg0",
                "[DRY-RUN] sysctl -n -w net.ipv4.ip_forward=1",
                "[DRY-RUN] ss -K dport = 22",
                "[DRY-RUN] iptables-save -f /tmp/rules",
            ],
        )

        # which() resolution order: which_map (including explicit None) -> read_delegate -> None.
        self.assertIsNone(runner.which("qrencode"))
        self.assertEqual(runner.which("nft"), "/usr/sbin/nft")
        self.assertEqual(runner.which("wg"), "/usr/bin/wg")
        self.assertIsNone(runner.which("unknown"))

    def test_custom_readonly_prefixes_and_invalid_args(self) -> None:
        delegate = MockRunner(
            responses={("wg", "show", "wg0"): CommandResult(("wg", "show", "wg0"), 0, "up", "")}
        )
        runner = DryRunCommandRunner(read_delegate=delegate, readonly_prefixes=())
        runner.run(["wg", "show", "wg0"])
        self.assertEqual(runner.recorded_commands, ["[DRY-RUN] wg show wg0"])
        self.assertEqual(len(delegate.calls), 0)

        self.assertGreater(len(_DEFAULT_READONLY_PREFIXES), 10)
        delegate_all = MockRunner(default_returncode=0)
        dry_all = DryRunCommandRunner(read_delegate=delegate_all)
        for prefix in _DEFAULT_READONLY_PREFIXES:
            dry_all.run(list(prefix) + ["arg1"])
        self.assertEqual(dry_all.recorded_commands, [])
        self.assertEqual(len(delegate_all.calls), len(_DEFAULT_READONLY_PREFIXES))

        with self.assertRaises(ValidationError):
            runner.run([])


class TestSystemAdapterEnvironmentAndProbes(unittest.TestCase):
    def test_root_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = SystemPaths.under_root(Path(tmp))
            root_adapter = SystemAdapter(runner=MockRunner(), paths=paths, geteuid=lambda: 0)
            self.assertTrue(root_adapter.is_root())
            root_adapter.require_root()

            user_adapter = SystemAdapter(runner=MockRunner(), paths=paths, geteuid=lambda: 1000)
            self.assertFalse(user_adapter.is_root())
            with self.assertRaises(WgEnvironmentError) as ctx:
                user_adapter.require_root()
            self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)

    def test_is_system_config_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.default_config_dir.mkdir(parents=True)
            other_dir = root / "custom/wg"
            other_dir.mkdir(parents=True)
            symlink_to_sys = root / "link_to_sys"
            os.symlink(paths.default_config_dir, symlink_to_sys)

            adapter = SystemAdapter(runner=MockRunner(), paths=paths)
            self.assertTrue(adapter.is_system_config_dir(paths.default_config_dir))
            self.assertTrue(adapter.is_system_config_dir(f"{paths.default_config_dir}/"))
            self.assertTrue(adapter.is_system_config_dir(paths.default_config_dir / "../wireguard"))
            self.assertTrue(adapter.is_system_config_dir(symlink_to_sys))
            self.assertFalse(adapter.is_system_config_dir(other_dir))

            # Also when default_config_dir itself is a symlink to real_sys_dir
            real_sys = root / "real_sys_wg"
            real_sys.mkdir()
            sys_symlink = root / "sys_wg_symlink"
            os.symlink(real_sys, sys_symlink)
            symlink_paths = SystemPaths(default_config_dir=sys_symlink)
            symlink_adapter = SystemAdapter(runner=MockRunner(), paths=symlink_paths)
            self.assertTrue(symlink_adapter.is_system_config_dir(real_sys))

            for bad in ("", "   ", "\n", "bad\x00path", 123):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValidationError):
                        adapter.is_system_config_dir(bad)  # type: ignore[arg-type]

    def test_detect_os_and_require_supported_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            adapter = SystemAdapter(runner=MockRunner(), paths=paths)

            # Missing os-release
            self.assertEqual(adapter.detect_os(), ("", "", False))
            with self.assertRaises(WgEnvironmentError) as ctx_missing:
                adapter.require_supported_os()
            self.assertEqual(ctx_missing.exception.exit_code, ExitCode.ENV_ERROR)

            paths.os_release.parent.mkdir(parents=True, exist_ok=True)
            supported_cases = [
                ('ID=ubuntu\nVERSION_ID="22.04"\n', ("ubuntu", "22.04", True)),
                ("ID=Ubuntu\nVERSION_ID='24.04'\n", ("ubuntu", "24.04", True)),
                ('# comment\nID=debian\nID_LIKE=debian\nVERSION_ID="12"\n', ("debian", "12", True)),
            ]
            for content, expected in supported_cases:
                paths.os_release.write_text(content, encoding="utf-8")
                self.assertEqual(adapter.detect_os(), expected)
                adapter.require_supported_os()

            # Symlinked os-release -> usr/lib/os-release (standard Debian/Ubuntu layout)
            usr_os_release = root / "usr/lib/os-release"
            usr_os_release.parent.mkdir(parents=True, exist_ok=True)
            usr_os_release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n', encoding="utf-8")
            paths.os_release.unlink()
            os.symlink(usr_os_release, paths.os_release)
            self.assertEqual(adapter.detect_os(), ("ubuntu", "24.04", True))
            paths.os_release.unlink()

            unsupported_cases = [
                ('ID=ubuntu\nVERSION_ID="20.04"\n', ("ubuntu", "20.04", False)),
                ('ID=debian\nVERSION_ID="11"\n', ("debian", "11", False)),
                ('ID="rocky"\nVERSION_ID="9.3"\n', ("rocky", "9.3", False)),
            ]
            for content, expected in unsupported_cases:
                paths.os_release.write_text(content, encoding="utf-8")
                self.assertEqual(adapter.detect_os(), expected)
                with self.assertRaises(WgEnvironmentError) as ctx_unsup:
                    adapter.require_supported_os()
                self.assertEqual(ctx_unsup.exception.exit_code, ExitCode.ENV_ERROR)

    def test_check_and_require_tun_device(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.tun_device.parent.mkdir(parents=True, exist_ok=True)

            # Missing device
            adapter_missing = SystemAdapter(runner=MockRunner(), paths=paths)
            self.assertFalse(adapter_missing.check_tun_device())
            with self.assertRaises(WgEnvironmentError) as ctx:
                adapter_missing.require_tun_device()
            self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)

            # Regular file is NOT a character device
            paths.tun_device.write_text("", encoding="utf-8")
            self.assertFalse(adapter_missing.check_tun_device())

            # Mock stat returning character device mode
            char_stat = os.stat_result((stat.S_IFCHR | 0o666, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            adapter_ok = SystemAdapter(
                runner=MockRunner(),
                paths=paths,
                stat_fn=lambda _p: char_stat,
            )
            self.assertTrue(adapter_ok.check_tun_device())
            adapter_ok.require_tun_device()

    def test_is_ipv6_kernel_available(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.ipv6_disable_proc.parent.mkdir(parents=True, exist_ok=True)
            paths.proc_if_inet6.parent.mkdir(parents=True, exist_ok=True)

            adapter = SystemAdapter(runner=MockRunner(), paths=paths)
            # Neither proc file nor sysctl available
            self.assertFalse(adapter.is_ipv6_kernel_available())

            # disable_ipv6 = 0 without if_inet6
            paths.ipv6_disable_proc.write_text("0\n", encoding="utf-8")
            self.assertTrue(adapter.is_ipv6_kernel_available())

            # disable_ipv6 = 0 with empty if_inet6 -> False
            paths.proc_if_inet6.write_text("", encoding="utf-8")
            self.assertFalse(adapter.is_ipv6_kernel_available())

            # disable_ipv6 = 0 with populated if_inet6 -> True
            paths.proc_if_inet6.write_text("00000000000000000000000000000001 01 80 10 80 lo\n", encoding="utf-8")
            self.assertTrue(adapter.is_ipv6_kernel_available())

            # disable_ipv6 = 1 -> False even if if_inet6 non-empty
            paths.ipv6_disable_proc.write_text("1\n", encoding="utf-8")
            self.assertFalse(adapter.is_ipv6_kernel_available())

            # Fallback to sysctl -n when proc files absent
            paths.ipv6_disable_proc.unlink()
            paths.proc_if_inet6.unlink()
            runner_v6 = MockRunner(
                responses={("sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"): CommandResult(("sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"), 0, "0\n", "")}
            )
            self.assertTrue(SystemAdapter(runner=runner_v6, paths=paths).is_ipv6_kernel_available())

    def test_command_exists_and_interface_and_service_probes(self) -> None:
        runner = MockRunner(
            responses={
                ("wg", "show", "wg0"): CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n", ""),
                ("systemctl", "is-enabled", "wg-quick@wg0"): CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 0, "enabled\n", ""),
                ("systemctl", "is-active", "wg-quick@wg0"): CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 0, "active\n", ""),
            },
            which_map={"wg": "/usr/bin/wg", "qrencode": None},
        )
        adapter = SystemAdapter(runner=runner)

        self.assertTrue(adapter.command_exists("wg"))
        self.assertFalse(adapter.command_exists("qrencode"))
        self.assertFalse(adapter.command_exists(""))
        self.assertFalse(adapter.command_exists("wg\n"))

        self.assertTrue(adapter.is_interface_up("wg0"))
        self.assertEqual([c.args for c in runner.calls], [("wg", "show", "wg0")])
        self.assertTrue(adapter.is_service_enabled("wg0"))
        self.assertTrue(adapter.is_service_active("wg0"))

        # Fallback from wg show to ip link show when wg missing or returns non-zero
        fallback_runner = MockRunner(
            responses={
                ("wg", "show", "wg1"): WgEnvironmentError("wg missing"),
                ("ip", "link", "show", "wg1"): CommandResult(
                    ("ip", "link", "show", "wg1"),
                    0,
                    "5: wg1: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 state UNKNOWN\n",
                    "",
                ),
                ("wg", "show", "wg2"): CommandResult(("wg", "show", "wg2"), 1, "", "Operation not permitted"),
                ("ip", "link", "show", "wg2"): CommandResult(
                    ("ip", "link", "show", "wg2"),
                    0,
                    "6: wg2: <POINTOPOINT,NOARP> mtu 1420 state DOWN\n",
                    "",
                ),
                ("systemctl", "is-enabled", "wg-quick@wg1"): CommandResult(("systemctl", "is-enabled", "wg-quick@wg1"), 1, "disabled\n", ""),
                ("systemctl", "is-active", "wg-quick@wg1"): CommandResult(("systemctl", "is-active", "wg-quick@wg1"), 3, "inactive\n", ""),
            }
        )
        fallback_adapter = SystemAdapter(runner=fallback_runner)
        self.assertTrue(fallback_adapter.is_interface_up("wg1"))
        self.assertFalse(fallback_adapter.is_interface_up("wg2"))
        self.assertFalse(fallback_adapter.is_service_enabled("wg1"))
        self.assertFalse(fallback_adapter.is_service_active("wg1"))

        with self.assertRaises(ValidationError):
            adapter.is_interface_up("-bad")


class TestSystemAdapterPackagesSysctlAndServices(unittest.TestCase):
    def test_install_packages_validation_dedup_stream_and_error(self) -> None:
        runner = MockRunner(
            responses={
                ("apt-get", "update", "-qq"): CommandResult(("apt-get", "update", "-qq"), 0, "Hit:1\n", ""),
                ("apt-get", "install", "-y", "-qq", "wireguard-tools", "qrencode"): CommandResult(
                    ("apt-get", "install", "-y", "-qq", "wireguard-tools", "qrencode"),
                    0,
                    "Setting up wireguard-tools...\n",
                    "",
                ),
            }
        )
        adapter = SystemAdapter(runner=runner)

        # Empty package sequence is a no-op
        adapter.install_packages([])
        self.assertEqual(runner.calls, [])

        # Invalid package names rejected
        for bad in ([""], ["-bad"], ["wireguard;rm"], ["pkg\nname"], "wireguard-tools"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    adapter.install_packages(bad)  # type: ignore[arg-type]

        err_stream = io.StringIO()
        real_stdout = io.StringIO()
        with mock.patch("sys.stdout", real_stdout):
            adapter.install_packages(["wireguard-tools", "qrencode", "wireguard-tools"], stderr=err_stream)

        self.assertEqual(real_stdout.getvalue(), "")
        self.assertIn("Hit:1\n", err_stream.getvalue())
        self.assertIn("Setting up wireguard-tools...\n", err_stream.getvalue())
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("apt-get", "update", "-qq"),
                ("apt-get", "install", "-y", "-qq", "wireguard-tools", "qrencode"),
            ],
        )
        for call in runner.calls:
            self.assertIsNone(call.input_text)
            self.assertEqual(call.env, {"DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"})
            self.assertIs(call.stream_to_stderr, err_stream)

        # apt-get failure raises WgEnvironmentError (Exit 3)
        failing_runner = MockRunner(
            responses={
                ("apt-get", "update", "-qq"): CommandResult(("apt-get", "update", "-qq"), 100, "", "E: Lock"),
            }
        )
        with self.assertRaises(WgEnvironmentError) as ctx:
            SystemAdapter(runner=failing_runner).install_packages(["wireguard-tools"], stderr=io.StringIO())
        self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)

    def test_safe_file_helpers_block_symlinks_dirs_and_fifos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            adapter = SystemAdapter(runner=MockRunner(), paths=paths)

            target = root / "real.txt"
            target.write_text("hello", encoding="utf-8")
            link = root / "link.txt"
            os.symlink(target, link)
            dangling = root / "dangling.txt"
            os.symlink(root / "missing.txt", dangling)
            subdir = root / "dir"
            subdir.mkdir()
            fifo = root / "pipe"
            os.mkfifo(fifo)

            for unsafe in (link, dangling, subdir, fifo):
                with self.subTest(unsafe=unsafe):
                    with self.assertRaises(ExecutionError):
                        adapter._safe_read_text(unsafe)
                    with self.assertRaises(ExecutionError):
                        adapter._safe_write_text(unsafe, "evil")
                    with self.assertRaises(ExecutionError):
                        adapter._safe_unlink(unsafe)

            self.assertEqual(target.read_text(encoding="utf-8"), "hello")
            self.assertFalse(adapter._safe_unlink(root / "nonexistent"))

            # apply_sysctl refuses symlink at sysctl_conf_path without altering target
            sysctl_target = root / "sysctl_target.conf"
            sysctl_target.write_text("unchanged\n", encoding="utf-8")
            paths.sysctl_conf_path.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(sysctl_target, paths.sysctl_conf_path)
            with self.assertRaises(ExecutionError):
                adapter.apply_sysctl(enable_ipv6=False)
            self.assertEqual(sysctl_target.read_text(encoding="utf-8"), "unchanged\n")

    def test_apply_and_restore_sysctl_new_file_and_failure_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            runner = MockRunner(
                responses={
                    ("sysctl", "-n", "net.ipv4.ip_forward"): CommandResult(("sysctl", "-n", "net.ipv4.ip_forward"), 0, "0\n", ""),
                    ("sysctl", "-n", "net.ipv6.conf.all.forwarding"): CommandResult(("sysctl", "-n", "net.ipv6.conf.all.forwarding"), 0, "0\n", ""),
                    ("sysctl", "-p", str(paths.sysctl_conf_path)): CommandResult(("sysctl", "-p", str(paths.sysctl_conf_path)), 0, "", ""),
                    ("sysctl", "--system"): CommandResult(("sysctl", "--system"), 0, "", ""),
                    ("sysctl", "-w", "net.ipv4.ip_forward=0"): CommandResult(("sysctl", "-w", "net.ipv4.ip_forward=0"), 0, "", ""),
                    ("sysctl", "-w", "net.ipv6.conf.all.forwarding=0"): CommandResult(("sysctl", "-w", "net.ipv6.conf.all.forwarding=0"), 0, "", ""),
                }
            )
            adapter = SystemAdapter(runner=runner, paths=paths)

            snapshot = adapter.apply_sysctl(enable_ipv6=True)
            self.assertFalse(snapshot["existed"])
            self.assertIsNone(snapshot["content"])
            self.assertEqual(
                snapshot["runtime_values"],
                {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"},
            )
            self.assertTrue(paths.sysctl_conf_path.exists())
            self.assertEqual(stat.S_IMODE(paths.sysctl_conf_path.stat().st_mode), 0o644)
            written = paths.sysctl_conf_path.read_text(encoding="utf-8")
            self.assertIn("net.ipv4.ip_forward = 1", written)
            self.assertIn("net.ipv6.conf.all.forwarding = 1", written)

            # Explicit restore removes created file, runs sysctl --system, and restores runtime sysctl -w
            runner.calls.clear()
            adapter.restore_sysctl(snapshot)
            self.assertFalse(paths.sysctl_conf_path.exists())
            self.assertEqual(
                [c.args for c in runner.calls],
                [
                    ("sysctl", "--system"),
                    ("sysctl", "-w", "net.ipv4.ip_forward=0"),
                    ("sysctl", "-w", "net.ipv6.conf.all.forwarding=0"),
                ],
            )

            # Failure during sysctl -p auto-rolls back and re-raises
            failing_runner = MockRunner(
                responses={
                    ("sysctl", "-n", "net.ipv4.ip_forward"): CommandResult(("sysctl", "-n", "net.ipv4.ip_forward"), 0, "0\n", ""),
                    ("sysctl", "-p", str(paths.sysctl_conf_path)): CommandResult(("sysctl", "-p", str(paths.sysctl_conf_path)), 1, "", "bad sysctl"),
                    ("sysctl", "--system"): CommandResult(("sysctl", "--system"), 0, "", ""),
                    ("sysctl", "-w", "net.ipv4.ip_forward=0"): CommandResult(("sysctl", "-w", "net.ipv4.ip_forward=0"), 0, "", ""),
                }
            )
            failing_adapter = SystemAdapter(runner=failing_runner, paths=paths)
            with self.assertRaises(ExecutionError):
                failing_adapter.apply_sysctl(enable_ipv6=False)
            self.assertFalse(paths.sysctl_conf_path.exists())
            self.assertIn(("sysctl", "--system"), [c.args for c in failing_runner.calls])
            self.assertIn(("sysctl", "-w", "net.ipv4.ip_forward=0"), [c.args for c in failing_runner.calls])

    def test_apply_and_restore_sysctl_existing_file_and_failure_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.sysctl_conf_path.parent.mkdir(parents=True, exist_ok=True)
            paths.sysctl_conf_path.write_text("net.ipv4.ip_forward = 0\n", encoding="utf-8")

            runner = MockRunner()
            runner.set_response(
                ("sysctl", "-n", "net.ipv4.ip_forward"),
                CommandResult(("sysctl", "-n", "net.ipv4.ip_forward"), 0, "0\n", ""),
            )
            runner.queue_responses(
                ("sysctl", "-p", str(paths.sysctl_conf_path)),
                [
                    CommandResult(("sysctl", "-p", str(paths.sysctl_conf_path)), 1, "", "apply error"),
                    CommandResult(("sysctl", "-p", str(paths.sysctl_conf_path)), 0, "", ""),
                ],
            )
            adapter = SystemAdapter(runner=runner, paths=paths)
            with self.assertRaises(ExecutionError):
                adapter.apply_sysctl(enable_ipv6=False)

            self.assertEqual(paths.sysctl_conf_path.read_text(encoding="utf-8"), "net.ipv4.ip_forward = 0\n")
            self.assertEqual(
                [c.args for c in runner.calls if c.args[:2] == ("sysctl", "-p")],
                [
                    ("sysctl", "-p", str(paths.sysctl_conf_path)),
                    ("sysctl", "-p", str(paths.sysctl_conf_path)),
                ],
            )

    def test_service_lifecycle_and_all_four_restore_combinations(self) -> None:
        runner = MockRunner(
            responses={
                ("systemctl", "enable", "--now", "wg-quick@wg0"): CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 0),
                ("systemctl", "disable", "--now", "wg-quick@wg0"): CommandResult(("systemctl", "disable", "--now", "wg-quick@wg0"), 0),
                ("systemctl", "stop", "wg-quick@wg0"): CommandResult(("systemctl", "stop", "wg-quick@wg0"), 0),
                ("systemctl", "enable", "wg-quick@wg0"): CommandResult(("systemctl", "enable", "wg-quick@wg0"), 0),
                ("systemctl", "disable", "wg-quick@wg0"): CommandResult(("systemctl", "disable", "wg-quick@wg0"), 0),
                ("systemctl", "start", "wg-quick@wg0"): CommandResult(("systemctl", "start", "wg-quick@wg0"), 0),
                ("wg-quick", "down", "wg0"): CommandResult(("wg-quick", "down", "wg0"), 0),
            }
        )
        adapter = SystemAdapter(runner=runner)

        # Direct helpers
        adapter.enable_and_start_service("wg0")
        adapter.stop_and_disable_service("wg0")
        runner.set_response(("systemctl", "is-active", "wg-quick@wg0"), CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 0, "active\n"))
        adapter.stop_interface("wg0")
        runner.set_response(("systemctl", "is-active", "wg-quick@wg0"), CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 3, "inactive\n"))
        adapter.stop_interface("wg0")
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "enable", "--now", "wg-quick@wg0"),
                ("systemctl", "disable", "--now", "wg-quick@wg0"),
                ("systemctl", "is-active", "wg-quick@wg0"),
                ("systemctl", "stop", "wg-quick@wg0"),
                ("systemctl", "is-active", "wg-quick@wg0"),
                ("wg-quick", "down", "wg0"),
            ],
        )

        # Combination 1: (True, True) -> enable --now
        runner.calls.clear()
        adapter.restore_service_state("wg0", was_enabled=True, was_up=True)
        self.assertEqual([c.args for c in runner.calls], [("systemctl", "enable", "--now", "wg-quick@wg0")])

        # Combination 2: (True, False) when currently down -> ONLY enable, NEVER --now or start
        runner.calls.clear()
        runner.set_response(("systemctl", "is-active", "wg-quick@wg0"), CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 3, "inactive\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 1))
        runner.set_response(("ip", "link", "show", "wg0"), CommandResult(("ip", "link", "show", "wg0"), 1))
        adapter.restore_service_state("wg0", was_enabled=True, was_up=False)
        cmds_2a = [c.args for c in runner.calls]
        self.assertIn(("systemctl", "enable", "wg-quick@wg0"), cmds_2a)
        self.assertNotIn(("systemctl", "enable", "--now", "wg-quick@wg0"), cmds_2a)
        self.assertNotIn(("systemctl", "start", "wg-quick@wg0"), cmds_2a)

        # Combination 2b: (True, False) when currently active -> stop + enable (NEVER --now / start)
        runner.calls.clear()
        runner.set_response(("systemctl", "is-active", "wg-quick@wg0"), CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 0, "active\n"))
        adapter.restore_service_state("wg0", was_enabled=True, was_up=False)
        cmds_2b = [c.args for c in runner.calls]
        self.assertEqual(
            cmds_2b,
            [
                ("systemctl", "is-active", "wg-quick@wg0"),
                ("systemctl", "stop", "wg-quick@wg0"),
                ("systemctl", "enable", "wg-quick@wg0"),
            ],
        )

        # Combination 3: (False, True) when currently enabled & down -> disable + start (no enable --now)
        runner.calls.clear()
        runner.set_response(("systemctl", "is-enabled", "wg-quick@wg0"), CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 0, "enabled\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 1))
        runner.set_response(("ip", "link", "show", "wg0"), CommandResult(("ip", "link", "show", "wg0"), 1))
        adapter.restore_service_state("wg0", was_enabled=False, was_up=True)
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "is-enabled", "wg-quick@wg0"),
                ("systemctl", "disable", "wg-quick@wg0"),
                ("wg", "show", "wg0"),
                ("ip", "link", "show", "wg0"),
                ("systemctl", "start", "wg-quick@wg0"),
            ],
        )

        # Combination 4: (False, False) when enabled -> disable --now, then verify interface is down
        runner.calls.clear()
        runner.set_response(("systemctl", "is-enabled", "wg-quick@wg0"), CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 0, "enabled\n"))
        adapter.restore_service_state("wg0", was_enabled=False, was_up=False)
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "is-enabled", "wg-quick@wg0"),
                ("systemctl", "disable", "--now", "wg-quick@wg0"),
                ("wg", "show", "wg0"),
                ("ip", "link", "show", "wg0"),
            ],
        )

        # Combination 4b: (False, False) when disabled and up outside systemd -> wg-quick down
        runner.calls.clear()
        runner.set_response(("systemctl", "is-enabled", "wg-quick@wg0"), CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 1, "disabled\n"))
        runner.set_response(("systemctl", "is-active", "wg-quick@wg0"), CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 3, "inactive\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n"))
        adapter.restore_service_state("wg0", was_enabled=False, was_up=False)
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "is-enabled", "wg-quick@wg0"),
                ("systemctl", "is-active", "wg-quick@wg0"),
                ("wg", "show", "wg0"),
                ("wg-quick", "down", "wg0"),
            ],
        )

        # Combination 4c: (False, False) when enabled AND still up outside systemd -> disable --now + wg-quick down
        runner.calls.clear()
        runner.set_response(("systemctl", "is-enabled", "wg-quick@wg0"), CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 0, "enabled\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n"))
        adapter.restore_service_state("wg0", was_enabled=False, was_up=False)
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "is-enabled", "wg-quick@wg0"),
                ("systemctl", "disable", "--now", "wg-quick@wg0"),
                ("wg", "show", "wg0"),
                ("wg-quick", "down", "wg0"),
            ],
        )

    def test_run_wg_syncconf_validation_and_execution(self) -> None:
        runner = MockRunner(
            responses={
                ("wg", "syncconf", "wg0", "/tmp/.wg0.syncconf.abcd.tmp"): CommandResult(
                    ("wg", "syncconf", "wg0", "/tmp/.wg0.syncconf.abcd.tmp"),
                    0,
                )
            }
        )
        adapter = SystemAdapter(runner=runner)

        res = adapter.run_wg_syncconf("wg0", "/tmp/.wg0.syncconf.abcd.tmp")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(runner.calls[0].args, ("wg", "syncconf", "wg0", "/tmp/.wg0.syncconf.abcd.tmp"))

        res_path = adapter.run_wg_syncconf("wg0", Path("/tmp/.wg0.syncconf.abcd.tmp"))
        self.assertEqual(res_path.returncode, 0)
        self.assertEqual(runner.calls[1].args, ("wg", "syncconf", "wg0", "/tmp/.wg0.syncconf.abcd.tmp"))

        for bad_path in ("", "   ", "/tmp/dir/", "-flag", "/tmp/bad\n", "/tmp/bad\x00", ".", "/tmp/.."):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(ValidationError):
                    adapter.run_wg_syncconf("wg0", bad_path)

        with self.assertRaises(ValidationError):
            adapter.run_wg_syncconf("../wg0", "/tmp/.wg0.syncconf.abcd.tmp")


if __name__ == "__main__":
    unittest.main()
