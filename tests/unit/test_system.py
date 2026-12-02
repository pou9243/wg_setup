"""Unit tests for wg_setup.system command runners, paths, and OS/runtime adapters."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import FrozenInstanceError, dataclass
import errno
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
    get_os_family,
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
        self.assertEqual(
            paths.sshd_socket_units,
            (
                Path("/etc/systemd/system/sshd.socket"),
                Path("/usr/lib/systemd/system/sshd.socket"),
                Path("/lib/systemd/system/sshd.socket"),
            ),
        )
        self.assertEqual(paths.sshd_socket_d, Path("/etc/systemd/system/sshd.socket.d"))
        self.assertEqual(
            paths.sockets_target_wants_sshd,
            Path("/etc/systemd/system/sockets.target.wants/sshd.socket"),
        )
        self.assertEqual(paths.nftables_conf, Path("/etc/nftables.conf"))
        self.assertEqual(paths.nftables_sysconfig_conf, Path("/etc/sysconfig/nftables.conf"))
        self.assertEqual(paths.firewalld_dir, Path("/etc/firewalld"))
        self.assertEqual(paths.iptables_init, Path("/usr/libexec/iptables/iptables.init"))
        self.assertEqual(paths.ip6tables_init, Path("/usr/libexec/iptables/ip6tables.init"))
        self.assertEqual(paths.selinux_enforce, Path("/sys/fs/selinux/enforce"))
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
            self.assertEqual(
                paths.sshd_socket_units,
                (
                    root / "etc/systemd/system/sshd.socket",
                    root / "usr/lib/systemd/system/sshd.socket",
                    root / "lib/systemd/system/sshd.socket",
                ),
            )
            self.assertEqual(paths.sshd_socket_d, root / "etc/systemd/system/sshd.socket.d")
            self.assertEqual(
                paths.sockets_target_wants_sshd,
                root / "etc/systemd/system/sockets.target.wants/sshd.socket",
            )
            self.assertEqual(paths.nftables_conf, root / "etc/nftables.conf")
            self.assertEqual(paths.nftables_sysconfig_conf, root / "etc/sysconfig/nftables.conf")
            self.assertEqual(paths.firewalld_dir, root / "etc/firewalld")
            self.assertEqual(paths.iptables_init, root / "usr/libexec/iptables/iptables.init")
            self.assertEqual(paths.ip6tables_init, root / "usr/libexec/iptables/ip6tables.init")
            self.assertEqual(paths.selinux_enforce, root / "sys/fs/selinux/enforce")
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
        for rhel_id in ("rhel", "rocky", "almalinux", "ol", "centos"):
            self.assertEqual(SUPPORTED_OS_VERSIONS[rhel_id], frozenset({"9", "10"}))
        self.assertNotIn("fedora", SUPPORTED_OS_VERSIONS)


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
        self.assertIsNone(ctx_err.exception.__cause__)

        def raise_valerror(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise ValueError(f"bad value {secret}")

        runner_val = SubprocessCommandRunner(subprocess_run=raise_valerror)
        with self.assertRaises(ExecutionError) as ctx_val:
            runner_val.run(["wg", "pubkey"], input_text=secret, redact_input=True)
        self.assertNotIn(secret, str(ctx_val.exception))
        self.assertIn(REDACTED_VALUE, str(ctx_val.exception))
        self.assertIsNone(ctx_val.exception.__cause__)

    def test_subprocess_error_redaction_cause_suppression_and_ascii_sanitization(self) -> None:
        secret = "SUBPROC_SECRET_TOKEN_98765"

        def raise_timeout(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(
                cmd=["wg", "pubkey"],
                timeout=5,
                output=f"partial stdout {secret}\x1b[31m\ufffd".encode("utf-8"),
                stderr=f"PrivateKey = {secret}\n\x00한글",
            )

        runner_to = SubprocessCommandRunner(subprocess_run=raise_timeout)
        with self.assertRaises(ExecutionError) as ctx_to:
            runner_to.run(["wg", "pubkey"], input_text=secret, redact_input=True)
        msg_to = str(ctx_to.exception)
        self.assertNotIn(secret, msg_to)
        self.assertIn(REDACTED_VALUE, msg_to)
        self.assertIsNone(ctx_to.exception.__cause__)
        self.assertTrue(msg_to.isascii())
        self.assertTrue(all(0x20 <= ord(ch) < 0x7F for ch in msg_to))

        def raise_called(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.CalledProcessError(
                returncode=2,
                cmd=["wg", "pubkey"],
                output=f"stdout leak {secret}",
                stderr=f"err \x1b[31m{secret}\x1b[0m \ufffd".encode("utf-8"),
            )

        runner_cpe = SubprocessCommandRunner(subprocess_run=raise_called)
        with self.assertRaises(ExecutionError) as ctx_cpe:
            runner_cpe.run(["wg", "pubkey"], input_text=secret, redact_input=True)
        msg_cpe = str(ctx_cpe.exception)
        self.assertNotIn(secret, msg_cpe)
        self.assertIn(REDACTED_VALUE, msg_cpe)
        self.assertIsNone(ctx_cpe.exception.__cause__)
        self.assertTrue(msg_cpe.isascii())
        self.assertTrue(all(0x20 <= ord(ch) < 0x7F for ch in msg_cpe))

        # Non-redacted SubprocessError retains __cause__ and still sanitizes to 7-bit ASCII.
        with self.assertRaises(ExecutionError) as ctx_plain:
            runner_cpe.run(["wg", "pubkey"], redact_input=False)
        self.assertIsInstance(ctx_plain.exception.__cause__, subprocess.CalledProcessError)
        self.assertTrue(str(ctx_plain.exception).isascii())
        self.assertTrue(all(0x20 <= ord(ch) < 0x7F for ch in str(ctx_plain.exception)))

        # Non-zero exit code stderr with ANSI escape sequences, \ufffd, and non-ASCII is sanitized.
        def fake_non_ascii_fail(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr="\x1b[31merror:\x1b[0m invalid \ufffd token 한글 \x07\x7f\x85\n",
            )

        runner_ascii = SubprocessCommandRunner(subprocess_run=fake_non_ascii_fail)
        with self.assertRaises(ExecutionError) as ctx_ascii:
            runner_ascii.run(["wg", "show", "wg0"], check=True)
        err_msg = str(ctx_ascii.exception)
        self.assertTrue(err_msg.isascii())
        self.assertTrue(all(0x20 <= ord(ch) < 0x7F for ch in err_msg))
        self.assertIn("error: invalid", err_msg)
        self.assertNotIn("\x1b", err_msg)
        self.assertNotIn("\ufffd", err_msg)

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

        # Mutating commands (including dangerous flags/forms on read-only binaries) are never delegated.
        mutating_cmds = [
            ["wg", "syncconf", "wg0", "/tmp/.wg0.tmp"],
            ["systemctl", "enable", "--now", "wg-quick@wg0"],
            ["ip", "route", "add", "10.9.0.0/24", "dev", "wg0"],
            ["sysctl", "-n", "-w", "net.ipv4.ip_forward=1"],
            ["sysctl", "-n", "net.ipv4.ip_forward=1"],
            ["sysctl", "-n", "-f", "/tmp/x"],
            ["sysctl", "-n", "--file", "/tmp/x"],
            ["sysctl", "-n", "-nw", "k=1"],
            ["sysctl", "-n", "-np", "/tmp/x"],
            ["sysctl", "-n", "-nf", "/tmp/x"],
            ["sysctl", "-n", "-p/tmp/x"],
            ["sysctl", "-n", "-f/tmp/x"],
            ["ss", "-K", "dport", "=", "22"],
            ["ss", "-tK"],
            ["ss", "-D", "/tmp/d"],
            ["ss", "-F", "/tmp/f"],
            ["ss", "--kill"],
            ["ss", "--diag=/tmp/d"],
            ["ss", "--filter=/tmp/f"],
            ["iptables-save", "-f", "/tmp/rules"],
            ["iptables-save", "-f/tmp/r"],
            ["iptables-save", "--file=/tmp/r"],
            ["iptables-save", "-M/tmp/mod"],
            ["iptables-save", "--modprobe=/tmp/mod"],
            ["ip6tables-save", "-f/tmp/r"],
            ["nft", "list", "ruleset", ";", "flush", "ruleset"],
            ["nft", "list", "ruleset;flush"],
        ]
        prev_delegate_calls = len(delegate.calls)
        prev_recorded_len = len(runner.recorded_commands)
        for cmd in mutating_cmds:
            runner.run(cmd)
        self.assertEqual(len(delegate.calls), prev_delegate_calls)
        self.assertEqual(len(runner.recorded_commands) - prev_recorded_len, len(mutating_cmds))
        self.assertIn("[DRY-RUN] sysctl -n net.ipv4.ip_forward=1", runner.recorded_commands)
        self.assertIn("[DRY-RUN] sysctl -n -p/tmp/x", runner.recorded_commands)
        self.assertIn("[DRY-RUN] ss -tK", runner.recorded_commands)
        self.assertIn("[DRY-RUN] iptables-save -f/tmp/r", runner.recorded_commands)
        self.assertIn("[DRY-RUN] ip6tables-save -f/tmp/r", runner.recorded_commands)
        self.assertIn("[DRY-RUN] nft list ruleset ';' flush ruleset", runner.recorded_commands)

        # ufw --version is a safe read-only probe and IS delegated.
        delegate.set_response(["ufw", "--version"], CommandResult(("ufw", "--version"), 0, "ufw 0.36.2\n", ""))
        ufw_ver = runner.run(["ufw", "--version"])
        self.assertEqual(ufw_ver.stdout, "ufw 0.36.2\n")
        self.assertEqual(len(delegate.calls), prev_delegate_calls + 1)

        # which() resolution order: which_map (including explicit None) -> read_delegate -> None.
        self.assertIsNone(runner.which("qrencode"))
        self.assertEqual(runner.which("nft"), "/usr/sbin/nft")
        self.assertEqual(runner.which("wg"), "/usr/bin/wg")
        self.assertIsNone(runner.which("unknown"))

    def test_wg_pubkey_delegation_and_which_map_boundaries(self) -> None:
        # 1. Present read_delegate delegates ("wg", "pubkey") when input_text is provided.
        delegate = MockRunner(
            responses={("wg", "pubkey"): CommandResult(("wg", "pubkey"), 0, "DERIVED_PUB\n", "")}
        )
        dry = DryRunCommandRunner(read_delegate=delegate)
        res = dry.run(["wg", "pubkey"], input_text="SECRET_PRIV\n", redact_input=True)
        self.assertEqual(res.stdout, "DERIVED_PUB\n")
        self.assertEqual(dry.recorded_commands, [])
        self.assertEqual(len(delegate.calls), 1)

        # 2. Propagates WgEnvironmentError from read_delegate.
        missing_delegate = MockRunner(
            responses={("wg", "pubkey"): WgEnvironmentError("Required command not found: wg.")}
        )
        dry_missing = DryRunCommandRunner(read_delegate=missing_delegate)
        with self.assertRaises(WgEnvironmentError):
            dry_missing.run(["wg", "pubkey"], input_text="SECRET_PRIV\n", redact_input=True)

        # 3. which_map={"wg": None} fails with WgEnvironmentError without invoking delegate or recording.
        delegate_blocked = MockRunner(
            responses={("wg", "pubkey"): CommandResult(("wg", "pubkey"), 0, "DERIVED_PUB\n", "")}
        )
        dry_none = DryRunCommandRunner(read_delegate=delegate_blocked, which_map={"wg": None})
        with self.assertRaises(WgEnvironmentError) as ctx_none:
            dry_none.run(["wg", "pubkey"], input_text="SECRET_PRIV\n", redact_input=True)
        self.assertEqual(ctx_none.exception.exit_code, ExitCode.ENV_ERROR)
        self.assertEqual(delegate_blocked.calls, [])
        self.assertEqual(dry_none.recorded_commands, [])

        # 4. input_text=None or extra args ("wg", "pubkey", "extra") are NOT delegated and ARE recorded.
        dry.run(["wg", "pubkey"], input_text=None)
        dry.run(["wg", "pubkey", "extra"], input_text="SECRET_PRIV\n", redact_input=True)
        self.assertEqual(
            dry.recorded_commands,
            ["[DRY-RUN] wg pubkey", "[DRY-RUN] wg pubkey extra"],
        )
        self.assertIsNone(dry.recorded_calls[1].input_text)
        self.assertEqual(len(delegate.calls), 1)

        # 5. readonly_prefixes=() disables wg pubkey delegation, whereas [("wg", "pubkey")] enables it.
        dry_empty_prefixes = DryRunCommandRunner(read_delegate=delegate, readonly_prefixes=())
        dry_empty_prefixes.run(["wg", "pubkey"], input_text="SECRET_PRIV\n", redact_input=True)
        self.assertEqual(dry_empty_prefixes.recorded_commands, ["[DRY-RUN] wg pubkey"])
        self.assertEqual(len(delegate.calls), 1)

        dry_explicit = DryRunCommandRunner(read_delegate=delegate, readonly_prefixes=[("wg", "pubkey")])
        res_explicit = dry_explicit.run(["wg", "pubkey"], input_text="SECRET_PRIV\n", redact_input=True)
        self.assertEqual(res_explicit.stdout, "DERIVED_PUB\n")
        self.assertEqual(dry_explicit.recorded_commands, [])
        self.assertEqual(len(delegate.calls), 2)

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

    def test_firewall_cmd_readonly_arg_order_getenforce_and_blocked_commands(self) -> None:
        self.assertIn(("getenforce",), _DEFAULT_READONLY_PREFIXES)
        self.assertFalse(any(p[0] == "firewall-cmd" for p in _DEFAULT_READONLY_PREFIXES))

        delegate = MockRunner(default_returncode=0)
        delegate.set_response(["getenforce"], CommandResult(("getenforce",), 0, "Enforcing\n", ""))
        runner = DryRunCommandRunner(read_delegate=delegate)

        # getenforce delegates by default.
        res_enf = runner.run(["getenforce"])
        self.assertEqual(res_enf.stdout, "Enforcing\n")
        self.assertEqual(runner.recorded_commands, [])
        self.assertEqual(len(delegate.calls), 1)

        # Read-only firewall-cmd forms (including modifiers before/after inspection flags).
        readonly_fw_cmds = [
            ["firewall-cmd", "--state"],
            ["firewall-cmd", "--version"],
            ["firewall-cmd", "--get-default-zone"],
            ["firewall-cmd", "--get-active-zones"],
            ["firewall-cmd", "--get-zones"],
            ["firewall-cmd", "--get-policies"],
            ["firewall-cmd", "--list-all"],
            ["firewall-cmd", "--zone=public", "--list-all"],
            ["firewall-cmd", "--zone", "public", "--list-ports"],
            ["firewall-cmd", "--permanent", "--zone=public", "--list-rich-rules"],
            ["firewall-cmd", "--quiet", "--state"],
            ["firewall-cmd", "--get-zone-of-interface=eth0"],
            ["firewall-cmd", "--get-zone-of-interface", "eth0"],
            ["firewall-cmd", "--info-zone=public"],
            ["firewall-cmd", "--info-zone", "public"],
            ["firewall-cmd", "--permanent", "--info-policy=wg0-forward"],
            ["firewall-cmd", "--policy", "wg0-forward", "--info-policy", "wg0-forward"],
            ["firewall-cmd", "--zone=public", "--query-masquerade"],
            ["firewall-cmd", "--permanent", "--query-forward"],
            ["firewall-cmd", "--query-panic"],
            ["firewall-cmd", "--query-lockdown"],
            ["firewall-cmd", "--zone=public", "--query-service=ssh"],
            ["firewall-cmd", "--permanent", "--zone", "public", "--query-port", "51820/udp"],
            [
                "firewall-cmd",
                "--permanent",
                "--zone=public",
                '--query-rich-rule=rule priority="-32768" port port="22" protocol="tcp" accept',
            ],
            [
                "firewall-cmd",
                "--zone",
                "public",
                "--query-rich-rule",
                'rule priority="-32768" port port="22" protocol="tcp" accept',
            ],
        ]
        for cmd in readonly_fw_cmds:
            with self.subTest(readonly_cmd=cmd):
                prev_calls = len(delegate.calls)
                runner.run(cmd)
                self.assertEqual(len(delegate.calls), prev_calls + 1)
                self.assertEqual(runner.recorded_commands, [])

        # Mutating, malformed, modifier-only, and strictly blocked commands are NEVER delegated.
        blocked_cmds = [
            ["firewall-cmd"],
            ["firewall-cmd", "--permanent"],
            ["firewall-cmd", "--permanent", "--zone=public"],
            ["firewall-cmd", "--zone=public"],
            ["firewall-cmd", "--policy", "wg0-forward"],
            ["firewall-cmd", "--reload"],
            ["firewall-cmd", "--complete-reload"],
            ["firewall-cmd", "--runtime-to-permanent"],
            ["firewall-cmd", "--check-config"],
            ["firewall-cmd", "--direct", "--get-all-rules"],
            ["firewall-cmd", "--offline", "--list-all"],
            ["firewall-cmd", "--panic-on"],
            ["firewall-cmd", "--panic-off"],
            ["firewall-cmd", "--lockdown-on"],
            ["firewall-cmd", "--lockdown-off"],
            ["firewall-cmd", "--permanent", "--add-port=51820/udp"],
            ["firewall-cmd", "--zone=public", "--add-rich-rule=rule family=ipv4 accept"],
            ["firewall-cmd", "--remove-service=ssh"],
            ["firewall-cmd", "--new-zone=wg0", "--permanent"],
            ["firewall-cmd", "--delete-policy=wg0-fwd", "--permanent"],
            ["firewall-cmd", "--set-default-zone=drop"],
            ["firewall-cmd", "--change-interface=eth0", "--zone=drop"],
            ["firewall-cmd", "--enable-panic"],
            ["firewall-cmd", "--disable-panic"],
            ["firewall-cmd", "--state", "--reload"],
            ["firewall-cmd", "--state=1"],
            ["firewall-cmd", "--list-all=1"],
            ["firewall-cmd", "--permanent=1", "--state"],
            ["firewall-cmd", "--zone=", "--state"],
            ["firewall-cmd", "--zone", "--state"],
            ["firewall-cmd", "--zone=-bad", "--state"],
            ["firewall-cmd", "--get-zone-of-interface="],
            ["firewall-cmd", "--get-zone-of-interface", "--state"],
            ["firewall-cmd", "--info-zone=-bad"],
            ["firewall-cmd", "--query-masquerade=yes"],
            ["firewall-cmd", "--query-forward=1"],
            ["firewall-cmd", "--query-service="],
            ["firewall-cmd", "--query-service=--reload"],
            ["firewall-cmd", "--query-service", "--add-service=http"],
            ["firewall-cmd", "--state", ";", "id"],
            ["firewall-cmd", "--list-all;id"],
            ["firewall-cmd", "-q", "--state"],
            ["firewall-cmd", "--unknown-flag"],
            ["firewall-cmd", "public"],
            ["firewall-offline-cmd", "--add-port=51820/udp"],
            ["firewall-offline-cmd", "--list-all"],
            ["restorecon", "-R", "/etc/wireguard"],
            ["dnf", "install", "-y", "-q", "wireguard-tools"],
            ["apt-get", "update", "-qq"],
        ]
        prev_delegate_calls = len(delegate.calls)
        for cmd in blocked_cmds:
            with self.subTest(blocked_cmd=cmd):
                before_rec = len(runner.recorded_commands)
                runner.run(cmd)
                self.assertEqual(len(delegate.calls), prev_delegate_calls)
                self.assertEqual(len(runner.recorded_commands), before_rec + 1)

        # Custom readonly_prefixes=() blocks firewall-cmd and getenforce too.
        custom_empty = DryRunCommandRunner(read_delegate=delegate, readonly_prefixes=())
        custom_empty.run(["firewall-cmd", "--state"])
        custom_empty.run(["getenforce"])
        self.assertEqual(len(delegate.calls), prev_delegate_calls)
        self.assertEqual(
            custom_empty.recorded_commands,
            ["[DRY-RUN] firewall-cmd --state", "[DRY-RUN] getenforce"],
        )

        # Custom readonly_prefixes=[("firewall-cmd",)] permits safe firewall-cmd but still blocks --reload.
        custom_fw = DryRunCommandRunner(read_delegate=delegate, readonly_prefixes=[("firewall-cmd",)])
        custom_fw.run(["firewall-cmd", "--zone=public", "--list-all"])
        self.assertEqual(len(delegate.calls), prev_delegate_calls + 1)
        custom_fw.run(["firewall-cmd", "--reload"])
        self.assertEqual(len(delegate.calls), prev_delegate_calls + 1)
        self.assertEqual(custom_fw.recorded_commands, ["[DRY-RUN] firewall-cmd --reload"])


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

            # Symlink loop (real cycle and explicit ELOOP) fails with ValidationError.
            loop_a = root / "loop_a"
            loop_b = root / "loop_b"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)
            with self.assertRaises(ValidationError):
                adapter.is_system_config_dir(loop_a)

            with mock.patch.object(
                Path,
                "resolve",
                side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links"),
            ):
                with self.assertRaises(ValidationError):
                    adapter.is_system_config_dir(other_dir)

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
                ('ID=debian\nVERSION_ID="12.5"\n', ("debian", "12.5", True)),
                ('ID=rhel\nVERSION_ID="9"\n', ("rhel", "9", True)),
                ('ID=rhel\nVERSION_ID="9.4"\n', ("rhel", "9.4", True)),
                ('ID=rhel\nVERSION_ID="10.0"\n', ("rhel", "10.0", True)),
                ('ID="rocky"\nVERSION_ID="9.3"\n', ("rocky", "9.3", True)),
                ('ID=rocky\nVERSION_ID="10"\n', ("rocky", "10", True)),
                ('ID=almalinux\nVERSION_ID="9.5"\n', ("almalinux", "9.5", True)),
                ('ID=almalinux\nVERSION_ID="10.0"\n', ("almalinux", "10.0", True)),
                ('ID=ol\nVERSION_ID="9.4"\n', ("ol", "9.4", True)),
                ('ID=ol\nVERSION_ID="10"\n', ("ol", "10", True)),
                ('ID=centos\nVERSION_ID="9"\n', ("centos", "9", True)),
                ('ID=centos\nVERSION_ID="10"\n', ("centos", "10", True)),
                ('ID=fedora\nVERSION_ID="40"\n', ("fedora", "40", True)),
                ('ID=fedora\nVERSION_ID="41"\n', ("fedora", "41", True)),
                ('ID=fedora\nVERSION_ID="42.1"\n', ("fedora", "42.1", True)),
            ]
            for content, expected in supported_cases:
                with self.subTest(supported=expected):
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
                ('ID=ubuntu\nVERSION_ID="22.04.1"\n', ("ubuntu", "22.04.1", False)),
                ('ID=debian\nVERSION_ID="11"\n', ("debian", "11", False)),
                ('ID=debian\nVERSION_ID="13"\n', ("debian", "13", False)),
                ('ID=rhel\nVERSION_ID="8"\n', ("rhel", "8", False)),
                ('ID=rocky\nVERSION_ID="8.10"\n', ("rocky", "8.10", False)),
                ('ID=almalinux\nVERSION_ID="8.9"\n', ("almalinux", "8.9", False)),
                ('ID=ol\nVERSION_ID="8.10"\n', ("ol", "8.10", False)),
                ('ID=centos\nVERSION_ID="8"\n', ("centos", "8", False)),
                ('ID=rhel\nVERSION_ID="11"\n', ("rhel", "11", False)),
                ('ID=fedora\nVERSION_ID="39"\n', ("fedora", "39", False)),
                ('ID=fedora\nVERSION_ID="rawhide"\n', ("fedora", "rawhide", False)),
                ('ID=fedora\nVERSION_ID="\uff14\uff10"\n', ("fedora", "\uff14\uff10", False)),
                ('ID=fedora\nVERSION_ID="' + ("9" * 5000) + '"\n', ("fedora", "9" * 5000, False)),
                ('ID=alpine\nVERSION_ID="3.19"\n', ("alpine", "3.19", False)),
                ('ID=customel\nID_LIKE="rhel fedora"\nVERSION_ID="9"\n', ("customel", "9", False)),
            ]
            for content, expected in unsupported_cases:
                with self.subTest(unsupported=expected[0] + ":" + expected[1][:12]):
                    paths.os_release.write_text(content, encoding="utf-8")
                    self.assertEqual(adapter.detect_os(), expected)
                    with self.assertRaises(WgEnvironmentError) as ctx_unsup:
                        adapter.require_supported_os()
                    self.assertEqual(ctx_unsup.exception.exit_code, ExitCode.ENV_ERROR)
                    self.assertIn(
                        "Supported OS: Ubuntu 22.04/24.04, Debian 12, "
                        "RHEL/Rocky/AlmaLinux/Oracle Linux/CentOS Stream 9/10, Fedora 40+.",
                        str(ctx_unsup.exception),
                    )

            # Malformed lines, missing VERSION_ID, control chars, ANSI escapes, and non-ASCII os-release.
            paths.os_release.write_text(
                "MALFORMED_NO_EQUALS\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
                encoding="utf-8",
            )
            self.assertEqual(adapter.detect_os(), ("ubuntu", "24.04", True))

            paths.os_release.write_text('ID=ubuntu\nNAME="Ubuntu"\n', encoding="utf-8")
            self.assertEqual(adapter.detect_os(), ("ubuntu", "", False))
            with self.assertRaises(WgEnvironmentError) as ctx_missing_ver:
                adapter.require_supported_os()
            self.assertEqual(ctx_missing_ver.exception.exit_code, ExitCode.ENV_ERROR)

            for weird_os in (
                'ID="arch\ufffd한글"\nVERSION_ID="2026\x1b[31m"\n',
                'ID=ubuntu\nVERSION_ID="24.04\x00"\n',
                'ID="\x1b[31m"\nVERSION_ID="1.0"\n',
            ):
                paths.os_release.write_text(weird_os, encoding="utf-8")
                _, _, is_ok = adapter.detect_os()
                self.assertFalse(is_ok)
                with self.assertRaises(WgEnvironmentError) as ctx_weird:
                    adapter.require_supported_os()
                msg_weird = str(ctx_weird.exception)
                self.assertTrue(msg_weird.isascii())
                self.assertTrue(all(0x20 <= ord(ch) < 0x7F for ch in msg_weird))

            # Non-regular os-release (directory / FIFO) is ignored safely.
            paths.os_release.unlink()
            paths.os_release.mkdir()
            self.assertEqual(adapter.detect_os(), ("", "", False))
            with self.assertRaises(WgEnvironmentError):
                adapter.require_supported_os()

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
    def test_get_os_family_helper_and_adapter_method(self) -> None:
        for os_id, expected_family in (
            ("ubuntu", "debian"),
            ("Ubuntu", "debian"),
            ("debian", "debian"),
            ("rhel", "rhel"),
            ("rocky", "rhel"),
            ("almalinux", "rhel"),
            ("ol", "rhel"),
            ("centos", "rhel"),
            ("fedora", "rhel"),
            ("alpine", "unknown"),
            ("", "unknown"),
            ("ubuntu\n", "unknown"),
        ):
            with self.subTest(os_id=os_id):
                self.assertEqual(get_os_family(os_id), expected_family)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.os_release.parent.mkdir(parents=True, exist_ok=True)
            adapter = SystemAdapter(runner=MockRunner(), paths=paths)
            self.assertEqual(adapter.get_os_family(), "unknown")

            paths.os_release.write_text('ID=rocky\nVERSION_ID="9.4"\n', encoding="utf-8")
            self.assertEqual(adapter.get_os_family(), "rhel")

            paths.os_release.write_text('ID=debian\nVERSION_ID="12"\n', encoding="utf-8")
            self.assertEqual(adapter.get_os_family(), "debian")

    def test_install_packages_validation_dedup_stream_and_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.os_release.parent.mkdir(parents=True, exist_ok=True)
            paths.os_release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n', encoding="utf-8")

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
            adapter = SystemAdapter(runner=runner, paths=paths, geteuid=lambda: 0)

            # Empty package sequence is a no-op
            adapter.install_packages([])
            self.assertEqual(runner.calls, [])

            # Invalid package names rejected
            for bad in ([""], ["-bad"], ["wireguard;rm"], ["pkg\nname"], "wireguard-tools"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValidationError):
                        adapter.install_packages(bad)  # type: ignore[arg-type]

            # Invalid explicit os_id rejected
            for bad_os in ("ubuntu\n", "rhel\x00", 123):
                with self.subTest(bad_os=bad_os):
                    with self.assertRaises(ValidationError):
                        adapter.install_packages(["wireguard-tools"], os_id=bad_os)  # type: ignore[arg-type]

            # Non-root fails immediately with WgEnvironmentError (Exit 3) and zero runner calls.
            nonroot_runner = MockRunner()
            nonroot_adapter = SystemAdapter(runner=nonroot_runner, paths=paths, geteuid=lambda: 1000)
            nonroot_adapter.install_packages([])
            with self.assertRaises(WgEnvironmentError) as nonroot_ctx:
                nonroot_adapter.install_packages(["wireguard-tools"], stderr=io.StringIO())
            self.assertEqual(nonroot_ctx.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertEqual(nonroot_runner.calls, [])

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

            # apt-get update failure raises WgEnvironmentError (Exit 3)
            failing_runner = MockRunner(
                responses={
                    ("apt-get", "update", "-qq"): CommandResult(("apt-get", "update", "-qq"), 100, "", "E: Lock"),
                }
            )
            with self.assertRaises(WgEnvironmentError) as ctx:
                SystemAdapter(runner=failing_runner, paths=paths, geteuid=lambda: 0).install_packages(
                    ["wireguard-tools"], stderr=io.StringIO()
                )
            self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)

            # apt-get install failure raises WgEnvironmentError (Exit 3)
            install_fail_runner = MockRunner(
                responses={
                    ("apt-get", "update", "-qq"): CommandResult(("apt-get", "update", "-qq"), 0, "", ""),
                    ("apt-get", "install", "-y", "-qq", "wireguard-tools"): CommandResult(
                        ("apt-get", "install", "-y", "-qq", "wireguard-tools"), 100, "", "E: Unable to locate package"
                    ),
                }
            )
            with self.assertRaises(WgEnvironmentError) as install_ctx:
                SystemAdapter(runner=install_fail_runner, paths=paths, geteuid=lambda: 0).install_packages(
                    ["wireguard-tools"], stderr=io.StringIO()
                )
            self.assertEqual(install_ctx.exception.exit_code, ExitCode.ENV_ERROR)

            # Missing apt-get (FileNotFoundError) maps to WgEnvironmentError (Exit 3)
            def raise_no_apt(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
                raise FileNotFoundError("apt-get")

            missing_apt_adapter = SystemAdapter(
                runner=SubprocessCommandRunner(subprocess_run=raise_no_apt),
                paths=paths,
                geteuid=lambda: 0,
            )
            with self.assertRaises(WgEnvironmentError) as missing_apt_ctx:
                missing_apt_adapter.install_packages(["wireguard-tools"], stderr=io.StringIO())
            self.assertEqual(missing_apt_ctx.exception.exit_code, ExitCode.ENV_ERROR)

    def test_install_packages_dnf_and_conservative_epel_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)
            paths.os_release.parent.mkdir(parents=True, exist_ok=True)

            # 1) RHEL clones & Fedora success paths use dnf install -y -q with LC_ALL=C and stderr isolation.
            for os_id, os_ver in (("rocky", "9.4"), ("rhel", "9.4"), ("ol", "10"), ("fedora", "41")):
                with self.subTest(success_os=os_id):
                    paths.os_release.write_text(f'ID={os_id}\nVERSION_ID="{os_ver}"\n', encoding="utf-8")
                    runner = MockRunner(
                        responses={
                            ("dnf", "install", "-y", "-q", "wireguard-tools", "qrencode"): CommandResult(
                                ("dnf", "install", "-y", "-q", "wireguard-tools", "qrencode"),
                                0,
                                "Complete!\n",
                                "",
                            ),
                        }
                    )
                    err_buf = io.StringIO()
                    out_buf = io.StringIO()
                    adapter = SystemAdapter(runner=runner, paths=paths, geteuid=lambda: 0)
                    with mock.patch("sys.stdout", out_buf):
                        adapter.install_packages(["wireguard-tools", "qrencode", "wireguard-tools"], stderr=err_buf)
                    self.assertEqual(out_buf.getvalue(), "")
                    self.assertIn("Complete!\n", err_buf.getvalue())
                    self.assertEqual(len(runner.calls), 1)
                    call = runner.calls[0]
                    self.assertEqual(call.args, ("dnf", "install", "-y", "-q", "wireguard-tools", "qrencode"))
                    self.assertEqual(call.env, {"LC_ALL": "C"})
                    self.assertIsNone(call.input_text)
                    self.assertIs(call.stream_to_stderr, err_buf)

            # 2) RHEL/clones failure: conservative EPEL/CRB guidance on stderr, Exit 3, zero repo-enable commands.
            clone_expectations = [
                ("rhel", "9.4", "subscription-manager repos --enable codeready-builder-for-rhel-9"),
                ("rocky", "9.4", "dnf config-manager --set-enabled crb"),
                ("almalinux", "10.0", "dnf config-manager --set-enabled crb"),
                ("centos", "9", "dnf config-manager --set-enabled crb"),
                ("ol", "9.4", "ol9_codeready_builder"),
                ("ol", "10", "oracle-epel-release-el10"),
            ]
            for os_id, os_ver, expected_hint in clone_expectations:
                with self.subTest(clone_fail=f"{os_id}-{os_ver}"):
                    paths.os_release.write_text(f'ID={os_id}\nVERSION_ID="{os_ver}"\n', encoding="utf-8")
                    fail_runner = MockRunner(
                        responses={
                            ("dnf", "install", "-y", "-q", "wireguard-tools"): CommandResult(
                                ("dnf", "install", "-y", "-q", "wireguard-tools"),
                                1,
                                "",
                                "No match for argument: wireguard-tools",
                            ),
                        }
                    )
                    err_buf = io.StringIO()
                    adapter = SystemAdapter(runner=fail_runner, paths=paths, geteuid=lambda: 0)
                    with self.assertRaises(WgEnvironmentError) as ctx:
                        adapter.install_packages(["wireguard-tools"], stderr=err_buf)
                    self.assertEqual(ctx.exception.exit_code, ExitCode.ENV_ERROR)
                    self.assertEqual([c.args for c in fail_runner.calls], [("dnf", "install", "-y", "-q", "wireguard-tools")])
                    guidance = err_buf.getvalue()
                    self.assertTrue(guidance.isascii())
                    self.assertIn(expected_hint, guidance)
                    self.assertIn("EPEL", guidance)
                    self.assertIn("CRB", guidance)
                    self.assertIn("EPEL", str(ctx.exception))
                    self.assertIn("CRB", str(ctx.exception))

            # 3) Explicit os_id override on RHEL clone falls back to <9|10>.
            paths.os_release.write_text('ID=ubuntu\nVERSION_ID="24.04"\n', encoding="utf-8")
            override_runner = MockRunner(
                responses={
                    ("dnf", "install", "-y", "-q", "qrencode"): CommandResult(
                        ("dnf", "install", "-y", "-q", "qrencode"), 1, "", "Error: Unable to find a match"
                    ),
                }
            )
            err_override = io.StringIO()
            with self.assertRaises(WgEnvironmentError):
                SystemAdapter(runner=override_runner, paths=paths, geteuid=lambda: 0).install_packages(
                    ["qrencode"], stderr=err_override, os_id="rhel"
                )
            self.assertIn("<9|10>", err_override.getvalue())

            # 4) Fedora failure: omit ALL EPEL/CRB mentions from both stderr and exception.
            paths.os_release.write_text('ID=fedora\nVERSION_ID="41"\n', encoding="utf-8")
            fed_runner = MockRunner(
                responses={
                    ("dnf", "install", "-y", "-q", "wireguard-tools"): CommandResult(
                        ("dnf", "install", "-y", "-q", "wireguard-tools"), 1, "", "Metadata download failed"
                    ),
                }
            )
            fed_err = io.StringIO()
            with self.assertRaises(WgEnvironmentError) as fed_ctx:
                SystemAdapter(runner=fed_runner, paths=paths, geteuid=lambda: 0).install_packages(
                    ["wireguard-tools"], stderr=fed_err
                )
            self.assertEqual(fed_ctx.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertNotIn("epel", fed_err.getvalue().lower())
            self.assertNotIn("crb", fed_err.getvalue().lower())
            self.assertNotIn("epel", str(fed_ctx.exception).lower())
            self.assertNotIn("crb", str(fed_ctx.exception).lower())

            # 5) Missing dnf binary maps to WgEnvironmentError (Exit 3).
            def raise_no_dnf(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
                raise FileNotFoundError("dnf")

            missing_dnf_adapter = SystemAdapter(
                runner=SubprocessCommandRunner(subprocess_run=raise_no_dnf),
                paths=paths,
                geteuid=lambda: 0,
            )
            with self.assertRaises(WgEnvironmentError) as missing_dnf_ctx:
                missing_dnf_adapter.install_packages(["wireguard-tools"], stderr=io.StringIO())
            self.assertEqual(missing_dnf_ctx.exception.exit_code, ExitCode.ENV_ERROR)

            # 6) Unknown OS fails with WgEnvironmentError (Exit 3) without running any command.
            paths.os_release.write_text('ID=alpine\nVERSION_ID="3.19"\n', encoding="utf-8")
            unk_runner = MockRunner()
            with self.assertRaises(WgEnvironmentError) as unk_ctx:
                SystemAdapter(runner=unk_runner, paths=paths, geteuid=lambda: 0).install_packages(
                    ["wireguard-tools"], stderr=io.StringIO()
                )
            self.assertEqual(unk_ctx.exception.exit_code, ExitCode.ENV_ERROR)
            self.assertEqual(unk_runner.calls, [])

    def test_selinux_detection_and_restore_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = SystemPaths.under_root(root)

            # 1) is_selinux_enabled via getenforce (Enforcing/Permissive -> True, Disabled -> False)
            for out, expected in (("Enforcing\n", True), ("Permissive\n", True), ("Disabled\n", False)):
                runner = MockRunner(
                    responses={("getenforce",): CommandResult(("getenforce",), 0, out, "")}
                )
                adapter = SystemAdapter(runner=runner, paths=paths)
                self.assertEqual(adapter.is_selinux_enabled(), expected)
                self.assertEqual(runner.calls[0].env, {"LC_ALL": "C"})

            # 2) Fallback to sysfs selinux_enforce when getenforce is missing/fails
            paths.selinux_enforce.parent.mkdir(parents=True, exist_ok=True)
            missing_getenforce = MockRunner(
                responses={("getenforce",): WgEnvironmentError("getenforce missing")}
            )
            fallback_adapter = SystemAdapter(runner=missing_getenforce, paths=paths)
            self.assertFalse(fallback_adapter.is_selinux_enabled())

            paths.selinux_enforce.write_text("1\n", encoding="utf-8")
            self.assertTrue(fallback_adapter.is_selinux_enabled())
            paths.selinux_enforce.write_text("0\n", encoding="utf-8")
            self.assertTrue(fallback_adapter.is_selinux_enabled())
            paths.selinux_enforce.write_text("invalid\n", encoding="utf-8")
            self.assertFalse(fallback_adapter.is_selinux_enabled())

            # ExecutionError from getenforce also falls back to selinux_enforce
            exec_err_getenforce = MockRunner(
                responses={("getenforce",): ExecutionError("getenforce timed out")},
                which_map={"restorecon": "/usr/sbin/restorecon"},
            )
            exec_err_adapter = SystemAdapter(runner=exec_err_getenforce, paths=paths)
            paths.selinux_enforce.write_text("1\n", encoding="utf-8")
            self.assertTrue(exec_err_adapter.is_selinux_enabled())
            paths.selinux_enforce.unlink()
            self.assertFalse(exec_err_adapter.is_selinux_enabled())

            # 3) restore_selinux_context skips immediately when system_mode=False or DryRunCommandRunner
            real_file = root / "etc/wireguard/wg0.conf"
            real_file.parent.mkdir(parents=True, exist_ok=True)
            real_file.write_text("[Interface]\n", encoding="utf-8")
            symlink_file = root / "etc/wireguard/wg0-link.conf"
            os.symlink(real_file, symlink_file)

            live_runner = MockRunner(
                responses={("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", "")},
                which_map={"restorecon": "/usr/sbin/restorecon"},
                default_returncode=0,
            )
            live_adapter = SystemAdapter(runner=live_runner, paths=paths)

            self.assertFalse(live_adapter.restore_selinux_context([real_file], system_mode=False))
            self.assertEqual(live_runner.calls, [])

            dry_runner = DryRunCommandRunner(read_delegate=live_runner)
            dry_adapter = SystemAdapter(runner=dry_runner, paths=paths)
            self.assertFalse(dry_adapter.restore_selinux_context([real_file], system_mode=True))
            self.assertEqual(dry_runner.recorded_commands, [])
            self.assertEqual(live_runner.calls, [])

            # 4) ValidationError on invalid targets
            for bad_targets in (
                123,
                b"/etc/wireguard",
                {real_file},
                [""],
                ["   "],
                ["/etc/wireguard\n"],
                ["-R"],
                [123],
            ):
                with self.subTest(bad_targets=bad_targets):
                    with self.assertRaises(ValidationError):
                        live_adapter.restore_selinux_context(bad_targets)  # type: ignore[arg-type]

            # 5) Empty/missing/symlink-only paths return False without running getenforce/restorecon
            self.assertFalse(live_adapter.restore_selinux_context([]))
            self.assertFalse(live_adapter.restore_selinux_context([root / "does-not-exist", symlink_file]))
            self.assertEqual(live_runner.calls, [])

            # 6) Disabled SELinux or missing restorecon returns False without running restorecon
            disabled_runner = MockRunner(
                responses={("getenforce",): CommandResult(("getenforce",), 0, "Disabled\n", "")},
                which_map={"restorecon": "/usr/sbin/restorecon"},
            )
            self.assertFalse(SystemAdapter(runner=disabled_runner, paths=paths).restore_selinux_context(real_file))
            self.assertEqual([c.args for c in disabled_runner.calls], [("getenforce",)])

            no_restorecon_runner = MockRunner(
                responses={("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", "")},
                which_map={"restorecon": None},
            )
            self.assertFalse(SystemAdapter(runner=no_restorecon_runner, paths=paths).restore_selinux_context(real_file))
            self.assertEqual([c.args for c in no_restorecon_runner.calls], [("getenforce",)])

            # 7) Deduplicates, filters symlinks/missing, supports recursive=True/False
            live_runner.calls.clear()
            ok_res = live_adapter.restore_selinux_context(
                [real_file, str(real_file), symlink_file, root / "missing.conf"],
                recursive=True,
                stderr=io.StringIO(),
            )
            self.assertTrue(ok_res)
            self.assertEqual(
                [c.args for c in live_runner.calls],
                [
                    ("getenforce",),
                    ("restorecon", "-R", str(real_file)),
                ],
            )
            self.assertEqual(live_runner.calls[1].env, {"LC_ALL": "C"})

            live_runner.calls.clear()
            nonrec_stderr = io.StringIO()
            ok_nonrec = live_adapter.restore_selinux_context(
                real_file,
                recursive=False,
                stderr=nonrec_stderr,
            )
            self.assertTrue(ok_nonrec)
            self.assertEqual(nonrec_stderr.getvalue(), "")
            self.assertEqual(
                [c.args for c in live_runner.calls],
                [
                    ("getenforce",),
                    ("restorecon", str(real_file)),
                ],
            )
            self.assertEqual(live_runner.calls[1].env, {"LC_ALL": "C"})

            # 8) Non-zero returncode and raised exceptions emit sanitized pure 7-bit ASCII [WARN] without raising
            fail_rc_runner = MockRunner(
                responses={
                    ("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", ""),
                    ("restorecon", str(real_file)): CommandResult(
                        ("restorecon", str(real_file)),
                        1,
                        "",
                        "\x1b[31mrestorecon: fail \ud55c\uae00\x1b[0m\n",
                    ),
                },
                which_map={"restorecon": "/usr/sbin/restorecon"},
            )
            warn_buf = io.StringIO()
            self.assertFalse(
                SystemAdapter(runner=fail_rc_runner, paths=paths).restore_selinux_context(
                    real_file, stderr=warn_buf
                )
            )
            self.assertEqual(
                [c.args for c in fail_rc_runner.calls],
                [("getenforce",), ("restorecon", str(real_file))],
            )
            warn_msg = warn_buf.getvalue()
            self.assertTrue(warn_msg.isascii())
            self.assertIn("[WARN]", warn_msg)
            self.assertIn("restorecon exited with code 1", warn_msg)
            self.assertIn("restorecon: fail", warn_msg)
            self.assertNotIn("\x1b", warn_msg)

            exc_runner = MockRunner(
                responses={
                    ("getenforce",): CommandResult(("getenforce",), 0, "Enforcing\n", ""),
                    ("restorecon", str(real_file)): ExecutionError("boom \ud55c\uae00"),
                },
                which_map={"restorecon": "/usr/sbin/restorecon"},
            )
            warn_exc_buf = io.StringIO()
            self.assertFalse(
                SystemAdapter(runner=exc_runner, paths=paths).restore_selinux_context(
                    real_file, stderr=warn_exc_buf
                )
            )
            self.assertEqual(
                [c.args for c in exc_runner.calls],
                [("getenforce",), ("restorecon", str(real_file))],
            )
            warn_exc_msg = warn_exc_buf.getvalue()
            self.assertTrue(warn_exc_msg.isascii())
            self.assertIn("[WARN]", warn_exc_msg)
            self.assertIn("boom", warn_exc_msg)

            # restore_selinux_context remains non-raising and silent on stderr when getenforce raises ExecutionError
            getenforce_exec_err_runner = MockRunner(
                responses={("getenforce",): ExecutionError("getenforce timed out")},
                which_map={"restorecon": "/usr/sbin/restorecon"},
                default_returncode=0,
            )
            warn_getenforce_buf = io.StringIO()
            self.assertFalse(
                SystemAdapter(runner=getenforce_exec_err_runner, paths=paths).restore_selinux_context(
                    real_file, stderr=warn_getenforce_buf
                )
            )
            self.assertEqual(warn_getenforce_buf.getvalue(), "")
            self.assertEqual([c.args for c in getenforce_exec_err_runner.calls], [("getenforce",)])

            # Sysfs fallback on getenforce ExecutionError succeeds without spurious stderr warning
            paths.selinux_enforce.write_text("1\n", encoding="utf-8")
            getenforce_exec_err_runner.calls.clear()
            warn_fallback_buf = io.StringIO()
            self.assertTrue(
                SystemAdapter(runner=getenforce_exec_err_runner, paths=paths).restore_selinux_context(
                    real_file, stderr=warn_fallback_buf
                )
            )
            self.assertEqual(warn_fallback_buf.getvalue(), "")
            self.assertEqual(
                [c.args for c in getenforce_exec_err_runner.calls],
                [("getenforce",), ("restorecon", str(real_file))],
            )
            paths.selinux_enforce.unlink()

            # Also non-raising if is_selinux_enabled() itself raises ExecutionError
            with mock.patch.object(
                live_adapter, "is_selinux_enabled", side_effect=ExecutionError("probe failed")
            ):
                warn_probe_buf = io.StringIO()
                self.assertFalse(
                    live_adapter.restore_selinux_context(real_file, stderr=warn_probe_buf)
                )
                self.assertTrue(warn_probe_buf.getvalue().isascii())
                self.assertIn("[WARN]", warn_probe_buf.getvalue())
                self.assertIn("probe failed", warn_probe_buf.getvalue())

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

            # Post-open OSError and short/zero write in _safe_write_text/_safe_read_text/_safe_unlink map to ExecutionError.
            safe_file = root / "write_err.conf"
            with mock.patch("wg_setup.system.os.write", side_effect=OSError(errno.ENOSPC, "No space")):
                with self.assertRaises(ExecutionError):
                    adapter._safe_write_text(safe_file, "abc")
            with mock.patch("wg_setup.system.os.write", return_value=0):
                with self.assertRaises(ExecutionError):
                    adapter._safe_write_text(safe_file, "abc")
            with mock.patch("wg_setup.system.os.read", side_effect=OSError(errno.EIO, "io err")):
                with self.assertRaises(ExecutionError):
                    adapter._safe_read_text(safe_file)
            with self.assertRaises(FileNotFoundError):
                adapter._safe_read_text(root / "missing_file.conf")
            with mock.patch("wg_setup.system.os.unlink", side_effect=OSError(errno.EACCES, "denied")):
                with self.assertRaises(ExecutionError):
                    adapter._safe_unlink(safe_file)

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

            # Commented or prefix-similar keys must NOT suppress runtime sysctl -w restoration.
            for preexisting_text in (
                "# net.ipv4.ip_forward = 0\n",
                "; net.ipv4.ip_forward = 0\n",
                "net.ipv4.ip_forward_use_pmtu = 0\n",
            ):
                with self.subTest(preexisting_text=preexisting_text):
                    paths.sysctl_conf_path.write_text(preexisting_text, encoding="utf-8")
                    rb_runner = MockRunner(
                        responses={
                            ("sysctl", "-n", "net.ipv4.ip_forward"): CommandResult(
                                ("sysctl", "-n", "net.ipv4.ip_forward"), 0, "0\n", ""
                            ),
                            ("sysctl", "-w", "net.ipv4.ip_forward=0"): CommandResult(
                                ("sysctl", "-w", "net.ipv4.ip_forward=0"), 0, "", ""
                            ),
                        }
                    )
                    rb_runner.queue_responses(
                        ("sysctl", "-p", str(paths.sysctl_conf_path)),
                        [
                            CommandResult(("sysctl", "-p", str(paths.sysctl_conf_path)), 1, "", "apply error"),
                            CommandResult(("sysctl", "-p", str(paths.sysctl_conf_path)), 0, "", ""),
                        ],
                    )
                    rb_adapter = SystemAdapter(runner=rb_runner, paths=paths)
                    with self.assertRaises(ExecutionError):
                        rb_adapter.apply_sysctl(enable_ipv6=False)
                    self.assertEqual(paths.sysctl_conf_path.read_text(encoding="utf-8"), preexisting_text)
                    self.assertIn(
                        ("sysctl", "-w", "net.ipv4.ip_forward=0"),
                        [c.args for c in rb_runner.calls],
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

        # Combination 2c: (True, False) when service inactive but interface up -> wg-quick down + enable
        runner.calls.clear()
        runner.set_response(("systemctl", "is-active", "wg-quick@wg0"), CommandResult(("systemctl", "is-active", "wg-quick@wg0"), 3, "inactive\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n"))
        adapter.restore_service_state("wg0", was_enabled=True, was_up=False)
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "is-active", "wg-quick@wg0"),
                ("wg", "show", "wg0"),
                ("wg-quick", "down", "wg0"),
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

        # Combination 3b: (False, True) when already disabled & up -> no disable/start mutations
        runner.calls.clear()
        runner.set_response(("systemctl", "is-enabled", "wg-quick@wg0"), CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 1, "disabled\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 0, "interface: wg0\n"))
        adapter.restore_service_state("wg0", was_enabled=False, was_up=True)
        self.assertEqual(
            [c.args for c in runner.calls],
            [
                ("systemctl", "is-enabled", "wg-quick@wg0"),
                ("wg", "show", "wg0"),
            ],
        )

        # Combination 4: (False, False) when enabled -> disable --now, then verify interface is down
        runner.calls.clear()
        runner.set_response(("systemctl", "is-enabled", "wg-quick@wg0"), CommandResult(("systemctl", "is-enabled", "wg-quick@wg0"), 0, "enabled\n"))
        runner.set_response(("wg", "show", "wg0"), CommandResult(("wg", "show", "wg0"), 1))
        runner.set_response(("ip", "link", "show", "wg0"), CommandResult(("ip", "link", "show", "wg0"), 1))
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
