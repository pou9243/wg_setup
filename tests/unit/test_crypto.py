"""Unit tests for wg_setup.crypto key generation, secure file I/O, snapshots, and masking."""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from wg_setup.crypto import (
    archive_config_dir,
    atomic_write_secure_file,
    create_temp_secure_file,
    derive_public_key,
    ensure_secure_dir,
    generate_preshared_key,
    generate_private_key,
    is_valid_wg_key,
    read_secure_file,
    redact_config_text,
    restore_config_snapshot,
    secure_copy_file,
    snapshot_config_dir,
    temp_secure_file,
    validate_output_target,
)
from wg_setup.models import (
    ConflictError,
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    ExecutionError,
    ExitCode,
    NOT_STORED_SECRET_VALUE,
    REDACTED_VALUE,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.system import CommandResult, CommandRunner


def _make_wg_key(seed_byte: bytes) -> str:
    """Build a valid canonical 32-byte Base64 WireGuard key for tests."""
    assert len(seed_byte) == 1
    return base64.b64encode(seed_byte * 32).decode("ascii")


@dataclass(frozen=True)
class RecordedCall:
    """Recorded invocation metadata captured by local MockRunner."""

    args: tuple[str, ...]
    input_text: str | None
    check: bool
    env: dict[str, str] | None
    redact_input: bool
    stream_to_stderr: object | None


class MockRunner:
    """Isolated local CommandRunner test double."""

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
        self._which_map: dict[str, str | None] = dict(which_map) if which_map else {}
        self.default_returncode = default_returncode
        self.calls: list[RecordedCall] = []

    def set_response(
        self,
        args: Sequence[str],
        outcome: CommandResult | Exception | Callable[..., CommandResult],
    ) -> None:
        self._sticky[tuple(args)] = outcome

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
            outcome = CommandResult(args=args_tuple, returncode=self.default_returncode, stdout="", stderr="")

        if isinstance(outcome, Exception):
            raise outcome
        result = outcome(args_tuple, input_text=input_text) if callable(outcome) else outcome
        if check and result.returncode != 0:
            raise ExecutionError(
                f"Command '{' '.join(args_tuple)}' failed with exit code {result.returncode}: {result.stderr}"
            )
        return result

    def which(self, binary: str) -> str | None:
        return self._which_map.get(binary)


class TestWgKeyGenerationAndValidation(unittest.TestCase):
    def test_is_valid_wg_key_accepts_canonical_and_rejects_malformed(self) -> None:
        valid_a = _make_wg_key(b"\x01")
        valid_b = base64.b64encode(bytes(range(32))).decode("ascii")
        self.assertTrue(is_valid_wg_key(valid_a))
        self.assertTrue(is_valid_wg_key(valid_b))

        # Non-canonical padding bits: replace final char before '=' with 'B' when 'A' is canonical.
        zero_key = "A" * 43 + "="
        non_canonical_pad = "A" * 42 + "B="
        self.assertTrue(is_valid_wg_key(zero_key))
        self.assertFalse(is_valid_wg_key(non_canonical_pad))

        invalid_cases = [
            "",
            "short=",
            valid_a[:-1],
            valid_a + "A",
            valid_a + "\n",
            " " + valid_a,
            valid_a.replace("=", "A"),
            "-" * 43 + "=",
            "_" * 43 + "=",
            None,
            b"A" * 43 + b"=",
        ]
        for bad in invalid_cases:
            self.assertFalse(is_valid_wg_key(bad))  # type: ignore[arg-type]

    def test_generate_private_key_success_and_error_redaction(self) -> None:
        priv = _make_wg_key(b"\x11")
        runner = MockRunner(
            responses={("wg", "genkey"): CommandResult(("wg", "genkey"), 0, stdout=f"{priv}\n")}
        )
        self.assertIsInstance(runner, CommandRunner)
        self.assertEqual(generate_private_key(runner), priv)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0].args, ("wg", "genkey"))
        self.assertTrue(runner.calls[0].check)
        self.assertTrue(runner.calls[0].redact_input)

        # WgEnvironmentError propagates untouched.
        runner_missing = MockRunner(
            responses={("wg", "genkey"): WgEnvironmentError("Required command not found: wg.")}
        )
        with self.assertRaises(WgEnvironmentError) as env_ctx:
            generate_private_key(runner_missing)
        self.assertEqual(env_ctx.exception.exit_code, ExitCode.ENV_ERROR)

        # ExecutionError / invalid stdout never leak raw output or __cause__.
        secret_leak = "LEAKED_GENKEY_SECRET_12345"
        runner_fail = MockRunner(
            responses={("wg", "genkey"): ExecutionError(f"boom {secret_leak}")}
        )
        with self.assertRaises(ExecutionError) as fail_ctx:
            generate_private_key(runner_fail)
        self.assertEqual(fail_ctx.exception.exit_code, ExitCode.RUNTIME_ERROR)
        self.assertNotIn(secret_leak, str(fail_ctx.exception))
        self.assertIsNone(fail_ctx.exception.__cause__)

        runner_bad_out = MockRunner(
            responses={("wg", "genkey"): CommandResult(("wg", "genkey"), 0, stdout=f"{secret_leak}\n")}
        )
        with self.assertRaises(ExecutionError) as bad_ctx:
            generate_private_key(runner_bad_out)
        self.assertNotIn(secret_leak, str(bad_ctx.exception))
        self.assertIsNone(bad_ctx.exception.__cause__)

        # Non-zero CommandResult even if runner returns without raising raises ExecutionError.
        class NonRaisingFailRunner(MockRunner):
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
                return CommandResult(args=tuple(args), returncode=1, stdout="", stderr=secret_leak)

        nonraising_runner = NonRaisingFailRunner()
        with self.assertRaises(ExecutionError) as nz_priv_ctx:
            generate_private_key(nonraising_runner)
        self.assertNotIn(secret_leak, str(nz_priv_ctx.exception))
        self.assertIsNone(nz_priv_ctx.exception.__cause__)

    def test_derive_public_key_validation_execution_and_secret_safety(self) -> None:
        priv = _make_wg_key(b"\x22")
        pub = _make_wg_key(b"\x33")

        runner = MockRunner(
            responses={("wg", "pubkey"): CommandResult(("wg", "pubkey"), 0, stdout=f"{pub}\r\n")}
        )
        self.assertEqual(derive_public_key(runner, priv), pub)
        self.assertEqual(runner.calls[0].input_text, f"{priv}\n")
        self.assertTrue(runner.calls[0].redact_input)
        self.assertTrue(runner.calls[0].check)

        # Invalid private key fails before calling runner without leaking raw input.
        bad_priv = "NOT_A_VALID_KEY_SECRET_999"
        runner_unused = MockRunner()
        with self.assertRaises(ValidationError) as val_ctx:
            derive_public_key(runner_unused, bad_priv)
        self.assertEqual(val_ctx.exception.exit_code, ExitCode.USAGE_ERROR)
        self.assertNotIn(bad_priv, str(val_ctx.exception))
        self.assertEqual(runner_unused.calls, [])

        # WgEnvironmentError propagates.
        runner_env = MockRunner(
            responses={("wg", "pubkey"): WgEnvironmentError("wg missing")}
        )
        with self.assertRaises(WgEnvironmentError):
            derive_public_key(runner_env, priv)

        # ExecutionError never exposes private_key or __cause__.
        runner_exec = MockRunner(
            responses={("wg", "pubkey"): ExecutionError(f"failed with {priv}")}
        )
        with self.assertRaises(ExecutionError) as exec_ctx:
            derive_public_key(runner_exec, priv)
        self.assertNotIn(priv, str(exec_ctx.exception))
        self.assertIsNone(exec_ctx.exception.__cause__)

        # Invalid public key stdout raises clean ExecutionError.
        bad_pub = "BAD_PUBKEY_STDOUT"
        runner_bad = MockRunner(
            responses={("wg", "pubkey"): CommandResult(("wg", "pubkey"), 0, stdout=bad_pub)}
        )
        with self.assertRaises(ExecutionError) as pub_ctx:
            derive_public_key(runner_bad, priv)
        self.assertNotIn(priv, str(pub_ctx.exception))
        self.assertNotIn(bad_pub, str(pub_ctx.exception))
        self.assertIsNone(pub_ctx.exception.__cause__)

    def test_generate_preshared_key_success_and_failures(self) -> None:
        psk = _make_wg_key(b"\x44")
        runner = MockRunner(
            responses={("wg", "genpsk"): CommandResult(("wg", "genpsk"), 0, stdout=f"{psk}\n")}
        )
        self.assertEqual(generate_preshared_key(runner), psk)
        self.assertTrue(runner.calls[0].redact_input)
        self.assertTrue(runner.calls[0].check)

        runner_env = MockRunner(
            responses={("wg", "genpsk"): WgEnvironmentError("wg missing")}
        )
        with self.assertRaises(WgEnvironmentError):
            generate_preshared_key(runner_env)

        bad_psk = "INVALID_PSK_LEAK"
        runner_bad = MockRunner(
            responses={("wg", "genpsk"): CommandResult(("wg", "genpsk"), 0, stdout=bad_psk)}
        )
        with self.assertRaises(ExecutionError) as ctx:
            generate_preshared_key(runner_bad)
        self.assertNotIn(bad_psk, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

        runner_exec = MockRunner(
            responses={("wg", "genpsk"): ExecutionError(f"boom {bad_psk}")}
        )
        with self.assertRaises(ExecutionError) as exec_ctx:
            generate_preshared_key(runner_exec)
        self.assertNotIn(bad_psk, str(exec_ctx.exception))
        self.assertIsNone(exec_ctx.exception.__cause__)

        class NonRaisingPskFailRunner(MockRunner):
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
                return CommandResult(args=tuple(args), returncode=1, stdout="", stderr=bad_psk)

        with self.assertRaises(ExecutionError) as nz_ctx:
            generate_preshared_key(NonRaisingPskFailRunner())
        self.assertNotIn(bad_psk, str(nz_ctx.exception))
        self.assertIsNone(nz_ctx.exception.__cause__)


class TestEnsureSecureDir(unittest.TestCase):
    def test_creates_nested_0700_dirs_and_preserves_existing_parent_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "existing_parent"
            base.mkdir(mode=0o755)
            os.chmod(base, 0o755)

            old_umask = os.umask(0o000)
            try:
                target = base / "level1" / "level2"
                created = ensure_secure_dir(target)
            finally:
                os.umask(old_umask)

            self.assertEqual(created, target)
            self.assertEqual(stat.S_IMODE(base.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((base / "level1").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)

    def test_tightens_existing_target_dir_to_0700(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "parent"
            parent.mkdir(mode=0o755)
            os.chmod(parent, 0o755)
            target = parent / "clients"
            target.mkdir(mode=0o755)
            os.chmod(target, 0o755)

            res = ensure_secure_dir(target)
            self.assertEqual(res, target)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o755)

    def test_rejects_invalid_syntax_symlinks_files_and_fifos(self) -> None:
        for bad in ("", "   ", "bad\x00dir", "bad\ndir", 123):
            with self.assertRaises(ValidationError) as ctx:
                ensure_secure_dir(bad)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            broken_link = root / "broken_link"
            broken_link.symlink_to(root / "missing")
            reg_file = root / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = root / "pipe"
            os.mkfifo(fifo_path)

            for bad_path in (
                link_dir,
                link_dir / "nested",
                broken_link,
                reg_file,
                reg_file / "nested",
                fifo_path,
            ):
                with self.assertRaises(ValidationError) as ctx:
                    ensure_secure_dir(bad_path)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # Even when real_dir/nested pre-exists, anchor checks reject intermediate symlink link_dir.
            preexisting_nested = real_dir / "nested"
            preexisting_nested.mkdir(mode=0o755)
            os.chmod(preexisting_nested, 0o755)
            with self.assertRaises(ValidationError) as anchor_ctx:
                ensure_secure_dir(link_dir / "nested", anchor=root)
            self.assertEqual(anchor_ctx.exception.exit_code, ExitCode.USAGE_ERROR)
            self.assertEqual(stat.S_IMODE(preexisting_nested.stat().st_mode), 0o755)

    def test_detects_toctou_inode_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "race_dir"
            target.mkdir(mode=0o700)
            real_lstat = os.lstat(target)
            fake_fstat = os.stat_result(
                (
                    real_lstat.st_mode,
                    real_lstat.st_ino + 999,
                    real_lstat.st_dev,
                    real_lstat.st_nlink,
                    real_lstat.st_uid,
                    real_lstat.st_gid,
                    real_lstat.st_size,
                    real_lstat.st_atime,
                    real_lstat.st_mtime,
                    real_lstat.st_ctime,
                )
            )
            with mock.patch("wg_setup.crypto.os.fstat", return_value=fake_fstat):
                with self.assertRaises(ValidationError) as ctx:
                    ensure_secure_dir(target)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)


class TestValidateOutputTarget(unittest.TestCase):
    def test_accepts_valid_new_file_and_existing_with_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(mode=0o700)
            out_dir = root / "out"
            out_dir.mkdir()
            sibling_dir = root / "cfg2"
            sibling_dir.mkdir()

            new_file = out_dir / "client.conf"
            self.assertEqual(validate_output_target(new_file, config_dir=cfg_dir), new_file)

            sibling_file = sibling_dir / "client.conf"
            self.assertEqual(validate_output_target(sibling_file, config_dir=cfg_dir), sibling_file)

            existing = out_dir / "existing.conf"
            existing.write_text("old", encoding="utf-8")
            with self.assertRaises(ConflictError) as ctx:
                validate_output_target(existing, config_dir=cfg_dir, force=False)
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

            self.assertEqual(
                validate_output_target(existing, config_dir=cfg_dir, force=True),
                existing,
            )

    def test_rejects_bad_syntax_and_non_regular_targets_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad in ("", "  ", f"{root}/dir/", f"{root}/", f"{root}/a\nb.conf", ".", ".."):
                with self.assertRaises(ValidationError) as ctx:
                    validate_output_target(bad)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            reg = root / "reg.conf"
            reg.write_text("x", encoding="utf-8")
            sym_reg = root / "sym_reg.conf"
            sym_reg.symlink_to(reg)
            sym_broken = root / "sym_broken.conf"
            sym_broken.symlink_to(root / "missing.conf")
            sub_dir = root / "subdir"
            sub_dir.mkdir()
            fifo = root / "fifo.conf"
            os.mkfifo(fifo)

            for non_reg in (sym_reg, sym_broken, sub_dir, fifo):
                with self.assertRaises(ValidationError) as ctx:
                    validate_output_target(non_reg, force=True)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # Socket / character device simulation via lstat S_IFSOCK / S_IFCHR.
            sock_target = root / "fake.sock"
            sock_target.write_text("", encoding="utf-8")
            real_lstat = os.lstat(sock_target)
            for fake_mode in (stat.S_IFSOCK | 0o600, stat.S_IFCHR | 0o600):
                fake_st = os.stat_result((fake_mode, *real_lstat[1:]))
                with mock.patch("wg_setup.crypto.os.lstat", return_value=fake_st):
                    with self.assertRaises(ValidationError) as ctx:
                        validate_output_target(sock_target, force=True)
                    self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_rejects_missing_parent_and_config_dir_invasion_with_exit_4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_parent = root / "no_such_dir" / "client.conf"
            with self.assertRaises(ConflictError) as ctx:
                validate_output_target(missing_parent, force=True)
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)
            self.assertFalse((root / "no_such_dir").exists())

            file_parent = root / "plain_file"
            file_parent.write_text("x", encoding="utf-8")
            with self.assertRaises(ConflictError) as ctx:
                validate_output_target(file_parent / "client.conf", force=True)
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

            cfg_dir = root / "cfg"
            cfg_dir.mkdir()
            (cfg_dir / "clients").mkdir()
            link_to_cfg = root / "link_cfg"
            link_to_cfg.symlink_to(cfg_dir)

            # Equal to non-existent config_dir path, inside config_dir, via .., and via symlink.
            nonexistent_cfg = root / "future_cfg"
            for invaded, cfg in (
                (nonexistent_cfg, nonexistent_cfg),
                (cfg_dir / "wg0.conf", cfg_dir),
                (cfg_dir / "clients" / "alice.conf", cfg_dir),
                (root / "out" / ".." / "cfg" / "wg0.conf", cfg_dir),
                (link_to_cfg / "evil.conf", cfg_dir),
            ):
                (root / "out").mkdir(exist_ok=True)
                with self.assertRaises(ConflictError) as ctx:
                    validate_output_target(invaded, config_dir=cfg, force=True)
                self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # Existing config_dir directory itself is rejected as non-regular (Exit 2).
            with self.assertRaises(ValidationError) as dir_ctx:
                validate_output_target(cfg_dir, config_dir=cfg_dir, force=True)
            self.assertEqual(dir_ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # On lstat ExecutionError (e.g. EACCES), config_dir containment check still runs -> Exit 4 inside, Exit 1 outside.
            with mock.patch("wg_setup.crypto.os.lstat", side_effect=OSError(errno.EACCES, "denied")):
                with self.assertRaises(ConflictError) as inside_ctx:
                    validate_output_target(cfg_dir / "wg0.conf", config_dir=cfg_dir, force=True)
                self.assertEqual(inside_ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

                with self.assertRaises(ExecutionError) as outside_ctx:
                    validate_output_target(root / "out" / "client.conf", config_dir=cfg_dir, force=True)
                self.assertEqual(outside_ctx.exception.exit_code, ExitCode.RUNTIME_ERROR)


class TestAtomicWriteSecureFile(unittest.TestCase):
    def test_external_write_sets_0600_no_o_trunc_and_fchmod_before_truncate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "client.conf"

            old_umask = os.umask(0o000)
            try:
                written = atomic_write_secure_file(target, "secret-data\n")
            finally:
                os.umask(old_umask)

            self.assertEqual(written, target)
            self.assertEqual(target.read_text(encoding="utf-8"), "secret-data\n")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

            # Overwrite existing 0644 file with force=False fails and preserves 0644 + content.
            os.chmod(target, 0o644)
            with self.assertRaises(ConflictError) as ctx:
                atomic_write_secure_file(target, "new-data", force=False)
            self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
            self.assertEqual(target.read_text(encoding="utf-8"), "secret-data\n")

            # Overwrite with force=True must not pass O_TRUNC and must call fchmod before ftruncate/write.
            events: list[tuple[str, int]] = []
            real_open = os.open
            real_fchmod = os.fchmod
            real_ftruncate = os.ftruncate
            real_write = os.write

            def spy_open(path_arg: object, flags: int, mode: int = 0o777) -> int:
                events.append(("open", flags))
                return real_open(path_arg, flags, mode)

            def spy_fchmod(fd: int, mode: int) -> None:
                events.append(("fchmod", mode))
                real_fchmod(fd, mode)

            def spy_ftruncate(fd: int, length: int) -> None:
                events.append(("ftruncate", length))
                real_ftruncate(fd, length)

            def spy_write(fd: int, data: bytes | memoryview) -> int:
                events.append(("write", len(data)))
                return real_write(fd, data)

            with (
                mock.patch("wg_setup.crypto.os.open", side_effect=spy_open),
                mock.patch("wg_setup.crypto.os.fchmod", side_effect=spy_fchmod),
                mock.patch("wg_setup.crypto.os.ftruncate", side_effect=spy_ftruncate),
                mock.patch("wg_setup.crypto.os.write", side_effect=spy_write),
            ):
                atomic_write_secure_file(target, "updated-secret", force=True)

            self.assertEqual(target.read_text(encoding="utf-8"), "updated-secret")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            open_flags = dict(events)["open"]
            self.assertEqual(open_flags & os.O_TRUNC, 0)
            self.assertNotEqual(open_flags & os.O_NOFOLLOW, 0)
            self.assertNotEqual(open_flags & os.O_NONBLOCK, 0)
            names = [name for name, _ in events]
            self.assertLess(names.index("fchmod"), names.index("ftruncate"))
            self.assertLess(names.index("ftruncate"), names.index("write"))

    def test_fstat_non_regular_aborts_before_ftruncate_and_closes_fd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "race.conf"
            target.write_text("keep-me", encoding="utf-8")
            real_st = os.lstat(target)
            fake_fifo_fstat = os.stat_result((stat.S_IFIFO | 0o600, *real_st[1:]))

            closed_fds: list[int] = []
            real_close = os.close

            def spy_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            with (
                mock.patch("wg_setup.crypto.os.fstat", return_value=fake_fifo_fstat),
                mock.patch("wg_setup.crypto.os.ftruncate") as mock_trunc,
                mock.patch("wg_setup.crypto.os.fchmod") as mock_fchmod,
                mock.patch("wg_setup.crypto.os.close", side_effect=spy_close),
            ):
                with self.assertRaises(ValidationError) as ctx:
                    atomic_write_secure_file(target, "overwrite", force=True)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)
                mock_trunc.assert_not_called()
                mock_fchmod.assert_not_called()
                self.assertEqual(len(closed_fds), 1)

            self.assertEqual(target.read_text(encoding="utf-8"), "keep-me")

            # TOCTOU: os.open returning ENXIO/ELOOP/EISDIR after lstat succeeded as regular file -> Exit 2.
            for err_no in (errno.ENXIO, errno.ELOOP, errno.EISDIR):
                with self.subTest(err_no=err_no):
                    with mock.patch("wg_setup.crypto.os.open", side_effect=OSError(err_no, "toctou")):
                        with self.assertRaises(ValidationError) as toctou_ctx:
                            atomic_write_secure_file(target, "overwrite", force=True)
                        self.assertEqual(toctou_ctx.exception.exit_code, ExitCode.USAGE_ERROR)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep-me")

    def test_partial_and_zero_os_write_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "chunked.conf"
            real_write = os.write
            write_sizes: list[int] = []

            def partial_write(fd: int, data: bytes | memoryview) -> int:
                chunk = bytes(data[:3])
                n = real_write(fd, chunk)
                write_sizes.append(n)
                return n

            payload = "0123456789abcdef"
            with mock.patch("wg_setup.crypto.os.write", side_effect=partial_write):
                atomic_write_secure_file(target, payload)
            self.assertEqual(target.read_text(encoding="utf-8"), payload)
            self.assertGreater(len(write_sizes), 1)
            self.assertEqual(sum(write_sizes), len(payload.encode("utf-8")))

            zero_target = root / "zero.conf"
            with mock.patch("wg_setup.crypto.os.write", return_value=0):
                with self.assertRaises(ExecutionError) as zero_ctx:
                    atomic_write_secure_file(zero_target, payload)
                self.assertEqual(zero_ctx.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertFalse(zero_target.exists())

    def test_new_file_write_failure_unlinks_incomplete_file_and_blocks_unsafe_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "incomplete.conf"
            with mock.patch("wg_setup.crypto.os.write", side_effect=OSError(errno.ENOSPC, "No space")):
                with self.assertRaises(ExecutionError) as ctx:
                    atomic_write_secure_file(target, "partial-secret")
                self.assertEqual(ctx.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertFalse(target.exists())

            existing = root / "existing.conf"
            existing.write_text("ok", encoding="utf-8")
            sym = root / "sym.conf"
            sym.symlink_to(existing)
            sub = root / "sub"
            sub.mkdir()
            fifo = root / "pipe"
            os.mkfifo(fifo)
            for bad_target in (sym, sub, fifo, f"{root}/trailing/"):
                with self.assertRaises(ValidationError) as bad_ctx:
                    atomic_write_secure_file(bad_target, "x", force=True)
                self.assertEqual(bad_ctx.exception.exit_code, ExitCode.USAGE_ERROR)

    def test_allow_overwrite_managed_dir_containment_and_atomic_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "cfg"
            cfg_dir.mkdir(mode=0o700)

            managed_target = cfg_dir / "clients" / "alice.conf"
            res = atomic_write_secure_file(
                managed_target,
                "v1",
                allow_overwrite=True,
                config_dir=cfg_dir,
                check_managed_dir=True,
            )
            self.assertEqual(res, managed_target)
            self.assertEqual(stat.S_IMODE((cfg_dir / "clients").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(managed_target.stat().st_mode), 0o600)

            # Overwrite existing 0644 managed file forces 0600 and leaves no leftover .tmp.
            os.chmod(managed_target, 0o644)
            atomic_write_secure_file(
                managed_target,
                "v2",
                allow_overwrite=True,
                config_dir=cfg_dir,
                check_managed_dir=True,
            )
            self.assertEqual(managed_target.read_text(encoding="utf-8"), "v2")
            self.assertEqual(stat.S_IMODE(managed_target.stat().st_mode), 0o600)
            self.assertEqual(list((cfg_dir / "clients").iterdir()), [managed_target])

            # If os.replace fails, original content stays intact and temp file is unlinked.
            with mock.patch("wg_setup.crypto.os.replace", side_effect=OSError(errno.EIO, "io err")):
                with self.assertRaises(ExecutionError):
                    atomic_write_secure_file(
                        managed_target,
                        "v3",
                        allow_overwrite=True,
                        config_dir=cfg_dir,
                        check_managed_dir=True,
                    )
            self.assertEqual(managed_target.read_text(encoding="utf-8"), "v2")
            self.assertEqual(list((cfg_dir / "clients").iterdir()), [managed_target])

            # If os.write fails with ENOSPC during allow_overwrite=True, ExecutionError is raised and zero .tmp remain.
            with mock.patch("wg_setup.crypto.os.write", side_effect=OSError(errno.ENOSPC, "No space")):
                with self.assertRaises(ExecutionError) as enospc_ctx:
                    atomic_write_secure_file(
                        managed_target,
                        "v3",
                        allow_overwrite=True,
                        config_dir=cfg_dir,
                        check_managed_dir=True,
                    )
                self.assertEqual(enospc_ctx.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertEqual(managed_target.read_text(encoding="utf-8"), "v2")
            self.assertEqual(list((cfg_dir / "clients").iterdir()), [managed_target])

            # check_managed_dir=True rejects equal path or outside config_dir or symlink escape.
            outside_dir = root / "outside"
            outside_dir.mkdir()
            escape_link = cfg_dir / "escape"
            escape_link.symlink_to(outside_dir)

            for bad_managed in (
                cfg_dir,
                root / "outside.conf",
                cfg_dir / ".." / "outside.conf",
                escape_link / "alice.conf",
            ):
                with self.assertRaises(ConflictError) as ctx:
                    atomic_write_secure_file(
                        bad_managed,
                        "bad",
                        allow_overwrite=True,
                        config_dir=cfg_dir,
                        check_managed_dir=True,
                    )
                self.assertEqual(ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

            # cfg_link -> outside_dir with outside_dir/clients pre-existing is rejected with ValidationError (Exit 2).
            (outside_dir / "clients").mkdir()
            cfg_link = root / "cfg_link"
            cfg_link.symlink_to(outside_dir)
            with self.assertRaises(ValidationError) as cfg_link_ctx:
                atomic_write_secure_file(
                    cfg_link / "clients" / "alice.conf",
                    "secret",
                    allow_overwrite=True,
                    config_dir=cfg_link,
                    check_managed_dir=True,
                )
            self.assertEqual(cfg_link_ctx.exception.exit_code, ExitCode.USAGE_ERROR)
            self.assertFalse((outside_dir / "clients" / "alice.conf").exists())

            # Symlink intermediate inside config_dir with pre-existing target dir is also rejected (Exit 2).
            internal_real = cfg_dir / "real_sub"
            (internal_real / "nested").mkdir(parents=True)
            internal_link = cfg_dir / "link_sub"
            internal_link.symlink_to(internal_real)
            with self.assertRaises(ValidationError) as int_ctx:
                atomic_write_secure_file(
                    internal_link / "nested" / "alice.conf",
                    "secret",
                    allow_overwrite=True,
                    config_dir=cfg_dir,
                    check_managed_dir=True,
                )
            self.assertEqual(int_ctx.exception.exit_code, ExitCode.USAGE_ERROR)
            self.assertFalse((internal_real / "nested" / "alice.conf").exists())


class TestReadTempAndCopySecureFiles(unittest.TestCase):
    def test_read_secure_file_reads_utf8_and_propagates_missing_and_blocks_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = root / "does_not_exist.conf"
            with self.assertRaises(FileNotFoundError):
                read_secure_file(missing)

            reg = root / "ok.conf"
            reg.write_text("PrivateKey = abc\n", encoding="utf-8")
            self.assertEqual(read_secure_file(reg), "PrivateKey = abc\n")

            sym = root / "link.conf"
            sym.symlink_to(reg)
            broken = root / "broken.conf"
            broken.symlink_to(missing)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            sub = root / "dir"
            sub.mkdir()

            for unsafe in (sym, broken, fifo, sub):
                with self.assertRaises(ValidationError) as ctx:
                    read_secure_file(unsafe)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # Inode mismatch between lstat and fstat is rejected.
            real_lst = os.lstat(reg)
            fake_fst = os.stat_result((real_lst.st_mode, real_lst.st_ino + 1, *real_lst[2:]))
            with mock.patch("wg_setup.crypto.os.fstat", return_value=fake_fst):
                with self.assertRaises(ValidationError) as ctx:
                    read_secure_file(reg)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # Invalid UTF-8 raises ExecutionError.
            bad_utf8 = root / "binary.dat"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            with self.assertRaises(ExecutionError):
                read_secure_file(bad_utf8)

    def test_create_and_context_temp_secure_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "work"
            tmp_file = create_temp_secure_file(root, "wg0.syncconf", "[Interface]\n")
            try:
                self.assertTrue(tmp_file.name.startswith(".wg0.syncconf."))
                self.assertTrue(tmp_file.name.endswith(".tmp"))
                self.assertFalse(tmp_file.name.lower().endswith(".conf"))
                self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(tmp_file.stat().st_mode), 0o600)
                self.assertEqual(tmp_file.read_text(encoding="utf-8"), "[Interface]\n")
            finally:
                tmp_file.unlink(missing_ok=True)

            # Reject bad prefix and .conf suffix (case-insensitive).
            for bad_prefix in ("", ".hidden", "-dash", "a/b", "a..b", "bad name", "bad\n"):
                with self.assertRaises(ValidationError) as ctx:
                    create_temp_secure_file(root, bad_prefix, "x")
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            for bad_suffix in (".conf", ".CONF", "x.Conf", "/bad", "../bad", " "):
                with self.assertRaises(ValidationError) as ctx:
                    create_temp_secure_file(root, "wg0", "x", suffix=bad_suffix)
                self.assertEqual(ctx.exception.exit_code, ExitCode.USAGE_ERROR)

            # Context manager deletes file on normal exit, RuntimeError, and KeyboardInterrupt.
            with temp_secure_file(root, "sync", "data") as p1:
                self.assertTrue(p1.exists())
                self.assertEqual(stat.S_IMODE(p1.stat().st_mode), 0o600)
            self.assertFalse(p1.exists())

            seen_p2: Path | None = None
            with self.assertRaises(RuntimeError):
                with temp_secure_file(root, "sync", "data") as p2:
                    seen_p2 = p2
                    self.assertTrue(p2.exists())
                    raise RuntimeError("boom")
            assert seen_p2 is not None
            self.assertFalse(seen_p2.exists())

            seen_p3: Path | None = None
            with self.assertRaises(KeyboardInterrupt):
                with temp_secure_file(root, "sync", "data") as p3:
                    seen_p3 = p3
                    self.assertTrue(p3.exists())
                    raise KeyboardInterrupt()
            assert seen_p3 is not None
            self.assertFalse(seen_p3.exists())

            # ENOSPC during create_temp_secure_file raises ExecutionError and leaves zero .tmp files.
            temp_dir = Path(tmp) / "enospc_temp"
            temp_dir.mkdir(mode=0o700)
            with mock.patch("wg_setup.crypto.os.write", side_effect=OSError(errno.ENOSPC, "No space")):
                with self.assertRaises(ExecutionError) as tmp_err:
                    create_temp_secure_file(temp_dir, "sync", "secret-data")
                self.assertEqual(tmp_err.exception.exit_code, ExitCode.RUNTIME_ERROR)
            self.assertEqual(list(temp_dir.iterdir()), [])

    def test_secure_copy_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src.conf"
            dst = root / "dst.conf"
            src.write_text("top-secret", encoding="utf-8")
            os.chmod(src, 0o644)

            copied = secure_copy_file(src, dst)
            self.assertEqual(copied, dst)
            self.assertEqual(dst.read_text(encoding="utf-8"), "top-secret")
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)

            with self.assertRaises(ConflictError):
                secure_copy_file(src, dst, force=False)

            src.write_text("updated-secret", encoding="utf-8")
            secure_copy_file(src, dst, force=True)
            self.assertEqual(dst.read_text(encoding="utf-8"), "updated-secret")

            sym_src = root / "sym_src.conf"
            sym_src.symlink_to(src)
            with self.assertRaises(ValidationError):
                secure_copy_file(sym_src, root / "dst2.conf")


class TestSnapshotRestoreAndArchive(unittest.TestCase):
    def test_snapshot_and_restore_preserves_backups_and_other_interfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "wireguard"
            ensure_secure_dir(cfg_dir)
            ensure_secure_dir(cfg_dir / "clients")
            ensure_secure_dir(cfg_dir / "backups" / "wg0-old")

            atomic_write_secure_file(
                cfg_dir / "wg0.conf", "orig-wg0", allow_overwrite=True
            )
            atomic_write_secure_file(
                cfg_dir / "wg1.conf", "other-wg1", allow_overwrite=True
            )
            atomic_write_secure_file(
                cfg_dir / "clients" / "alice.conf", "orig-alice", allow_overwrite=True
            )
            atomic_write_secure_file(
                cfg_dir / "backups" / "wg0-old" / "wg0.conf",
                "archived-wg0",
                allow_overwrite=True,
            )

            snap_dir = root / "snap"
            returned_snap = snapshot_config_dir(cfg_dir, snap_dir, "wg0")
            self.assertEqual(returned_snap, snap_dir)
            self.assertEqual(stat.S_IMODE(snap_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((snap_dir / "clients").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((snap_dir / "wg0.conf").stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE((snap_dir / "clients" / "alice.conf").stat().st_mode), 0o600
            )
            self.assertFalse((snap_dir / "wg1.conf").exists())
            self.assertFalse((snap_dir / "backups").exists())

            # Mutate config_dir after snapshot: overwrite wg0, modify alice, add bob, change wg1.
            atomic_write_secure_file(
                cfg_dir / "wg0.conf", "mutated-wg0", allow_overwrite=True
            )
            atomic_write_secure_file(
                cfg_dir / "clients" / "alice.conf", "mutated-alice", allow_overwrite=True
            )
            atomic_write_secure_file(
                cfg_dir / "clients" / "bob.conf", "new-bob", allow_overwrite=True
            )
            atomic_write_secure_file(
                cfg_dir / "wg1.conf", "updated-wg1", allow_overwrite=True
            )

            restore_config_snapshot(snap_dir, cfg_dir, "wg0")
            self.assertEqual((cfg_dir / "wg0.conf").read_text(encoding="utf-8"), "orig-wg0")
            self.assertEqual(
                (cfg_dir / "clients" / "alice.conf").read_text(encoding="utf-8"), "orig-alice"
            )
            self.assertFalse((cfg_dir / "clients" / "bob.conf").exists())
            self.assertEqual((cfg_dir / "wg1.conf").read_text(encoding="utf-8"), "updated-wg1")
            self.assertEqual(
                (cfg_dir / "backups" / "wg0-old" / "wg0.conf").read_text(encoding="utf-8"),
                "archived-wg0",
            )

    def test_snapshot_missing_config_and_restore_removes_created_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "fresh_cfg"
            snap_dir = root / "empty_snap"

            snapshot_config_dir(cfg_dir, snap_dir, "wg0")
            self.assertEqual(stat.S_IMODE(snap_dir.stat().st_mode), 0o700)
            self.assertFalse((snap_dir / "wg0.conf").exists())

            # Simulate failed fresh init creating wg0.conf and a client.
            ensure_secure_dir(cfg_dir / "clients")
            atomic_write_secure_file(cfg_dir / "wg0.conf", "new-wg0", allow_overwrite=True)
            atomic_write_secure_file(
                cfg_dir / "clients" / "alice.conf", "new-alice", allow_overwrite=True
            )

            restore_config_snapshot(snap_dir, cfg_dir, "wg0")
            self.assertFalse((cfg_dir / "wg0.conf").exists())
            self.assertFalse((cfg_dir / "clients" / "alice.conf").exists())
            self.assertFalse((cfg_dir / "clients").exists())

    def test_snapshot_and_restore_empty_clients_and_invalid_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "cfg"
            ensure_secure_dir(cfg_dir)
            ensure_secure_dir(cfg_dir / "clients")
            atomic_write_secure_file(cfg_dir / "wg0.conf", "srv", allow_overwrite=True)

            # snapshot_config_dir rejects dst_dir == config_dir or config_dir/clients.
            for bad_dst in (cfg_dir, cfg_dir / "clients"):
                with self.assertRaises(ConflictError) as dst_ctx:
                    snapshot_config_dir(cfg_dir, bad_dst, "wg0")
                self.assertEqual(dst_ctx.exception.exit_code, ExitCode.CONFLICT_ERROR)

            snap_dir = root / "snap_empty_clients"
            snapshot_config_dir(cfg_dir, snap_dir, "wg0")
            self.assertTrue((snap_dir / "clients").is_dir())

            # Add client and then restore -> empty clients/ preserved without alice.conf.
            atomic_write_secure_file(cfg_dir / "clients" / "alice.conf", "cli", allow_overwrite=True)
            restore_config_snapshot(snap_dir, cfg_dir, "wg0")
            self.assertTrue((cfg_dir / "clients").is_dir())
            self.assertEqual(stat.S_IMODE((cfg_dir / "clients").stat().st_mode), 0o700)
            self.assertEqual(list((cfg_dir / "clients").iterdir()), [])

            # Delete clients/ and restore -> deleted empty clients/ is recreated.
            (cfg_dir / "clients").rmdir()
            self.assertFalse((cfg_dir / "clients").exists())
            restore_config_snapshot(snap_dir, cfg_dir, "wg0")
            self.assertTrue((cfg_dir / "clients").is_dir())
            self.assertEqual(stat.S_IMODE((cfg_dir / "clients").stat().st_mode), 0o700)

            # Missing snapshot_dir raises ExecutionError.
            with self.assertRaises(ExecutionError):
                restore_config_snapshot(root / "nonexistent_snap", cfg_dir, "wg0")

    def test_snapshot_rejects_symlinks_and_archive_handles_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "cfg"
            ensure_secure_dir(cfg_dir / "clients")
            atomic_write_secure_file(cfg_dir / "wg0.conf", "srv", allow_overwrite=True)
            atomic_write_secure_file(cfg_dir / "wg1.conf", "other", allow_overwrite=True)
            atomic_write_secure_file(
                cfg_dir / "clients" / "alice.conf", "cli", allow_overwrite=True
            )

            a1 = archive_config_dir(cfg_dir, "wg0", timestamp="20261126T080000Z")
            a2 = archive_config_dir(cfg_dir, "wg0", timestamp="20261126T080000Z")
            a3 = archive_config_dir(cfg_dir, "wg0", timestamp="20261126T080000Z")

            self.assertEqual(a1.name, "wg0-20261126T080000Z")
            self.assertEqual(a2.name, "wg0-20261126T080000Z-1")
            self.assertEqual(a3.name, "wg0-20261126T080000Z-2")
            for arc in (a1, a2, a3):
                self.assertEqual(stat.S_IMODE(arc.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((arc / "wg0.conf").stat().st_mode), 0o600)
                self.assertEqual(
                    stat.S_IMODE((arc / "clients" / "alice.conf").stat().st_mode), 0o600
                )
                self.assertFalse((arc / "wg1.conf").exists())

            # Originals are preserved intact.
            self.assertEqual((cfg_dir / "wg0.conf").read_text(encoding="utf-8"), "srv")
            self.assertEqual(
                (cfg_dir / "clients" / "alice.conf").read_text(encoding="utf-8"), "cli"
            )

            # Invalid timestamp or missing config_dir errors.
            with self.assertRaises(ValidationError):
                archive_config_dir(cfg_dir, "wg0", timestamp="../bad")
            with self.assertRaises(ConflictError):
                archive_config_dir(root / "missing_cfg", "wg0")

            # Symlink inside clients/ causes ValidationError and leaves no partial archive.
            (cfg_dir / "clients" / "evil.conf").symlink_to(cfg_dir / "wg0.conf")
            with self.assertRaises(ValidationError):
                archive_config_dir(cfg_dir, "wg0", timestamp="20261126T090000Z")
            self.assertFalse((cfg_dir / "backups" / "wg0-20261126T090000Z").exists())


class TestRedactConfigText(unittest.TestCase):
    def test_masks_private_and_preshared_keys_preserving_exact_placeholders_and_newlines(self) -> None:
        priv = _make_wg_key(b"\x55")
        psk = _make_wg_key(b"\x66")
        pub = _make_wg_key(b"\x77")

        lf_config = (
            "[Interface]\n"
            f"PrivateKey = {priv}\n"
            "Address = 10.8.0.1/24\n"
            "# PrivateKey = comment_untouched\n"
            "[Peer]\n"
            f"PublicKey = {pub}\n"
            f"\tPresharedKey={psk}\n"
            f"privatekey = {NOT_STORED_SECRET_VALUE}\n"
            f"presharedkey = {DRY_RUN_KEY_PLACEHOLDER}\n"
            f"PrivateKey = {DRY_RUN_KEY_PLACEHOLDER} extra_secret\n"
            f"PrivateKey = {DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER}\n"
            "PrivateKey = "
        )
        expected = (
            "[Interface]\n"
            f"PrivateKey = {REDACTED_VALUE}\n"
            "Address = 10.8.0.1/24\n"
            "# PrivateKey = comment_untouched\n"
            "[Peer]\n"
            f"PublicKey = {pub}\n"
            f"\tPresharedKey={REDACTED_VALUE}\n"
            f"privatekey = {NOT_STORED_SECRET_VALUE}\n"
            f"presharedkey = {DRY_RUN_KEY_PLACEHOLDER}\n"
            f"PrivateKey = {REDACTED_VALUE}\n"
            f"PrivateKey = {REDACTED_VALUE}\n"
            f"PrivateKey = {REDACTED_VALUE}"
        )
        self.assertEqual(redact_config_text(lf_config), expected)

        # Preserves CRLF line endings and supports custom placeholder.
        crlf_config = f"PrivateKey = {priv}\r\nPublicKey = {pub}\r\nPresharedKey = {DRY_RUN_KEY_PLACEHOLDER}\r\n"
        self.assertEqual(
            redact_config_text(crlf_config, placeholder="<MASKED>"),
            f"PrivateKey = <MASKED>\r\nPublicKey = {pub}\r\nPresharedKey = {DRY_RUN_KEY_PLACEHOLDER}\r\n",
        )
        self.assertEqual(redact_config_text(""), "")

        # Unicode/vertical line separators (\u2028, \u2029, \x85, \x0b, \x0c) must not split lines and leak suffixes.
        self.assertEqual(
            redact_config_text("PrivateKey = secret\u2028leaked\n"),
            f"PrivateKey = {REDACTED_VALUE}\n",
        )
        self.assertEqual(
            redact_config_text("PresharedKey = a\x0bb\n"),
            f"PresharedKey = {REDACTED_VALUE}\n",
        )
        self.assertEqual(
            redact_config_text("PrivateKey = a\u2029b\x85c\x0cd\r\n"),
            f"PrivateKey = {REDACTED_VALUE}\r\n",
        )


if __name__ == "__main__":
    unittest.main()
