"""Unit tests for wg_setup.cli parser, TTY guards, exit-code mapping, and python3 -m wg_setup."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    EncodedStringIO,
    PEER1_PRIV,
    PEER1_PSK,
    SERVER_PRIV,
    assert_no_secrets_leaked,
    assert_pure_ascii_7bit,
    make_standard_runner,
    make_system_adapter,
    write_sample_server,
)
from wg_setup.cli import build_parser, main  # noqa: E402
from wg_setup.models import (  # noqa: E402
    DRY_RUN_KEY_PLACEHOLDER,
    ExitCode,
    REDACTED_VALUE,
    TunnelMode,
)
from wg_setup.service import (  # noqa: E402
    ExecutionContext,
    UNSET,
    WgInterruptedError,
    WgRollbackFailedError,
    WgRollbackSucceededError,
)
from wg_setup.system import CommandResult  # noqa: E402


class TestBuildParserAndStreams(unittest.TestCase):
    def test_help_routes_to_injected_stdout_without_touching_globals(self) -> None:
        global_out_before = sys.stdout
        global_err_before = sys.stderr
        for argv in (
            ["--help"],
            ["init", "--help"],
            ["peer", "--help"],
            ["peer", "add", "--help"],
            ["peer", "remove", "--help"],
            ["peer", "list", "--help"],
            ["peer", "show", "--help"],
            ["peer", "qr", "--help"],
        ):
            out = EncodedStringIO()
            err = EncodedStringIO()
            parser = build_parser(stdout=out, stderr=err)
            with self.assertRaises(SystemExit) as ctx_exit:
                parser.parse_args(argv)
            self.assertEqual(ctx_exit.exception.code, 0)
            self.assertEqual(err.getvalue(), "")
            self.assertIn("usage: wg-setup", out.getvalue())
            assert_pure_ascii_7bit(out.getvalue())
        self.assertIs(sys.stdout, global_out_before)
        self.assertIs(sys.stderr, global_err_before)

    def test_global_flags_accepted_before_middle_and_after_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = str(Path(tmp) / "custom-wg")
            parser = build_parser(stdout=EncodedStringIO(), stderr=EncodedStringIO())
            variants = [
                [
                    "--non-interactive",
                    "--dry-run",
                    "--output-only",
                    "--config-dir",
                    cfg,
                    "--interface",
                    "wg1",
                    "peer",
                    "add",
                    "alice",
                ],
                [
                    "peer",
                    "--non-interactive",
                    "--dry-run",
                    "add",
                    "alice",
                    "--output-only",
                    "--config-dir",
                    cfg,
                    "--interface",
                    "wg1",
                ],
                [
                    "peer",
                    "add",
                    "alice",
                    "--non-interactive",
                    "--dry-run",
                    "--output-only",
                    "--config-dir",
                    cfg,
                    "--interface",
                    "wg1",
                ],
            ]
            for argv in variants:
                ns = parser.parse_args(argv)
                self.assertEqual(ns.command, "peer")
                self.assertEqual(ns.peer_action, "add")
                self.assertEqual(ns.name, "alice")
                self.assertTrue(ns.non_interactive)
                self.assertTrue(ns.dry_run)
                self.assertTrue(ns.output_only)
                self.assertEqual(ns.config_dir, cfg)
                self.assertEqual(ns.interface, "wg1")

    def test_mutually_exclusive_flags_and_parser_errors_redacted_and_ascii(self) -> None:
        conflicts = (
            ["init", "--use-psk", "--no-psk"],
            ["init", "--store-client-key", "--no-store-client-key"],
            ["peer", "add", "alice", "--use-psk", "--no-psk"],
            ["peer", "add", "alice", "--store-client-key", "--no-store-client-key"],
            ["peer", "add", "alice", "--tunnel-mode", f"PrivateKey={PEER1_PRIV}"],
            ["init", "--unknown-flag"],
        )
        for argv in conflicts:
            out = EncodedStringIO()
            err = EncodedStringIO()
            code = main(argv, stdout=out, stderr=err)
            self.assertEqual(code, int(ExitCode.USAGE_ERROR))
            self.assertEqual(out.getvalue(), "")
            self.assertIn("[ERR]", err.getvalue())
            assert_pure_ascii_7bit(err.getvalue())
            assert_no_secrets_leaked(err.getvalue(), PEER1_PRIV)

    def test_peer_without_subaction_prints_usage_and_err_exit_2(self) -> None:
        out = EncodedStringIO()
        err = EncodedStringIO()
        code = main(["peer"], stdout=out, stderr=err)
        self.assertEqual(code, int(ExitCode.USAGE_ERROR))
        self.assertEqual(out.getvalue(), "")
        self.assertIn("usage: wg-setup peer", err.getvalue())
        self.assertIn("[ERR]", err.getvalue())
        assert_pure_ascii_7bit(err.getvalue())

        out_help = EncodedStringIO()
        err_help = EncodedStringIO()
        code_help = main(["peer", "--help"], stdout=out_help, stderr=err_help)
        self.assertEqual(code_help, int(ExitCode.OK))
        self.assertEqual(err_help.getvalue(), "")
        self.assertIn("usage: wg-setup peer", out_help.getvalue())


class TestCliEarlyValidation(unittest.TestCase):
    def test_global_interface_config_dir_and_standalone_non_interactive(self) -> None:
        bad_argvs = (
            ["--interface", "", "peer", "list"],
            ["--interface", "   ", "peer", "list"],
            ["--interface", "-wg0", "peer", "list"],
            ["--interface", "../wg0", "peer", "list"],
            ["--config-dir", "", "peer", "list"],
            ["--config-dir", "   ", "peer", "list"],
            ["--config-dir", "/tmp/bad\x00dir", "peer", "list"],
            ["--non-interactive"],
        )
        for argv in bad_argvs:
            out = EncodedStringIO()
            err = EncodedStringIO()
            code = main(argv, stdin=EncodedStringIO("", is_tty=True), stdout=out, stderr=err)
            self.assertEqual(code, int(ExitCode.USAGE_ERROR), f"Expected Exit 2 for {argv}")
            self.assertEqual(out.getvalue(), "")
            self.assertIn("[ERR]", err.getvalue())
            assert_pure_ascii_7bit(err.getvalue())

    def test_init_early_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(wg_installed=False)
            sys_adapter = make_system_adapter(root, runner, is_root=False)
            bad_init_argvs = (
                ["init", "--non-interactive", "--endpoint", ""],
                ["init", "--non-interactive", "--endpoint", "bad host"],
                ["init", "--non-interactive", "--port", "0"],
                ["init", "--non-interactive", "--port", "65536"],
                ["init", "--non-interactive", "--port", " 51820"],
                ["init", "--non-interactive", "--subnet", "10.8.0.0/31"],
                ["init", "--non-interactive", "--subnet", "10.8.0.1/24"],
                ["init", "--non-interactive", "--ipv6-subnet", "fd42::/127"],
                ["init", "--non-interactive", "--tunnel-mode", "split", "--allowed-ips", "10.0.0.0/24,"],
                ["init", "--non-interactive", "--tunnel-mode", "full", "--allowed-ips", "10.0.0.0/24", "--endpoint", "1.2.3.4"],
                ["init", "--non-interactive", "--allowed-ips", "10.0.0.0/24", "--endpoint", "1.2.3.4"],
                ["init", "--non-interactive", "--dns", "1.1.1.1,none"],
                ["init", "--non-interactive", "--dns", "fe80::1%eth0"],
                ["init", "--non-interactive", "--keepalive", "70000"],
                ["init", "--non-interactive", "--ssh-port", ""],
                ["init", "--non-interactive", "--ssh-port", "22\n"],
                ["init", "--non-interactive", "--ssh-port", "99999"],
            )
            for argv in bad_init_argvs:
                out = EncodedStringIO()
                err = EncodedStringIO()
                code = main(
                    argv,
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(code, int(ExitCode.USAGE_ERROR), f"Expected Exit 2 for {argv}, err={err.getvalue()}")
                self.assertIn("[ERR]", err.getvalue())
                assert_pure_ascii_7bit(err.getvalue())

    def test_peer_add_remove_show_qr_early_validation_before_server_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(wg_installed=False, qrencode_installed=False)
            sys_adapter = make_system_adapter(root, runner, is_root=False)
            empty_cfg = str(root / "nonexistent-wg-dir")

            bad_peer_argvs = (
                # Crucial boundary: full + --allowed-ips must exit 2 before server load (not Exit 4)!
                [
                    "peer",
                    "add",
                    "alice",
                    "--non-interactive",
                    "--config-dir",
                    empty_cfg,
                    "--tunnel-mode",
                    "full",
                    "--allowed-ips",
                    "10.10.0.0/24",
                ],
                ["peer", "add", "--non-interactive", "--config-dir", empty_cfg],
                ["peer", "add", "bad!name", "--non-interactive", "--config-dir", empty_cfg],
                ["peer", "add", "alice", "--non-interactive", "--config-dir", empty_cfg, "--output", "/tmp/dir/"],
                ["peer", "add", "alice", "--non-interactive", "--config-dir", empty_cfg, "--output", "   "],
                ["peer", "add", "alice", "--non-interactive", "--config-dir", empty_cfg, "--no-store-client-key"],
                ["peer", "add", "alice", "--non-interactive", "--config-dir", empty_cfg, "--dns", "1.1.1.1,none"],
                ["peer", "add", "alice", "--non-interactive", "--config-dir", empty_cfg, "--keepalive", "-1"],
                ["peer", "remove", "--non-interactive", "--yes", "--config-dir", empty_cfg],
                ["peer", "remove", "alice", "--non-interactive", "--config-dir", empty_cfg],
                ["peer", "remove", "bad name", "--non-interactive", "--yes", "--config-dir", empty_cfg],
                ["peer", "show", "--non-interactive", "--config-dir", empty_cfg],
                ["peer", "show", "bad!name", "--non-interactive", "--config-dir", empty_cfg],
                ["peer", "qr", "--non-interactive", "--config-dir", empty_cfg],
                ["peer", "qr", "bad!name", "--non-interactive", "--config-dir", empty_cfg],
            )
            for argv in bad_peer_argvs:
                out = EncodedStringIO()
                err = EncodedStringIO()
                code = main(
                    argv,
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(code, int(ExitCode.USAGE_ERROR), f"Expected Exit 2 for {argv}, err={err.getvalue()}")
                self.assertIn("[ERR]", err.getvalue())
                assert_pure_ascii_7bit(err.getvalue())


class TestNonTtyStdinGuardAndChoiceA(unittest.TestCase):
    def test_non_tty_stdin_blocks_mutating_and_sensitive_commands_even_with_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner()
            sys_adapter = make_system_adapter(root, runner, is_root=True)
            cfg_dir = root / "custom-wg"
            ctx = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=True)

            blocked_argvs = (
                ["--config-dir", str(cfg_dir)],
                ["--dry-run", "--config-dir", str(cfg_dir)],
                ["init", "--config-dir", str(cfg_dir)],
                ["init", "--dry-run", "--config-dir", str(cfg_dir), "--endpoint", "1.2.3.4"],
                ["peer", "add", "bob", "--config-dir", str(cfg_dir)],
                ["peer", "add", "bob", "--dry-run", "--config-dir", str(cfg_dir)],
                ["peer", "remove", "alice", "--yes", "--config-dir", str(cfg_dir)],
                ["peer", "remove", "alice", "--yes", "--dry-run", "--config-dir", str(cfg_dir)],
                ["peer", "show", "--config-dir", str(cfg_dir)],
                ["peer", "show", "--dry-run", "--config-dir", str(cfg_dir)],
                ["peer", "show", "alice", "--reveal-secrets", "--config-dir", str(cfg_dir)],
                ["peer", "show", "alice", "--reveal-secrets", "--dry-run", "--config-dir", str(cfg_dir)],
                ["peer", "qr", "--config-dir", str(cfg_dir)],
                ["peer", "qr", "--dry-run", "--config-dir", str(cfg_dir)],
            )
            for argv in blocked_argvs:
                out = EncodedStringIO(is_tty=True)
                err = EncodedStringIO(is_tty=False)
                code = main(
                    argv,
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out,
                    stderr=err,
                    stdin_is_tty=False,
                    stdout_is_tty=True,
                )
                self.assertEqual(code, int(ExitCode.USAGE_ERROR), f"Expected Exit 2 for {argv}")
                self.assertEqual(out.getvalue(), "")
                self.assertIn("[ERR]", err.getvalue())

    def test_readonly_exceptions_and_choice_a_qr_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(qrencode_installed=True)
            sys_adapter = make_system_adapter(root, runner, is_root=True)
            cfg_dir = root / "custom-wg"
            ctx = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=True)

            # 1) peer list allowed on non-TTY stdin without --non-interactive
            out_list = EncodedStringIO(is_tty=False)
            err_list = EncodedStringIO(is_tty=False)
            self.assertEqual(
                main(
                    ["peer", "list", "--config-dir", str(cfg_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_list,
                    stderr=err_list,
                ),
                0,
            )
            self.assertIn("alice", out_list.getvalue())

            # 2) peer show <name> (masked) allowed on non-TTY stdin without --non-interactive
            out_show = EncodedStringIO(is_tty=False)
            err_show = EncodedStringIO(is_tty=False)
            self.assertEqual(
                main(
                    ["peer", "show", "alice", "--config-dir", str(cfg_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_show,
                    stderr=err_show,
                ),
                0,
            )
            self.assertIn(REDACTED_VALUE, out_show.getvalue())
            assert_no_secrets_leaked(out_show.getvalue() + err_show.getvalue(), PEER1_PRIV, PEER1_PSK, SERVER_PRIV)

            # 3) Choice A: peer qr <name> --dry-run (non-TTY stdin, non-TTY stdout, no --non-interactive) -> Exit 0
            out_qr_dry = EncodedStringIO(is_tty=False)
            err_qr_dry = EncodedStringIO(is_tty=False)
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--dry-run", "--config-dir", str(cfg_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_qr_dry,
                    stderr=err_qr_dry,
                ),
                0,
            )
            self.assertIn("[DRY-RUN] Action: peer qr alice", out_qr_dry.getvalue())
            self.assertIn(REDACTED_VALUE, out_qr_dry.getvalue())
            assert_no_secrets_leaked(out_qr_dry.getvalue() + err_qr_dry.getvalue(), PEER1_PRIV, PEER1_PSK)

            # 4) Choice A: actual peer qr <name> with non-TTY stdin & non-TTY stdout -> Exit 2
            out_qr_block = EncodedStringIO(is_tty=False)
            err_qr_block = EncodedStringIO(is_tty=False)
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--config-dir", str(cfg_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_qr_block,
                    stderr=err_qr_block,
                ),
                int(ExitCode.USAGE_ERROR),
            )
            self.assertEqual(out_qr_block.getvalue(), "")
            self.assertIn("[ERR]", err_qr_block.getvalue())

            # 5) Choice A: actual peer qr <name> with non-TTY stdin & TTY stdout -> Exit 0
            out_qr_tty = EncodedStringIO(is_tty=True)
            err_qr_tty = EncodedStringIO(is_tty=False)
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--config-dir", str(cfg_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_qr_tty,
                    stderr=err_qr_tty,
                ),
                0,
            )
            self.assertIn("QR-", out_qr_tty.getvalue())
            self.assertIn("[WARN] QR encodes client PrivateKey", err_qr_tty.getvalue())

            # 6) Choice A: actual peer qr <name> with non-TTY stdin & TTY stdout & qrencode missing -> Exit 3, NO apt-get prompt!
            runner_noqr = make_standard_runner(qrencode_installed=False)
            sys_noqr = make_system_adapter(root, runner_noqr, is_root=True)
            sys_ctx_noqr = ExecutionContext.create(system=sys_noqr)
            write_sample_server(sys_ctx_noqr, with_peer=True)
            out_qr_miss = EncodedStringIO(is_tty=True)
            err_qr_miss = EncodedStringIO(is_tty=False)
            self.assertEqual(
                main(
                    ["peer", "qr", "alice"],
                    system=sys_noqr,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_qr_miss,
                    stderr=err_qr_miss,
                ),
                int(ExitCode.ENV_ERROR),
            )
            self.assertEqual(out_qr_miss.getvalue(), "")
            self.assertIn("[ERR]", err_qr_miss.getvalue())
            self.assertNotIn("Install via apt-get?", err_qr_miss.getvalue())


class TestExitCodeMappingAndInteractiveDispatch(unittest.TestCase):
    def test_exception_to_exit_code_mapping_and_secret_redaction(self) -> None:
        cases = (
            (RuntimeError(f"boom PrivateKey={SERVER_PRIV} \u2603"), int(ExitCode.RUNTIME_ERROR)),
            (KeyboardInterrupt(), int(ExitCode.SIGINT)),
            (WgInterruptedError("interrupted"), int(ExitCode.SIGINT)),
            (WgRollbackSucceededError("rolled back"), int(ExitCode.ROLLBACK_OK)),
            (WgRollbackFailedError("rollback failed"), int(ExitCode.ROLLBACK_FAILED)),
        )
        for exc, expected_code in cases:
            out = EncodedStringIO()
            err = EncodedStringIO()
            with mock.patch("wg_setup.cli._dispatch_command", side_effect=exc):
                code = main(["peer", "list"], stdout=out, stderr=err)
            self.assertEqual(code, expected_code)
            self.assertIn("[ERR]", err.getvalue())
            assert_pure_ascii_7bit(err.getvalue())
            assert_no_secrets_leaked(err.getvalue(), SERVER_PRIV)

    def test_interactive_cli_dispatch_menu_and_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(qrencode_installed=True)
            sys_adapter = make_system_adapter(root, runner, is_root=False)
            cfg_dir = root / "menu-wg"
            ctx = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=True)

            # Standalone menu: 3 (list) -> 0 (exit) with implicit --output-only notice
            out_menu = EncodedStringIO(is_tty=True)
            err_menu = EncodedStringIO(is_tty=True)
            code_menu = main(
                ["--config-dir", str(cfg_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO("3\n0\n", is_tty=True),
                stdout=out_menu,
                stderr=err_menu,
            )
            self.assertEqual(code_menu, 0)
            self.assertIn("alice", out_menu.getvalue())
            self.assertIn("enabling --output-only mode", err_menu.getvalue())

            # Interactive peer qr with TTY stdin + non-TTY stdout declined -> Exit 4
            out_qr_no = EncodedStringIO(is_tty=False)
            err_qr_no = EncodedStringIO(is_tty=True)
            code_qr_no = main(
                ["peer", "qr", "alice", "--config-dir", str(cfg_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO("n\n", is_tty=True),
                stdout=out_qr_no,
                stderr=err_qr_no,
            )
            self.assertEqual(code_qr_no, int(ExitCode.CONFLICT_ERROR))
            self.assertEqual(out_qr_no.getvalue(), "")
            self.assertIn("Proceed? [y/N]", err_qr_no.getvalue())

            # Interactive peer show --reveal-secrets declined -> Exit 4
            out_rev_no = EncodedStringIO(is_tty=True)
            err_rev_no = EncodedStringIO(is_tty=True)
            code_rev_no = main(
                ["peer", "show", "alice", "--reveal-secrets", "--config-dir", str(cfg_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO("n\n", is_tty=True),
                stdout=out_rev_no,
                stderr=err_rev_no,
            )
            self.assertEqual(code_rev_no, int(ExitCode.CONFLICT_ERROR))
            assert_no_secrets_leaked(out_rev_no.getvalue(), PEER1_PRIV, PEER1_PSK)


class TestModuleSubprocessExecution(unittest.TestCase):
    def _run_module(
        self,
        args: list[str],
        *,
        stdin_text: str = "",
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        src_path = str(_REPO_ROOT / "src")
        env["PYTHONPATH"] = (
            f"{src_path}{os.pathsep}{env['PYTHONPATH']}"
            if env.get("PYTHONPATH")
            else src_path
        )
        env["LC_ALL"] = "C"
        env["TERM"] = "dumb"
        return subprocess.run(
            [sys.executable, "-m", "wg_setup", *args],
            input=stdin_text,
            text=True,
            capture_output=True,
            env=env,
            cwd=str(_REPO_ROOT),
            timeout=15,
        )

    def test_python_m_wg_setup_help_dry_run_and_guards_without_host_changes(self) -> None:
        # 1) --help
        help_res = self._run_module(["--help"])
        self.assertEqual(help_res.returncode, 0)
        self.assertEqual(help_res.stderr, "")
        self.assertIn("usage: wg-setup", help_res.stdout)
        assert_pure_ascii_7bit(help_res.stdout)

        # 2) peer without subaction
        peer_res = self._run_module(["peer"])
        self.assertEqual(peer_res.returncode, int(ExitCode.USAGE_ERROR))
        self.assertIn("usage: wg-setup peer", peer_res.stderr)
        self.assertIn("[ERR]", peer_res.stderr)
        assert_pure_ascii_7bit(peer_res.stderr)

        # 3) standalone non-TTY stdin
        standalone_res = self._run_module([])
        self.assertEqual(standalone_res.returncode, int(ExitCode.USAGE_ERROR))
        self.assertIn("[ERR]", standalone_res.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dry_dir = root / "dry-wg"

            # 4) init --non-interactive --dry-run on non-system config dir creates zero files
            dry_init = self._run_module(
                [
                    "init",
                    "--non-interactive",
                    "--dry-run",
                    "--config-dir",
                    str(dry_dir),
                    "--endpoint",
                    "203.0.113.10",
                ]
            )
            self.assertEqual(dry_init.returncode, 0, dry_init.stderr)
            self.assertFalse(dry_dir.exists())
            self.assertIn("Mode: output-only (dry-run)", dry_init.stdout)
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, dry_init.stdout)
            assert_pure_ascii_7bit(dry_init.stdout)

            # 5) peer add --tunnel-mode full --allowed-ips conflicts before server load -> Exit 2
            bad_peer = self._run_module(
                [
                    "peer",
                    "add",
                    "alice",
                    "--non-interactive",
                    "--config-dir",
                    str(dry_dir),
                    "--tunnel-mode",
                    "full",
                    "--allowed-ips",
                    "10.0.0.0/24",
                ]
            )
            self.assertEqual(bad_peer.returncode, int(ExitCode.USAGE_ERROR))
            self.assertIn("[ERR]", bad_peer.stderr)

            # 6) Sample server in temp dir: peer list, peer show, Choice A peer qr --dry-run vs real pipe
            sample_dir = root / "sample-wg"
            ctx = ExecutionContext.create(config_dir=sample_dir)
            write_sample_server(ctx, with_peer=True)

            list_res = self._run_module(["peer", "list", "--config-dir", str(sample_dir)])
            self.assertEqual(list_res.returncode, 0, list_res.stderr)
            self.assertIn("alice", list_res.stdout)

            show_res = self._run_module(["peer", "show", "alice", "--config-dir", str(sample_dir)])
            self.assertEqual(show_res.returncode, 0, show_res.stderr)
            self.assertIn(REDACTED_VALUE, show_res.stdout)
            assert_no_secrets_leaked(show_res.stdout + show_res.stderr, PEER1_PRIV, PEER1_PSK, SERVER_PRIV)

            qr_dry = self._run_module(["peer", "qr", "alice", "--dry-run", "--config-dir", str(sample_dir)])
            self.assertEqual(qr_dry.returncode, 0, qr_dry.stderr)
            self.assertIn("[DRY-RUN] Action: peer qr alice", qr_dry.stdout)
            assert_no_secrets_leaked(qr_dry.stdout + qr_dry.stderr, PEER1_PRIV, PEER1_PSK)

            qr_blocked = self._run_module(["peer", "qr", "alice", "--config-dir", str(sample_dir)])
            self.assertEqual(qr_blocked.returncode, int(ExitCode.USAGE_ERROR))
            self.assertEqual(qr_blocked.stdout, "")
            self.assertIn("[ERR]", qr_blocked.stderr)


class TestM12CliAuditRegressions(unittest.TestCase):
    def test_m12_p2_33_global_flag_invariance_across_init_and_all_peer_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = str(Path(tmp) / "inv-wg")
            parser = build_parser(stdout=EncodedStringIO(), stderr=EncodedStringIO())
            global_flags = [
                "--non-interactive",
                "--dry-run",
                "--output-only",
                "--config-dir",
                cfg,
                "--interface",
                "wg2",
            ]
            subcommands = (
                ["init", "--endpoint", "vpn.example.com"],
                ["peer", "add", "alice"],
                ["peer", "remove", "alice", "--yes"],
                ["peer", "list"],
                ["peer", "show", "alice"],
                ["peer", "qr", "alice"],
            )
            for sub in subcommands:
                ns_before = parser.parse_args([*global_flags, *sub])
                ns_after = parser.parse_args([*sub, *global_flags])
                for ns in (ns_before, ns_after):
                    self.assertTrue(ns.non_interactive)
                    self.assertTrue(ns.dry_run)
                    self.assertTrue(ns.output_only)
                    self.assertEqual(ns.config_dir, cfg)
                    self.assertEqual(ns.interface, "wg2")
                self.assertEqual(ns_before.command, ns_after.command)
                self.assertEqual(
                    getattr(ns_before, "peer_action", None),
                    getattr(ns_after, "peer_action", None),
                )

    def test_m12_p2_33_normalized_option_and_override_payloads_and_print_stdout_rejection(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner()
            sys_adapter = make_system_adapter(root, runner, is_root=True)
            cfg = str(root / "cfg")

            # 1) Parser rejects --print-stdout (Exit 2).
            err_ps = EncodedStringIO()
            rc_ps = main(
                ["peer", "add", "alice", "--non-interactive", "--print-stdout"],
                stdout=EncodedStringIO(),
                stderr=err_ps,
            )
            self.assertEqual(rc_ps, int(ExitCode.USAGE_ERROR))
            self.assertIn("[ERR]", err_ps.getvalue())

            # 2) Non-interactive init captures normalized types: int port/keepalive, tuple[int] ssh_ports,
            #    None for --dns NONE, list[str] allowed_ips, canonical IPv6 endpoint.
            with mock.patch("wg_setup.cli.run_init") as m_init:
                rc = main(
                    [
                        "init",
                        "--non-interactive",
                        "--endpoint",
                        "2001:0db8::1",
                        "--port",
                        "51821",
                        "--subnet",
                        "10.10.0.0/24",
                        "--enable-ipv6",
                        "--ipv6-subnet",
                        "fd42:0042::/64",
                        "--tunnel-mode",
                        "split",
                        "--allowed-ips",
                        "192.168.1.0/24,172.16.0.0/16",
                        "--dns",
                        "NONE",
                        "--keepalive",
                        "15",
                        "--ssh-port",
                        "2222,22",
                        "--ssh-port",
                        "2200",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                )
            self.assertEqual(rc, 0)
            init_opts = m_init.call_args[0][1]
            self.assertEqual(init_opts.endpoint, "2001:db8::1")
            self.assertIs(type(init_opts.port), int)
            self.assertEqual(init_opts.port, 51821)
            self.assertIs(type(init_opts.keepalive), int)
            self.assertEqual(init_opts.keepalive, 15)
            self.assertEqual(init_opts.ssh_ports, (22, 2200, 2222))
            self.assertTrue(all(type(p) is int for p in init_opts.ssh_ports))
            self.assertIsNone(init_opts.dns)
            self.assertEqual(init_opts.allowed_ips, ["192.168.1.0/24", "172.16.0.0/16"])
            self.assertEqual(init_opts.ipv6_subnet, "fd42:42::/64")

            # Non-interactive init with omitted --dns passes UNSET.
            with mock.patch("wg_setup.cli.run_init") as m_init_omitted:
                rc2 = main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                )
            self.assertEqual(rc2, 0)
            self.assertIs(m_init_omitted.call_args[0][1].dns, UNSET)

            # 3) Interactive init preserves UNSET on omitted flags and passes normalized types for specified flags.
            with mock.patch("wg_setup.cli.run_interactive_init") as m_int_init:
                rc3 = main(
                    [
                        "init",
                        "--port",
                        "51822",
                        "--keepalive",
                        "0",
                        "--ssh-port",
                        "22,2222",
                        "--dns",
                        "1.1.1.1,9.9.9.9",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=True),
                    stdout=EncodedStringIO(is_tty=True),
                    stderr=EncodedStringIO(is_tty=True),
                )
            self.assertEqual(rc3, 0)
            init_ov = m_int_init.call_args.kwargs["overrides"]
            self.assertIs(type(init_ov.port), int)
            self.assertEqual(init_ov.port, 51822)
            self.assertIs(type(init_ov.keepalive), int)
            self.assertEqual(init_ov.keepalive, 0)
            self.assertEqual(init_ov.ssh_ports, (22, 2222))
            self.assertEqual(init_ov.dns, ["1.1.1.1", "9.9.9.9"])
            self.assertIs(init_ov.endpoint, UNSET)
            self.assertIs(init_ov.tunnel_mode, UNSET)
            self.assertIs(init_ov.enable_ipv6, UNSET)
            self.assertIs(init_ov.use_psk, UNSET)

            # 4) Non-interactive & interactive peer add payloads.
            with mock.patch("wg_setup.cli.run_peer_add") as m_pa:
                rc4 = main(
                    [
                        "peer",
                        "add",
                        "alice",
                        "--non-interactive",
                        "--config-dir",
                        cfg,
                        "--tunnel-mode",
                        "split",
                        "--allowed-ips",
                        "192.168.50.0/24",
                        "--dns",
                        "NONE",
                        "--keepalive",
                        "30",
                    ],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                )
            self.assertEqual(rc4, 0)
            pa_opts = m_pa.call_args[0][1]
            self.assertIs(type(pa_opts.keepalive), int)
            self.assertEqual(pa_opts.keepalive, 30)
            self.assertIsNone(pa_opts.dns)
            self.assertEqual(pa_opts.allowed_ips, ["192.168.50.0/24"])
            self.assertIs(pa_opts.print_stdout, False)

            with mock.patch("wg_setup.cli.run_interactive_peer_add") as m_int_pa:
                rc5 = main(
                    ["peer", "add", "bob", "--config-dir", cfg, "--dns", "NONE", "--keepalive", "12"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=True),
                    stdout=EncodedStringIO(is_tty=True),
                    stderr=EncodedStringIO(is_tty=True),
                )
            self.assertEqual(rc5, 0)
            pa_ov = m_int_pa.call_args.kwargs["overrides"]
            self.assertIs(pa_ov.tunnel_mode, UNSET)
            self.assertIs(pa_ov.allowed_ips, UNSET)
            self.assertIsNone(pa_ov.dns)
            self.assertIs(type(pa_ov.keepalive), int)
            self.assertEqual(pa_ov.keepalive, 12)
            self.assertIs(pa_ov.qr, UNSET)

            with mock.patch("wg_setup.cli.run_interactive_peer_add") as m_int_pa_omitted:
                rc6 = main(
                    ["peer", "add", "--config-dir", cfg],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=True),
                    stdout=EncodedStringIO(is_tty=True),
                    stderr=EncodedStringIO(is_tty=True),
                )
            self.assertEqual(rc6, 0)
            pa_ov2 = m_int_pa_omitted.call_args.kwargs["overrides"]
            self.assertIs(pa_ov2.name, UNSET)
            self.assertIs(pa_ov2.dns, UNSET)
            self.assertIs(pa_ov2.keepalive, UNSET)

    def test_m12_p2_33_non_ascii_digits_trailing_newlines_and_interactive_init_full_allowed_ips(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner()
            sys_adapter = make_system_adapter(root, runner, is_root=False)
            bad_argvs = (
                (["init", "--non-interactive", "--port", "\u0662\u0662"], False),
                (["init", "--non-interactive", "--port", "51820\n"], False),
                (["init", "--non-interactive", "--keepalive", "\u0662\u0665"], False),
                (["init", "--non-interactive", "--keepalive", "25\n"], False),
                (["init", "--non-interactive", "--ssh-port", "\u0662\u0662"], False),
                (["init", "--non-interactive", "--ssh-port", "22\n"], False),
                (["init", "--tunnel-mode", "full", "--allowed-ips", "10.0.0.0/24"], True),
            )
            for argv, tty in bad_argvs:
                out = EncodedStringIO(is_tty=tty)
                err = EncodedStringIO(is_tty=tty)
                code = main(
                    argv,
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=tty),
                    stdout=out,
                    stderr=err,
                    stdin_is_tty=tty,
                    stdout_is_tty=tty,
                )
                self.assertEqual(code, int(ExitCode.USAGE_ERROR), f"Expected Exit 2 for {argv}")
                self.assertIn("[ERR]", err.getvalue())
                assert_pure_ascii_7bit(err.getvalue())

    def test_m12_p2_33_noninteractive_show_reveal_and_qr_under_non_tty_streams(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(qrencode_installed=True)
            sys_adapter = make_system_adapter(root, runner, is_root=True)
            cfg_dir = root / "ni-wg"
            ctx = ExecutionContext.create(config_dir=cfg_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=True)

            out_show = EncodedStringIO(is_tty=False)
            err_show = EncodedStringIO(is_tty=False)
            rc_show = main(
                ["peer", "show", "alice", "--non-interactive", "--reveal-secrets", "--config-dir", str(cfg_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_show,
                stderr=err_show,
                stdin_is_tty=False,
                stdout_is_tty=False,
            )
            self.assertEqual(rc_show, 0, err_show.getvalue())
            self.assertIn(PEER1_PRIV, out_show.getvalue())
            self.assertIn(PEER1_PSK, out_show.getvalue())

            out_qr = EncodedStringIO(is_tty=False)
            err_qr = EncodedStringIO(is_tty=False)
            rc_qr = main(
                ["peer", "qr", "alice", "--non-interactive", "--qr-format", "ascii", "--config-dir", str(cfg_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_qr,
                stderr=err_qr,
                stdin_is_tty=False,
                stdout_is_tty=False,
            )
            self.assertEqual(rc_qr, 0, err_qr.getvalue())
            self.assertIn("### QR-ASCII ###", out_qr.getvalue())
            assert_no_secrets_leaked(err_qr.getvalue() + out_qr.getvalue(), PEER1_PRIV, PEER1_PSK, SERVER_PRIV)

    def test_m12_p2_33_tracked_secrets_and_system_exit_str_redaction_in_main(self) -> None:
        def _raise_system_exit_with_tracked(_ns: object, ctx: ExecutionContext, _io: object) -> int:
            ctx.track_secret(SERVER_PRIV)
            raise SystemExit(f"Fatal token {SERVER_PRIV} \u2603")

        out = EncodedStringIO()
        err = EncodedStringIO()
        with mock.patch("wg_setup.cli._dispatch_command", side_effect=_raise_system_exit_with_tracked):
            rc = main(["peer", "list"], stdout=out, stderr=err)
        self.assertEqual(rc, int(ExitCode.RUNTIME_ERROR))
        self.assertIn("[ERR]", err.getvalue())
        self.assertIn(REDACTED_VALUE, err.getvalue())
        assert_pure_ascii_7bit(err.getvalue())
        assert_no_secrets_leaked(err.getvalue(), SERVER_PRIV)

        def _raise_runtime_with_tracked(_ns: object, ctx: ExecutionContext, _io: object) -> int:
            ctx.track_secret(PEER1_PRIV)
            raise RuntimeError(f"Unhandled secret {PEER1_PRIV}")

        out2 = EncodedStringIO()
        err2 = EncodedStringIO()
        with mock.patch("wg_setup.cli._dispatch_command", side_effect=_raise_runtime_with_tracked):
            rc2 = main(["peer", "list"], stdout=out2, stderr=err2)
        self.assertEqual(rc2, int(ExitCode.RUNTIME_ERROR))
        self.assertIn(REDACTED_VALUE, err2.getvalue())
        assert_no_secrets_leaked(err2.getvalue(), PEER1_PRIV)

    def test_m17_auto_install_help_text_and_rhel_dnf_dispatch(self) -> None:
        # 1) All 3 --auto-install-deps --help strings show apt-get/dnf on stdout only in 7-bit ASCII.
        expected_help = {
            ("init", "--help"): "Automatically install missing system packages via apt-get/dnf (system mode only).",
            ("peer", "add", "--help"): "Automatically install missing system packages via apt-get/dnf (system mode only).",
            ("peer", "qr", "--help"): "Automatically install missing qrencode via apt-get/dnf (system mode only).",
        }
        for argv, expected_snippet in expected_help.items():
            out_h = EncodedStringIO()
            err_h = EncodedStringIO()
            rc_h = main(list(argv), stdout=out_h, stderr=err_h)
            self.assertEqual(rc_h, 0)
            self.assertEqual(err_h.getvalue(), "")
            unwrapped_help = re.sub(r"apt-\n\s+", "apt-", out_h.getvalue())
            normalized_help = " ".join(unwrapped_help.split())
            self.assertIn(expected_snippet, normalized_help)
            assert_pure_ascii_7bit(out_h.getvalue())

        parser = build_parser()
        sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
        root_choices = sub_actions[0].choices
        init_help = next(a.help for a in root_choices["init"]._actions if "--auto-install-deps" in a.option_strings)
        self.assertEqual(init_help, expected_help[("init", "--help")])
        peer_sub = [a for a in root_choices["peer"]._actions if hasattr(a, "choices") and isinstance(a.choices, dict)][0].choices
        pa_help = next(a.help for a in peer_sub["add"]._actions if "--auto-install-deps" in a.option_strings)
        pqr_help = next(a.help for a in peer_sub["qr"]._actions if "--auto-install-deps" in a.option_strings)
        self.assertEqual(pa_help, expected_help[("peer", "add", "--help")])
        self.assertEqual(pqr_help, expected_help[("peer", "qr", "--help")])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 2) Rocky 9 init + peer add + peer qr --auto-install-deps dispatch via dnf with stream isolation.
            runner_ok = make_standard_runner(
                wg_installed=False,
                qrencode_installed=False,
                has_firewalld=True,
                firewalld_active=True,
                selinux_mode="Enforcing",
            )
            sys_ok = make_system_adapter(
                root / "rocky-ok", runner_ok, is_root=True, os_id="rocky", os_version="9.4"
            )
            out_i, err_i = EncodedStringIO(), EncodedStringIO()
            rc_i = main(
                ["init", "--non-interactive", "--auto-install-deps", "--endpoint", "203.0.113.10"],
                system=sys_ok,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_i,
                stderr=err_i,
            )
            self.assertEqual(rc_i, int(ExitCode.OK), err_i.getvalue())
            self.assertEqual(out_i.getvalue(), "")
            self.assertIn("Installed: wireguard-tools", err_i.getvalue())
            self.assertIn(("dnf", "install", "-y", "-q", "wireguard-tools"), [c.args for c in runner_ok.calls])
            self.assertFalse(any(c.args[0] == "apt-get" for c in runner_ok.calls))

            out_q, err_q = EncodedStringIO(), EncodedStringIO()
            rc_pa = main(
                ["peer", "add", "alice", "--non-interactive", "--auto-install-deps", "--qr", "--qr-format", "ascii"],
                system=sys_ok,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_q,
                stderr=err_q,
            )
            self.assertEqual(rc_pa, int(ExitCode.OK), err_q.getvalue())
            self.assertEqual(out_q.getvalue().strip(), "### QR-ASCII ###")
            self.assertIn("Installed: qrencode", err_q.getvalue())
            self.assertIn(("dnf", "install", "-y", "-q", "qrencode"), [c.args for c in runner_ok.calls])

            # Reset qrencode missing to also test peer qr --auto-install-deps dnf dispatch.
            runner_ok.which_map["qrencode"] = None
            out_pqr, err_pqr = EncodedStringIO(), EncodedStringIO()
            rc_pqr = main(
                ["peer", "qr", "alice", "--non-interactive", "--auto-install-deps", "--qr-format", "ascii"],
                system=sys_ok,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_pqr,
                stderr=err_pqr,
            )
            self.assertEqual(rc_pqr, int(ExitCode.OK), err_pqr.getvalue())
            self.assertEqual(out_pqr.getvalue().strip(), "### QR-ASCII ###")

            # 3) Rocky 9 dnf failure maps to Exit 3 with EPEL/CRB guidance and zero repo-enabling commands.
            runner_epel = make_standard_runner(wg_installed=False, qrencode_installed=False)
            runner_epel.set_response(
                ["dnf", "install", "-y", "-q", "wireguard-tools"],
                CommandResult(("dnf", "install", "-y", "-q", "wireguard-tools"), 1, "", "No match for argument: wireguard-tools"),
            )
            sys_epel = make_system_adapter(
                root / "rocky-epel", runner_epel, is_root=True, os_id="rocky", os_version="9.4"
            )
            out_ep, err_ep = EncodedStringIO(), EncodedStringIO()
            rc_ep = main(
                ["init", "--non-interactive", "--auto-install-deps", "--endpoint", "203.0.113.10"],
                system=sys_epel,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_ep,
                stderr=err_ep,
            )
            self.assertEqual(rc_ep, int(ExitCode.ENV_ERROR))
            self.assertEqual(out_ep.getvalue(), "")
            self.assertIn("epel-release", err_ep.getvalue())
            self.assertIn("crb", err_ep.getvalue().lower())
            assert_pure_ascii_7bit(err_ep.getvalue())
            self.assertFalse(
                any("epel" in " ".join(c.args) or "config-manager" in " ".join(c.args) for c in runner_epel.calls)
            )

    def test_m18_phase_a_output_only_help_mentions_pkg_install_and_selinux(self) -> None:
        expected = (
            "Generate WireGuard configs only "
            "(skip sysctl, firewall, systemd, pkg install, SELinux, sync)."
        )
        parser = build_parser()
        output_only_help = next(
            a.help for a in parser._actions if "--output-only" in a.option_strings
        )
        self.assertEqual(output_only_help, expected)

        out_h = EncodedStringIO()
        err_h = EncodedStringIO()
        rc_h = main(["--help"], stdout=out_h, stderr=err_h)
        self.assertEqual(rc_h, 0)
        self.assertEqual(err_h.getvalue(), "")
        self.assertIn(expected, " ".join(out_h.getvalue().split()))
        assert_pure_ascii_7bit(out_h.getvalue())


if __name__ == "__main__":
    unittest.main()
