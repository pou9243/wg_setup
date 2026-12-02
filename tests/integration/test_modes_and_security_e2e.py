"""End-to-end integration tests for mode combinations, rollback/SIGINT, deps, and security."""

from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.conftest import (  # noqa: E402
    EncodedStringIO,
    PEER1_PRIV,
    PEER1_PSK,
    RecordedCall,
    SERVER_PRIV,
    assert_file_mode,
    assert_no_secrets_leaked,
    assert_pure_ascii_7bit,
    assert_tree_permissions,
    make_standard_runner,
    make_system_adapter,
    write_sample_server,
)
from wg_setup.cli import main  # noqa: E402
from wg_setup.config import load_server_config_file  # noqa: E402
from wg_setup.crypto import ensure_secure_dir, read_secure_file  # noqa: E402
from wg_setup.models import (  # noqa: E402
    DRY_RUN_KEY_PLACEHOLDER,
    DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER,
    ExitCode,
    ValidationError,
    WgEnvironmentError,
)
from wg_setup.service import ExecutionContext  # noqa: E402
from wg_setup.system import CommandResult  # noqa: E402


class TestModesAndSecurityE2E(unittest.TestCase):
    def _assert_dry_run_calls_readonly(self, calls: Sequence[RecordedCall]) -> None:
        """Verify dry-run delegated only read-only probes with zero mutating commands."""
        for call in calls:
            args = call.args
            cmd0 = args[0]
            self.assertNotIn(
                cmd0,
                ("apt-get", "dnf", "firewall-offline-cmd", "restorecon", "sysctl"),
            )
            if cmd0 == "systemctl":
                self.assertIn(args[1], ("show", "is-active", "is-enabled"))
            elif cmd0 == "firewall-cmd":
                self.assertNotIn("--permanent", args)
                self.assertNotIn("--reload", args)
                self.assertFalse(
                    any(
                        tok.startswith(
                            (
                                "--new-",
                                "--add-",
                                "--remove-",
                                "--delete-",
                                "--change-",
                                "--set-",
                                "--enable-",
                                "--disable-",
                            )
                        )
                        for tok in args
                    )
                )
            elif cmd0 == "nft":
                self.assertIn(args[1:], (("list", "ruleset"), ("-j", "list", "ruleset")))
            elif cmd0 in ("iptables", "ip6tables"):
                self.assertEqual(args[1:], ("-S",))

    def test_dry_run_precedence_and_no_files_or_mutations_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(
                wg_installed=False,
                qrencode_installed=False,
                public_ip="93.184.216.77",
            )
            sys_adapter = make_system_adapter(
                root,
                runner,
                is_root=False,
                tun_available=False,
                os_id="fedora",
                os_version="rawhide",
            )

            # 1) System mode --dry-run does not hard-fail on non-root/unsupported OS/no TUN/no wg
            out_sys, err_sys = EncodedStringIO(), EncodedStringIO()
            code_sys = main(
                ["init", "--non-interactive", "--dry-run"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_sys,
                stderr=err_sys,
                env={},
            )
            self.assertEqual(code_sys, 0, err_sys.getvalue())
            self.assertIn("[DRY-RUN: requires root privileges (sudo)]", out_sys.getvalue())
            self.assertIn(
                "[DRY-RUN: requires supported OS (Ubuntu 22.04/24.04, Debian 12, "
                "RHEL/Rocky/AlmaLinux/Oracle Linux/CentOS Stream 9/10, Fedora 40+)]",
                out_sys.getvalue(),
            )
            self.assertIn("[DRY-RUN: requires /dev/net/tun device]", out_sys.getvalue())
            self.assertIn("[DRY-RUN: requires wireguard-tools (wg, wg-quick)]", out_sys.getvalue())
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, out_sys.getvalue())
            self.assertFalse(sys_adapter.paths.default_config_dir.exists())
            assert_pure_ascii_7bit(out_sys.getvalue())

            # 1a) Fedora rawhide live mode exits 3 (unsupported OS)
            runner_rawhide_live = make_standard_runner(public_ip="93.184.216.77")
            sys_rawhide_live = make_system_adapter(
                root / "rawhide-live",
                runner_rawhide_live,
                is_root=True,
                tun_available=True,
                os_id="fedora",
                os_version="rawhide",
            )
            out_rh_live, err_rh_live = EncodedStringIO(), EncodedStringIO()
            code_rh_live = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.77"],
                system=sys_rawhide_live,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_rh_live,
                stderr=err_rh_live,
                env={},
            )
            self.assertEqual(code_rh_live, int(ExitCode.ENV_ERROR), err_rh_live.getvalue())
            self.assertEqual(out_rh_live.getvalue(), "")
            self.assertIn("Unsupported operating system: fedora rawhide.", err_rh_live.getvalue())
            self.assertIn("Fedora 40+", err_rh_live.getvalue())
            assert_pure_ascii_7bit(err_rh_live.getvalue())
            self.assertFalse(sys_rawhide_live.paths.default_config_dir.exists())
            self.assertEqual(runner_rawhide_live.calls, [])

            # 1a-el8) EL8 matrix: --dry-run exits 0 with warning preview; live mode exits 3
            for el8_id, el8_ver in (
                ("rhel", "8.9"),
                ("rocky", "8.10"),
                ("almalinux", "8.10"),
                ("ol", "8.9"),
                ("centos", "8"),
            ):
                el8_slug = f"el8-{el8_id}-{el8_ver}"
                runner_el8_dry = make_standard_runner(public_ip="93.184.216.79")
                sys_el8_dry = make_system_adapter(
                    root / f"{el8_slug}-dry",
                    runner_el8_dry,
                    is_root=True,
                    tun_available=True,
                    os_id=el8_id,
                    os_version=el8_ver,
                )
                out_el8_dry, err_el8_dry = EncodedStringIO(), EncodedStringIO()
                code_el8_dry = main(
                    ["init", "--non-interactive", "--dry-run"],
                    system=sys_el8_dry,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_el8_dry,
                    stderr=err_el8_dry,
                    env={},
                )
                self.assertEqual(code_el8_dry, 0, f"{el8_id} {el8_ver}: {err_el8_dry.getvalue()}")
                self.assertIn(
                    "[DRY-RUN: requires supported OS (Ubuntu 22.04/24.04, Debian 12, "
                    "RHEL/Rocky/AlmaLinux/Oracle Linux/CentOS Stream 9/10, Fedora 40+)]",
                    out_el8_dry.getvalue(),
                )
                assert_pure_ascii_7bit(out_el8_dry.getvalue())
                assert_pure_ascii_7bit(err_el8_dry.getvalue())
                self.assertFalse(sys_el8_dry.paths.default_config_dir.exists())

                runner_el8_live = make_standard_runner(public_ip="93.184.216.79")
                sys_el8_live = make_system_adapter(
                    root / f"{el8_slug}-live",
                    runner_el8_live,
                    is_root=True,
                    tun_available=True,
                    os_id=el8_id,
                    os_version=el8_ver,
                )
                out_el8_live, err_el8_live = EncodedStringIO(), EncodedStringIO()
                code_el8_live = main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.79"],
                    system=sys_el8_live,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_el8_live,
                    stderr=err_el8_live,
                    env={},
                )
                self.assertEqual(
                    code_el8_live,
                    int(ExitCode.ENV_ERROR),
                    f"{el8_id} {el8_ver}: {err_el8_live.getvalue()}",
                )
                self.assertEqual(out_el8_live.getvalue(), "")
                self.assertIn(
                    f"Unsupported operating system: {el8_id} {el8_ver}.",
                    err_el8_live.getvalue(),
                )
                self.assertIn(
                    "RHEL/Rocky/AlmaLinux/Oracle Linux/CentOS Stream 9/10",
                    err_el8_live.getvalue(),
                )
                assert_pure_ascii_7bit(err_el8_live.getvalue())
                self.assertFalse(sys_el8_live.paths.default_config_dir.exists())
                self.assertEqual(runner_el8_live.calls, [])

            # 1b) Rocky 9 --dry-run with firewalld + dnf + SELinux Enforcing executes zero mutating commands
            fwd_dry_dir = root / "rocky-dry-root" / "etc" / "firewalld"
            runner_rocky_dry = make_standard_runner(
                wg_installed=False,
                qrencode_installed=False,
                has_firewalld=True,
                firewalld_active=False,
                firewalld_dir=fwd_dry_dir,
                selinux_mode="Enforcing",
                has_restorecon=True,
                public_ip="93.184.216.78",
            )
            sys_rocky_dry = make_system_adapter(
                root / "rocky-dry-root",
                runner_rocky_dry,
                is_root=False,
                tun_available=False,
                os_id="rocky",
                os_version="9.4",
            )
            out_rd, err_rd = EncodedStringIO(), EncodedStringIO()
            code_rd = main(
                [
                    "init",
                    "--non-interactive",
                    "--dry-run",
                    "--enable-firewall",
                    "--auto-install-deps",
                ],
                system=sys_rocky_dry,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_rd,
                stderr=err_rd,
                env={},
            )
            self.assertEqual(code_rd, 0, err_rd.getvalue())
            self.assertIn("dnf install -y -q wireguard-tools", out_rd.getvalue())
            self.assertIn("firewall-offline-cmd", out_rd.getvalue())
            self.assertNotIn("apt-get", out_rd.getvalue())
            self.assertFalse(sys_rocky_dry.paths.default_config_dir.exists())
            self.assertFalse(fwd_dry_dir.exists())
            self._assert_dry_run_calls_readonly(runner_rocky_dry.calls)

            # 1c) Rocky 9 active FIREWALLD --dry-run delegates read-only firewall-cmd queries with zero mutations
            fwd_act_dry_dir = root / "rocky-active-dry-root" / "etc" / "firewalld"
            runner_rocky_act_dry = make_standard_runner(
                wg_installed=True,
                qrencode_installed=True,
                has_firewalld=True,
                firewalld_active=True,
                firewalld_default_zone="public",
                firewalld_active_zones={"public": ["eth0"], "trusted": []},
                firewalld_dir=fwd_act_dry_dir,
                has_nft=True,
                selinux_mode="Enforcing",
                has_restorecon=True,
                public_ip="93.184.216.80",
                ssh_ports=(22,),
            )
            sys_rocky_act_dry = make_system_adapter(
                root / "rocky-active-dry-root",
                runner_rocky_act_dry,
                is_root=True,
                os_id="rocky",
                os_version="9.4",
                ssh_ports=(22,),
            )
            out_rad, err_rad = EncodedStringIO(), EncodedStringIO()
            code_rad = main(
                ["init", "--non-interactive", "--dry-run"],
                system=sys_rocky_act_dry,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_rad,
                stderr=err_rad,
                env={},
            )
            self.assertEqual(code_rad, 0, err_rad.getvalue())
            self.assertIn("Firewall: firewalld (modify)", out_rad.getvalue())
            self.assertIn("firewall-cmd --permanent", out_rad.getvalue())
            self.assertIn("firewall-cmd --reload", out_rad.getvalue())
            self.assertNotIn("firewall-offline-cmd", out_rad.getvalue())
            assert_pure_ascii_7bit(out_rad.getvalue())
            assert_pure_ascii_7bit(err_rad.getvalue())
            self.assertFalse(sys_rocky_act_dry.paths.default_config_dir.exists())
            self.assertFalse(fwd_act_dry_dir.exists())

            fwd_act_calls = [
                call.args
                for call in runner_rocky_act_dry.calls
                if call.args and call.args[0] == "firewall-cmd"
            ]
            self.assertIn(("firewall-cmd", "--state"), fwd_act_calls)
            self.assertIn(("firewall-cmd", "--get-default-zone"), fwd_act_calls)
            self.assertIn(("firewall-cmd", "--get-active-zones"), fwd_act_calls)
            self._assert_dry_run_calls_readonly(runner_rocky_act_dry.calls)

            # 2) --dry-run overrides implicit & explicit --output-only (missing wg/qrencode still Exit 0!)
            custom_dir = root / "dry-custom"
            out_ov, err_ov = EncodedStringIO(), EncodedStringIO()
            code_ov = main(
                [
                    "init",
                    "--non-interactive",
                    "--dry-run",
                    "--output-only",
                    "--config-dir",
                    str(custom_dir),
                    "--endpoint",
                    "203.0.113.77",
                ],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_ov,
                stderr=err_ov,
            )
            self.assertEqual(code_ov, 0, err_ov.getvalue())
            self.assertFalse(custom_dir.exists())
            self.assertNotIn("enabling --output-only mode", err_ov.getvalue())

            # 3) peer add --dry-run when wg & qrencode missing uses placeholders
            ctx = ExecutionContext.create(config_dir=custom_dir, system=sys_adapter)
            write_sample_server(ctx, with_peer=False)
            out_pa, err_pa = EncodedStringIO(), EncodedStringIO()
            code_pa = main(
                ["peer", "add", "alice", "--non-interactive", "--dry-run", "--qr", "--config-dir", str(custom_dir)],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_pa,
                stderr=err_pa,
            )
            self.assertEqual(code_pa, 0, err_pa.getvalue())
            self.assertIn(DRY_RUN_SERVER_PUBLIC_KEY_PLACEHOLDER, out_pa.getvalue())
            self.assertIn(DRY_RUN_KEY_PLACEHOLDER, out_pa.getvalue())
            self.assertIn("[DRY-RUN: requires wireguard-tools (wg)]", out_pa.getvalue())
            self.assertIn("[DRY-RUN: requires qrencode]", out_pa.getvalue())
            self.assertFalse((custom_dir / "clients" / "alice.conf").exists())
            assert_no_secrets_leaked(out_pa.getvalue() + err_pa.getvalue(), SERVER_PRIV)

    def test_non_system_config_dir_implicit_output_only_and_menu_propagation_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(wg_installed=True, qrencode_installed=True)
            sys_adapter = make_system_adapter(
                root,
                runner,
                is_root=False,
                tun_available=False,
                os_id="alpine",
                os_version="3.19",
            )
            custom_dir = root / "portable-wg"

            # 1) init in non-system --config-dir skips root/OS/TUN/sysctl/firewall/systemd
            out_i, err_i = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--config-dir", str(custom_dir), "--endpoint", "vpn.example.org"],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_i,
                    stderr=err_i,
                ),
                0,
                err_i.getvalue(),
            )
            self.assertIn("enabling --output-only mode", err_i.getvalue())
            assert_tree_permissions(custom_dir)
            self.assertFalse(sys_adapter.paths.sysctl_conf_path.exists())
            mutating = [
                c.args
                for c in runner.calls
                if c.args[0]
                in (
                    "systemctl",
                    "ufw",
                    "firewall-cmd",
                    "firewall-offline-cmd",
                    "nft",
                    "iptables",
                    "apt-get",
                    "dnf",
                    "restorecon",
                )
            ]
            self.assertEqual(mutating, [])

            # 2) peer add in non-system --config-dir skips wg syncconf with warning
            out_a, err_a = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "add", "alice", "--non-interactive", "--config-dir", str(custom_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_a,
                    stderr=err_a,
                ),
                0,
            )
            self.assertIn("not synchronized (--output-only mode)", err_a.getvalue())
            self.assertFalse(any(c.args[:2] == ("wg", "syncconf") for c in runner.calls))

            # 3) Missing qrencode in non-system --config-dir forbids apt-get/dnf even with --auto-install-deps (Exit 3)
            runner_noqr = make_standard_runner(wg_installed=True, qrencode_installed=False)
            sys_noqr = make_system_adapter(root, runner_noqr, is_root=True)
            out_q, err_q = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--non-interactive", "--auto-install-deps", "--config-dir", str(custom_dir)],
                    system=sys_noqr,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_q,
                    stderr=err_q,
                ),
                int(ExitCode.ENV_ERROR),
            )
            self.assertFalse(any(c.args[0] in ("apt-get", "dnf") for c in runner_noqr.calls))

            # 3b) Rocky 9 + SELinux Enforcing + active firewalld in --output-only and non-system --config-dir
            #     also forbids dnf, firewall-cmd, firewall-offline-cmd, and restorecon!
            runner_rocky_oo = make_standard_runner(
                wg_installed=True,
                qrencode_installed=True,
                has_firewalld=True,
                firewalld_active=True,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            sys_rocky_oo = make_system_adapter(
                root / "rocky-oo",
                runner_rocky_oo,
                is_root=True,
                os_id="rocky",
                os_version="9.4",
            )
            rocky_custom_dir = root / "rocky-portable-wg"
            for extra_args in (
                ["--config-dir", str(rocky_custom_dir)],
                ["--output-only"],
            ):
                runner_rocky_oo.calls.clear()
                self.assertEqual(
                    main(
                        ["init", "--non-interactive", "--enable-firewall", "--endpoint", "vpn.rocky.test", *extra_args],
                        system=sys_rocky_oo,
                        stdin=EncodedStringIO("", is_tty=False),
                        stdout=EncodedStringIO(),
                        stderr=EncodedStringIO(),
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        ["peer", "add", "bob", "--non-interactive", *extra_args],
                        system=sys_rocky_oo,
                        stdin=EncodedStringIO("", is_tty=False),
                        stdout=EncodedStringIO(),
                        stderr=EncodedStringIO(),
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        ["peer", "remove", "bob", "--non-interactive", "--yes", *extra_args],
                        system=sys_rocky_oo,
                        stdin=EncodedStringIO("", is_tty=False),
                        stdout=EncodedStringIO(),
                        stderr=EncodedStringIO(),
                    ),
                    0,
                )
                forbidden_rocky = [
                    c.args
                    for c in runner_rocky_oo.calls
                    if c.args[0]
                    in (
                        "systemctl",
                        "ufw",
                        "firewall-cmd",
                        "firewall-offline-cmd",
                        "nft",
                        "iptables",
                        "apt-get",
                        "dnf",
                        "restorecon",
                        "getenforce",
                    )
                ]
                self.assertEqual(forbidden_rocky, [], extra_args)

            runner_rocky_noqr = make_standard_runner(
                wg_installed=True,
                qrencode_installed=False,
                selinux_mode="Enforcing",
                has_restorecon=True,
            )
            sys_rocky_noqr = make_system_adapter(
                root / "rocky-noqr",
                runner_rocky_noqr,
                is_root=True,
                os_id="rocky",
                os_version="9.4",
            )
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "carol",
                        "--non-interactive",
                        "--qr",
                        "--auto-install-deps",
                        "--config-dir",
                        str(rocky_custom_dir),
                    ],
                    system=sys_rocky_noqr,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.ENV_ERROR),
            )
            self.assertFalse(
                any(c.args[0] in ("apt-get", "dnf", "restorecon", "firewall-cmd", "firewall-offline-cmd") for c in runner_rocky_noqr.calls)
            )

            # 4) peer remove succeeds in --output-only even without wg installed
            runner_nowg = make_standard_runner(wg_installed=False, qrencode_installed=False)
            sys_nowg = make_system_adapter(root, runner_nowg, is_root=False)
            self.assertEqual(
                main(
                    ["peer", "remove", "alice", "--non-interactive", "--yes", "--config-dir", str(custom_dir)],
                    system=sys_nowg,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                0,
            )
            self.assertFalse((custom_dir / "clients" / "alice.conf").exists())

            # 5) Standalone menu with non-system --config-dir propagates implicit --output-only through init & first peer
            menu_dir = root / "menu-portable"
            scripted = "\n".join(
                [
                    "y",           # start init
                    "10.20.30.40", # endpoint (not auto-detected in output-only)
                    "",            # port
                    "",            # subnet
                    "n",           # IPv6
                    "1",           # full tunnel
                    "",            # DNS
                    "y",           # security preset
                    "y",           # apply init (firewall prompt skipped in output-only!)
                    "y",           # add first peer
                    "firstpeer",   # peer name
                    "y",           # default policy
                    "2",           # save 0600 only
                    "y",           # confirm peer
                    "0",           # exit menu
                ]
            ) + "\n"
            out_m, err_m = EncodedStringIO(is_tty=True), EncodedStringIO(is_tty=True)
            self.assertEqual(
                main(
                    ["--config-dir", str(menu_dir)],
                    system=sys_adapter,
                    stdin=EncodedStringIO(scripted, is_tty=True),
                    stdout=out_m,
                    stderr=err_m,
                ),
                0,
                err_m.getvalue(),
            )
            self.assertTrue((menu_dir / "clients" / "firstpeer.conf").exists())
            assert_tree_permissions(menu_dir)
            self.assertNotIn("Firewall setup:", err_m.getvalue())

    def test_auto_install_deps_system_mode_and_stream_isolation_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(wg_installed=True, qrencode_installed=False)

            def handle_apt_install(args: tuple[str, ...], **_kw: object) -> CommandResult:
                if "qrencode" in args:
                    runner.which_map["qrencode"] = "/usr/bin/qrencode"
                return CommandResult(args, 0, "Setting up qrencode ...\n", "")

            runner.set_response(["apt-get", "install", "-y", "-qq", "qrencode"], handle_apt_install)
            sys_adapter = make_system_adapter(root, runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_adapter)
            write_sample_server(ctx, with_peer=True)

            out_qr, err_qr = EncodedStringIO(), EncodedStringIO()
            code = main(
                ["peer", "qr", "alice", "--non-interactive", "--auto-install-deps", "--qr-format", "ascii"],
                system=sys_adapter,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_qr,
                stderr=err_qr,
            )
            self.assertEqual(code, 0, err_qr.getvalue())
            self.assertEqual(out_qr.getvalue().strip(), "### QR-ASCII ###")
            self.assertIn("Setting up qrencode", err_qr.getvalue())
            apt_calls = [c for c in runner.calls if c.args and c.args[0] == "apt-get"]
            self.assertEqual(len(apt_calls), 2)
            self.assertEqual(apt_calls[0].env.get("DEBIAN_FRONTEND"), "noninteractive")
            self.assertEqual(apt_calls[1].env.get("LC_ALL"), "C")
            self.assertIs(apt_calls[1].stream_to_stderr, err_qr)

            # Non-root or apt-get failure returns Exit 3
            runner_fail = make_standard_runner(wg_installed=True, qrencode_installed=False)
            runner_fail.set_response(
                ["apt-get", "update", "-qq"],
                CommandResult(("apt-get", "update", "-qq"), 100, "", "E: Unable to fetch"),
            )
            sys_nonroot = make_system_adapter(root, runner_fail, is_root=False)
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--non-interactive", "--auto-install-deps"],
                    system=sys_nonroot,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.ENV_ERROR),
            )
            sys_root_fail = make_system_adapter(root, runner_fail, is_root=True)
            self.assertEqual(
                main(
                    ["peer", "qr", "alice", "--non-interactive", "--auto-install-deps"],
                    system=sys_root_fail,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.ENV_ERROR),
            )

    def test_rollback_exit5_exit6_sigint_and_init_force_archive_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) init failure -> Exit 5 rollback removes created files & temp snapshots
            runner1 = make_standard_runner()
            runner1.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "systemd boom"),
            )
            sys1 = make_system_adapter(root / "rb1", runner1, is_root=True)
            out1, err1 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                    system=sys1,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out1,
                    stderr=err1,
                ),
                int(ExitCode.ROLLBACK_OK),
            )
            self.assertIn("[ROLLED BACK]", err1.getvalue())
            self.assertFalse(sys1.paths.default_config_dir.exists())
            self.assertFalse(sys1.paths.sysctl_conf_path.exists())

            # 2) init --force failure preserves backups/ archive AND restores prior config -> Exit 5
            runner2 = make_standard_runner()
            sys2 = make_system_adapter(root / "rb2", runner2, is_root=True)
            ctx2 = ExecutionContext.create(system=sys2)
            write_sample_server(ctx2, endpoint="198.51.100.1", with_peer=True)
            orig_conf = read_secure_file(ctx2.config_path)
            orig_alice = read_secure_file(ctx2.client_config_path("alice"))
            runner2.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "start failed"),
            )
            out2, err2 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--force", "--endpoint", "203.0.113.20"],
                    system=sys2,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out2,
                    stderr=err2,
                ),
                int(ExitCode.ROLLBACK_OK),
            )
            self.assertEqual(read_secure_file(ctx2.config_path), orig_conf)
            self.assertEqual(read_secure_file(ctx2.client_config_path("alice")), orig_alice)
            archives = list(ctx2.backups_dir.glob("wg0-*"))
            self.assertEqual(len(archives), 1)
            assert_tree_permissions(ctx2.config_dir)
            self.assertEqual(list(ctx2.config_dir.glob(".wg-setup-tx-*")), [])

            # 3) peer add --output --force --qr failure on qrencode restores external file -> Exit 5
            runner3 = make_standard_runner(iface_up=True)
            runner3.set_response(
                ["qrencode", "-t", "ASCII"],
                CommandResult(("qrencode", "-t", "ASCII"), 1, "", "qr failed"),
            )
            sys3 = make_system_adapter(root / "rb3", runner3, is_root=True)
            ctx3 = ExecutionContext.create(system=sys3)
            write_sample_server(ctx3, with_peer=False)
            ext_dir = ensure_secure_dir(root / "rb3-ext", mode=0o700)
            ext_file = ext_dir / "bob.conf"
            ext_file.write_text("PREVIOUS_EXT\n", encoding="utf-8")
            os.chmod(ext_file, 0o600)
            out3, err3 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "bob",
                        "--non-interactive",
                        "--output",
                        str(ext_file),
                        "--force",
                        "--qr",
                        "--qr-format",
                        "ascii",
                    ],
                    system=sys3,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out3,
                    stderr=err3,
                ),
                int(ExitCode.ROLLBACK_OK),
            )
            self.assertEqual(ext_file.read_text(encoding="utf-8"), "PREVIOUS_EXT\n")
            assert_file_mode(ext_file, 0o600)
            self.assertFalse((ctx3.clients_dir / "bob.conf").exists())
            srv3 = load_server_config_file(ctx3.config_path, interface_name="wg0")
            self.assertEqual(srv3.peers, [])

            # 4) SIGINT clean rollback -> Exit 130; SIGINT + rollback failure -> Exit 6 priority
            runner4 = make_standard_runner()
            runner4.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], KeyboardInterrupt())
            sys4 = make_system_adapter(root / "rb4", runner4, is_root=True)
            out4, err4 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                    system=sys4,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out4,
                    stderr=err4,
                ),
                int(ExitCode.SIGINT),
            )
            self.assertIn("[ROLLED BACK]", err4.getvalue())

            runner5 = make_standard_runner()
            runner5.set_response(["systemctl", "enable", "--now", "wg-quick@wg0"], KeyboardInterrupt())
            runner5.set_response(["sysctl", "--system"], RuntimeError("rollback sysctl boom"))
            sys5 = make_system_adapter(root / "rb5", runner5, is_root=True)
            out5, err5 = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                    system=sys5,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out5,
                    stderr=err5,
                ),
                int(ExitCode.ROLLBACK_FAILED),
            )
            self.assertIn("[ROLLBACK FAILED]", err5.getvalue())
            self.assertIn("Preserved transaction snapshot", err5.getvalue())

    def test_lc_all_c_term_dumb_non_root_and_unsafe_output_security_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = make_standard_runner(qrencode_installed=True)

            # Non-root system mode blocked -> Exit 3, no /etc/wireguard created
            sys_nonroot = make_system_adapter(root / "nonroot", runner, is_root=False)
            out_nr, err_nr = EncodedStringIO(), EncodedStringIO()
            self.assertEqual(
                main(
                    ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                    system=sys_nonroot,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=out_nr,
                    stderr=err_nr,
                ),
                int(ExitCode.ENV_ERROR),
            )
            self.assertFalse(sys_nonroot.paths.default_config_dir.exists())

            # LC_ALL=C + TERM=dumb auto QR format selects -t ASCII and pure 7-bit ASCII output
            sys_root = make_system_adapter(root / "ascii", runner, is_root=True)
            ctx = ExecutionContext.create(system=sys_root)
            write_sample_server(ctx, with_peer=True)
            out_ascii = EncodedStringIO(encoding="ascii", is_tty=True)
            err_ascii = EncodedStringIO(encoding="ascii", is_tty=True)
            code_qr = main(
                ["peer", "qr", "alice", "--non-interactive", "--qr-format", "auto"],
                system=sys_root,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=out_ascii,
                stderr=err_ascii,
                env={"LC_ALL": "C", "TERM": "dumb"},
            )
            self.assertEqual(code_qr, 0, err_ascii.getvalue())
            qr_call = next(c for c in runner.calls if c.args and c.args[0] == "qrencode")
            self.assertEqual(qr_call.args, ("qrencode", "-t", "ASCII"))
            assert_pure_ascii_7bit(out_ascii.getvalue())
            assert_pure_ascii_7bit(err_ascii.getvalue())
            assert_no_secrets_leaked(
                out_ascii.getvalue() + err_ascii.getvalue(),
                SERVER_PRIV,
                PEER1_PRIV,
                PEER1_PSK,
            )

            # Unsafe --output targets: symlink -> Exit 2; inside config_dir -> Exit 4
            ext_dir = ensure_secure_dir(root / "unsafe-ext", mode=0o700)
            symlink_target = ext_dir / "link.conf"
            os.symlink(ext_dir / "real.conf", symlink_target)
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "bob",
                        "--non-interactive",
                        "--output",
                        str(symlink_target),
                        "--force",
                    ],
                    system=sys_root,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.USAGE_ERROR),
            )
            self.assertEqual(
                main(
                    [
                        "peer",
                        "add",
                        "bob",
                        "--non-interactive",
                        "--output",
                        str(ctx.clients_dir / "bob.conf"),
                    ],
                    system=sys_root,
                    stdin=EncodedStringIO("", is_tty=False),
                    stdout=EncodedStringIO(),
                    stderr=EncodedStringIO(),
                ),
                int(ExitCode.CONFLICT_ERROR),
            )

    def test_m12_p2_34_route_conflict_undetected_ssh_none_to_nftables_rollback_and_mock_runner(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) MockRunner control-char guard, unstubbed which_map=None -> WgEnvironmentError,
            #    and public_ip=None stubbing ("ip", "-6", "-o", "addr", "show").
            runner_strict = make_standard_runner(public_ip=None, has_nft=False)
            with self.assertRaises(ValidationError):
                runner_strict.run(["echo", "bad\narg"])
            with self.assertRaises(WgEnvironmentError):
                runner_strict.run(["nft", "-c", "-f", "/tmp/fake"])
            v6_probe = runner_strict.run(["ip", "-6", "-o", "addr", "show", "dev", "eth0"], check=False)
            self.assertEqual(v6_probe.stdout, "")

            # 2) Host route conflict -> Exit 4 via cli.main
            runner_route = make_standard_runner()
            runner_route.set_response(
                ["ip", "-4", "route", "show"],
                CommandResult(("ip", "-4", "route", "show"), 0, "10.8.0.0/24 dev eth1\n", ""),
            )
            sys_route = make_system_adapter(root / "route-host", runner_route, is_root=True)
            err_route = EncodedStringIO()
            rc_route = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.10"],
                system=sys_route,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=err_route,
            )
            self.assertEqual(rc_route, int(ExitCode.CONFLICT_ERROR))
            self.assertIn("conflicts with existing host route", err_route.getvalue())
            self.assertFalse(sys_route.paths.default_config_dir.exists())

            # 3) --enable-firewall with undetected/empty SSH -> Exit 4 via cli.main
            runner_nossh = make_standard_runner(has_nft=True, ssh_ports=())
            sys_nossh = make_system_adapter(root / "nossh-host", runner_nossh, is_root=True, ssh_ports=())
            sys_nossh.paths.sshd_config.unlink()
            err_nossh = EncodedStringIO()
            rc_nossh = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.11", "--enable-firewall"],
                system=sys_nossh,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=err_nossh,
                env={},
            )
            self.assertEqual(rc_nossh, int(ExitCode.CONFLICT_ERROR))
            self.assertIn("SSH", err_nossh.getvalue())
            self.assertFalse(sys_nossh.paths.nftables_conf.exists())

            # 4) NONE -> NFTABLES rollback (disable --now nftables BEFORE restoring /etc/nftables.conf & nft -f -)
            runner_nft_rb = make_standard_runner(
                has_ufw=False,
                has_nft=True,
                has_iptables=False,
                has_ip6tables=False,
                ssh_ports=(22,),
            )
            runner_nft_rb.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "wg start fail"),
            )
            sys_nft_rb = make_system_adapter(root / "nft-rb", runner_nft_rb, is_root=True, ssh_ports=(22,))
            err_nft_rb = EncodedStringIO()
            rc_nft_rb = main(
                ["init", "--non-interactive", "--endpoint", "203.0.113.12", "--enable-firewall"],
                system=sys_nft_rb,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=err_nft_rb,
            )
            self.assertEqual(rc_nft_rb, int(ExitCode.ROLLBACK_OK), err_nft_rb.getvalue())
            self.assertFalse(sys_nft_rb.paths.nftables_conf.exists())
            call_args = [c.args for c in runner_nft_rb.calls]
            disable_idx = call_args.index(("systemctl", "disable", "--now", "nftables"))
            restore_idx = call_args.index(("nft", "-f", "-"))
            self.assertLess(disable_idx, restore_idx)

    def test_m12_p2_34_init_force_was_up_rollback_exit6_archive_and_subprocess_peer_remove_e2e(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) init --force failure rollback with was_up=True, svc_enabled=False -> Exit 5
            runner_up = make_standard_runner(iface_up=True, svc_enabled=False)
            sys_up = make_system_adapter(root / "force-up", runner_up, is_root=True)
            ctx_up = ExecutionContext.create(system=sys_up)
            write_sample_server(ctx_up, endpoint="198.51.100.1", with_peer=True)
            orig_conf = read_secure_file(ctx_up.config_path)
            orig_alice = read_secure_file(ctx_up.client_config_path("alice"))
            runner_up.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "start boom"),
            )
            err_up = EncodedStringIO()
            rc_up = main(
                ["init", "--non-interactive", "--force", "--endpoint", "203.0.113.20"],
                system=sys_up,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=err_up,
            )
            self.assertEqual(rc_up, int(ExitCode.ROLLBACK_OK), err_up.getvalue())
            self.assertEqual(read_secure_file(ctx_up.config_path), orig_conf)
            self.assertEqual(read_secure_file(ctx_up.client_config_path("alice")), orig_alice)
            self.assertTrue(any(c.args == ("systemctl", "start", "wg-quick@wg0") for c in runner_up.calls))
            self.assertEqual(len(list(ctx_up.backups_dir.glob("wg0-*"))), 1)

            # 2) Exit 6 preserving & reporting existing archive
            runner_rb6 = make_standard_runner(iface_up=True, svc_enabled=False)
            sys_rb6 = make_system_adapter(root / "force-rb6", runner_rb6, is_root=True)
            ctx_rb6 = ExecutionContext.create(system=sys_rb6)
            write_sample_server(ctx_rb6, endpoint="198.51.100.2", with_peer=True)
            runner_rb6.set_response(
                ["systemctl", "enable", "--now", "wg-quick@wg0"],
                CommandResult(("systemctl", "enable", "--now", "wg-quick@wg0"), 1, "", "start boom"),
            )
            runner_rb6.set_response(
                ["systemctl", "start", "wg-quick@wg0"],
                CommandResult(("systemctl", "start", "wg-quick@wg0"), 1, "", "restore start boom"),
            )
            err_rb6 = EncodedStringIO()
            rc_rb6 = main(
                ["init", "--non-interactive", "--force", "--endpoint", "203.0.113.21"],
                system=sys_rb6,
                stdin=EncodedStringIO("", is_tty=False),
                stdout=EncodedStringIO(),
                stderr=err_rb6,
            )
            self.assertEqual(rc_rb6, int(ExitCode.ROLLBACK_FAILED))
            err_rb6_text = err_rb6.getvalue()
            self.assertIn("[ROLLBACK FAILED]", err_rb6_text)
            self.assertIn("Preserved transaction snapshot for manual restore:", err_rb6_text)
            self.assertIn("Preserved configuration archive:", err_rb6_text)
            archives_rb6 = list(ctx_rb6.backups_dir.glob("wg0-*"))
            self.assertEqual(len(archives_rb6), 1)
            self.assertIn(str(archives_rb6[0]), err_rb6_text)

            # 3) Subprocess E2E: python3 -m wg_setup peer remove alice --non-interactive --yes --config-dir <tmp>
            sub_dir = root / "sub-remove-wg"
            ctx_sub = ExecutionContext.create(config_dir=sub_dir)
            write_sample_server(ctx_sub, with_peer=True)

            env = dict(os.environ)
            src_path = str(_REPO_ROOT / "src")
            env["PYTHONPATH"] = (
                f"{src_path}{os.pathsep}{env['PYTHONPATH']}"
                if env.get("PYTHONPATH")
                else src_path
            )
            env["LC_ALL"] = "C"
            env["TERM"] = "dumb"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "wg_setup",
                    "peer",
                    "remove",
                    "alice",
                    "--non-interactive",
                    "--yes",
                    "--config-dir",
                    str(sub_dir),
                ],
                input="",
                text=True,
                capture_output=True,
                env=env,
                cwd=str(_REPO_ROOT),
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertIn("not synchronized (--output-only mode)", proc.stderr)
            self.assertIn("[OK] Removed peer 'alice'", proc.stderr)
            assert_pure_ascii_7bit(proc.stderr)
            self.assertFalse((sub_dir / "clients" / "alice.conf").exists())
            reloaded_sub = load_server_config_file(sub_dir / "wg0.conf", interface_name="wg0")
            self.assertEqual(reloaded_sub.peers, [])
            assert_tree_permissions(sub_dir)


if __name__ == "__main__":
    unittest.main()
