# SPEC: WireGuard Setup Script

## 1. Core Goals & Non-Goals [User-Only: Agents MUST NOT Modify]
- **Goal:** A reusable CLI tool to easily deploy a WireGuard VPN server on Linux servers and add, remove, and issue QR codes for peers (clients).
- **Non-Goals (Not Implemented for Now):** Web UI dashboard, Windows server support, multi-VPN hub-and-spoke clustering.

## 2. Current Milestone (`v0.2.0` — RHEL/Fedora Family Support) [Locked Until Milestone Completion: Agents MUST NOT Modify Milestone Goals]
> **Scope Lock Policy:** Agents MUST NOT modify, weaken, or remove the goals or completion criteria of any active or planned milestone below prior to milestone completion without explicit user approval. Agents may only update task checkboxes upon verified completion.

- **Current Release Baseline:** `v0.1.0` (`M1`–`M13` completed; 232 tests / 441 subtests passing); `M14` specification & architecture finalized.
- **Active Milestone:** `M15` (Ready for implementation).

### M15: OS Detection, `dnf` Package Abstraction, `sshd.socket` & SELinux System Layer *(Active — Goals Locked)*
- [ ] Extend OS detection in `system.py` using explicit `ID` allowlist and ASCII-only regex `VERSION_ID` parsing (`ubuntu` exact `22.04`/`24.04`, `debian` major `12`, `rhel`/`rocky`/`almalinux`/`ol`/`centos` major `9`/`10` excluding EL8, `fedora` integer major `>= 40` rejecting non-numeric `rawhide`), preserving `detect_os()`'s 3-tuple return signature `(os_id, os_version, is_supported)` and adding a `get_os_family()` helper (`"debian"` vs `"rhel"`).
- [ ] Abstract package installation by OS family (`apt-get` on Debian/Ubuntu vs `dnf install -y -q` on RHEL/clones/Fedora with `LC_ALL=C`, `stdin=DEVNULL`, and `stderr` stream isolation), enforcing the conservative EPEL/CRB policy (no silent third-party repo enablement; Exit `3` with OS-specific EPEL/CRB guidance on RHEL/clones only, omitting EPEL guidance on Fedora).
- [ ] Extend `SystemPaths` (and `SystemPaths.under_root()`) with `sshd.socket` paths, `nftables_sysconfig_conf` (`/etc/sysconfig/nftables.conf`), `firewalld_dir` (`/etc/firewalld`), `iptables_init` (`/usr/libexec/iptables/iptables.init`), `ip6tables_init` (`/usr/libexec/iptables/ip6tables.init`), and `selinux_enforce` (`/sys/fs/selinux/enforce`); implement strict all-argument read-only validation for `firewall-cmd` (handling `--zone=`/`--policy=`/`--permanent` before inspection flags) plus `getenforce` in `DryRunCommandRunner` while preserving `_DEFAULT_READONLY_PREFIXES` semantics and blocking `firewall-offline-cmd`/`restorecon`/`dnf`; add `sshd.socket` detection alongside `ssh.socket` in `network.py` and best-effort SELinux `restorecon` helper (existing paths only; system mode only; never in `--dry-run`, `--output-only`, or non-system `--config-dir`).
- [ ] Update `tests/conftest.py`, `tests/unit/test_system.py` (replacing the legacy `rocky 9.3` unsupported-OS assertion with genuinely unsupported OSes such as EL8/Fedora `rawhide`/Alpine and adding full RHEL/clones/Fedora, `dnf`/EPEL, `DryRunCommandRunner` `firewall-cmd` arg-order, and SELinux unit tests), `tests/unit/test_network.py` (`sshd.socket` tests + updated `systemctl` call count), and `sshd.socket` mock stubs in `tests/unit/test_service.py` / `tests/unit/test_prompts.py`, achieving 100% pass rate with host non-modification.

### M16a: `firewalld` Detection, NAT Integration & RHEL `nftables`/`iptables` Persistence *(Planned — Goals Locked)*
- [ ] Add `FirewallBackend.FIREWALLD` to `models.py` (`PreflightResult.has_firewalld`) and `firewall.py` (`FirewallState.has_firewalld`, `firewalld_active`, zone metadata), implementing detection priority `UFW -> FIREWALLD -> NFTABLES -> IPTABLES -> NONE` (guarding `NFTABLES`/`IPTABLES` checks with `not firewalld_active`) and OS-family-aware `--enable-firewall` selection (`FirewallManager.plan_rules(..., os_family: str = "debian")` for backward compatibility: Debian/Ubuntu `ufw` first; RHEL/Fedora `firewalld` first).
- [ ] Update `select_nat_tool()` and `build_nat_rules()` so `FirewallBackend.FIREWALLD` prefers subnet-scoped `nft` NAT `PostUp`/`PostDown` (falling back to `iptables`/`ip6tables` without redundant `FORWARD` rules).
- [ ] Implement OS-family persistence branching and command previews (`_build_commands_preview()`) for `nftables` (`/etc/sysconfig/nftables.conf` on RHEL/Fedora vs `/etc/nftables.conf` on Debian/Ubuntu) and `iptables` (`SystemPaths.iptables_init`/`ip6tables_init` `save` on RHEL/Fedora with graceful `[WARN]` when absent such as RHEL 10 vs `netfilter-persistent save` on Debian/Ubuntu), plus best-effort `restorecon` on created/restored system files.
- [ ] Update `tests/unit/test_models.py` (`FirewallBackend` enum) and add unit tests in `tests/unit/test_firewall.py` covering `FIREWALLD` detection priority, OS-family selection, `FIREWALLD` NAT rules, and RHEL `nftables`/`iptables-services` persistence & previews, achieving 100% pass rate with host non-modification.

### M16b: `firewalld` Hybrid Apply & Snapshot Rollback Engine *(Planned — Goals Locked)*
- [ ] Implement active `FIREWALLD` application in `firewall.py`: resolve `<ext_nic>`'s egress zone (`--get-zone-of-interface=<ext_nic>`, falling back to `--get-default-zone`), derive safe/idempotent zone & policy names for `--interface` (sanitizing `.`/`+`, handling pre-existing names on `init --force`), snapshot `/etc/firewalld/` XML files and pre-check existing rules (`--query-*`/`--get-zones`/`--get-policies`), register top-priority SSH rich rules (`rule priority="-32768" port port="<port>" protocol="tcp" accept`) + WG UDP port on all active zones + default zone + egress zone, configure dedicated `<iface>` zone & forwarding policy (`<iface_zone> -> <egress_zone>`, `target=ACCEPT`, safe prior to Step 6 `wg-quick` startup) via `--permanent`, and apply with `firewall-cmd --reload` (running in Step 5 before Step 6 `wg-quick` creates `table inet wg_setup_<iface>`).
- [ ] Implement inactive `NONE -> FIREWALLD` zero-lockout activation: snapshot `/etc/firewalld/` XML state, configure permanent SSH rich rules + WG UDP + egress zone resolution + dedicated zone & forwarding policy via `firewall-offline-cmd` (NEVER passing `--permanent`) BEFORE calling `systemctl enable --now firewalld`.
- [ ] Implement safe `FIREWALLD` rollback for both active and `NONE -> FIREWALLD` paths: on `NONE -> FIREWALLD`, run `systemctl disable --now firewalld` FIRST; restore `/etc/firewalld/` XML snapshots preserving existing directory (`0750`) and file (`0644`/`0640`) permissions (NEVER forcing `0700` on `/etc/firewalld/*`), unlink newly created `.xml` and `.xml.old` files, run best-effort `restorecon` on existing paths only, and call `firewall-cmd --reload` on active `firewalld` rollback so pre-existing rules are NEVER deleted.
- [ ] Add comprehensive unit tests in `tests/unit/test_firewall.py` covering active `firewalld`, `NONE -> FIREWALLD` (`firewall-offline-cmd`), egress zone fallback, `init --force` idempotency, pre-existing rule preservation on rollback, `.xml`/`.xml.old` cleanup, and permission preservation, achieving 100% pass rate with host non-modification.

### M17: Service Pipeline, Interactive Prompts, CLI Help & Cross-OS E2E Tests *(Planned — Goals Locked)*
- [ ] Update `service.py` (`_resolve_init_firewall_and_nat` `has_firewalld` checks/messages, `build_init_plan` `FirewallState` propagation of `has_firewalld`/`firewalld_active`, dry-run supported-OS requirement text, OS-aware Plan package commands for `init`/`peer add`, SELinux `restorecon` wiring), `prompts.py` (all 5 `apt-get`/`dnf` dependency prompts), and `cli.py` (3 `--auto-install-deps` `--help` strings) while preserving existing Ubuntu/Debian behavior and 7-bit ASCII/stream-separation invariants.
- [ ] Update `tests/unit/test_service.py`, `tests/unit/test_prompts.py`, `tests/unit/test_cli.py`, and `tests/integration/` (replacing the legacy `fedora 40` unsupported-OS assertion and expanding mutating-command guards with `dnf`/`firewall-cmd`/`firewall-offline-cmd`/`restorecon` in `test_modes_and_security_e2e.py`, plus adding RHEL/Rocky/Fedora + `firewalld`/`dnf`/SELinux E2E suites) with 100% pass rate and host non-modification.

### M18: Cross-OS Audit, Documentation & `v0.2.0` Release Finalization *(Planned — Goals Locked)*
- [ ] Conduct an independent `auditor` pass across all modified and cross-OS scopes (host safety, `0700`/`0600` permissions, SSH lockout prevention, `firewalld`/`nftables`/`iptables` rollback ordering, SELinux isolation, and `SPEC.md` compliance) and resolve all `P0`/`P1`/`P2` findings.
- [ ] Update `README.md` (supported OS matrix, EL9 Python 3.11/3.12 & EPEL/CRB prerequisites, `dnf`, `firewalld`, SELinux notes), bump package version to `0.2.0` in `pyproject.toml`, `src/wg_setup/__init__.py`, and `tests/unit/test_models.py`, verify isolated wheel install + entrypoint smoke checks, and confirm 100% test pass rate with host unmodified.

## 3. Completed Milestones

### M14: `v0.2.0` RHEL/Fedora Family Support Specification & Architecture Finalization *(Completed)*
- [x] Finalized expanded OS support matrix & version matching policy: existing Ubuntu `22.04`/`24.04` and Debian `12` plus RHEL `9`/`10`, Rocky Linux `9`/`10`, AlmaLinux `9`/`10`, Oracle Linux `9`/`10` (`ol`), CentOS Stream `9`/`10` (`centos`), and Fedora `40+` (EL8 excluded; explicit `ID` allowlist; ASCII-only major-version matching for RHEL-family/Fedora).
- [x] Finalized Python `3.10+` runtime retention (EL9 uses AppStream `python3.11`/`3.12`) and conservative `dnf`/EPEL policy (never silently auto-enable third-party repositories; Exit `3` with OS-specific EPEL/CRB instructions on RHEL/clones only, omitting EPEL instructions on Fedora).
- [x] Finalized `firewalld` hybrid split architecture (INPUT top-priority SSH rich rules `priority="-32768"` + WG UDP across active/default/egress zones, FORWARD dedicated zone/policy `<iface_zone> -> <egress_zone>` applied via `--permanent` + `firewall-cmd --reload` in Step 5 before Step 6 `wg-quick`, `wg0.conf` `nft` NAT), detection priority (`UFW -> FIREWALLD -> NFTABLES -> IPTABLES -> NONE`), OS-family-aware `--enable-firewall` selection, `NONE -> FIREWALLD` `firewall-offline-cmd` zero-lockout activation + permission-preserving `/etc/firewalld/` XML snapshot rollback, and RHEL `nftables` (`/etc/sysconfig/nftables.conf`) / `iptables` (`SystemPaths` `iptables-services`) persistence branching.
- [x] Finalized dual `ssh.socket`/`sshd.socket` detection, `/dev/net/tun` Preflight retention (no `modinfo` hard-fail), `DryRunCommandRunner` all-argument `firewall-cmd` read-only validation, and best-effort SELinux `restorecon` policy (existing paths only; system mode only).
- [x] Locked `v0.2.0` implementation milestones (`M15`, `M16a`, `M16b`, `M17`, `M18`) in `SPEC.md` after independent `reviewer` verification and updated `AGENTS.md` `[Project Status]`.

### M13: Release `v0.1.0` — End-User README, Public Repository Hygiene & Release Finalization *(Completed)*
- [x] Authored end-user `README.md` (AI-generated code disclaimer, features, requirements, PEP 668 zero-dependency installation options, quick start, complete CLI reference, client connection guides, execution modes/stream separation, safety design notes, rollback/backups, exit code table, troubleshooting, trademark notice, and MIT license) and aligned CLI `--help` text with actual behavior and `SPEC.md` §4–§5.
- [x] Audited all 35 tracked files, ignored/untracked local files, and Git history for secrets, SSH keys, host/path leaks, and build/test leftovers; confirmed zero sensitive key/secret leaks and retained the current repository layout per user review.
- [x] Verified `pyproject.toml` packaging metadata (added `readme = "README.md"`, confirmed `version = "0.1.0"`, `license = "MIT"`, `license-files = ["LICENSE"]`, zero runtime dependencies, and `wg-setup` console script), confirmed `LICENSE` consistency, passed isolated wheel install + 12 entrypoint smoke checks (`wg-setup`, `python -m wg_setup`, `PYTHONPATH=src python3 -m wg_setup`, `--dry-run`, Exit `2` guards, and implicit `--output-only` `0700`/`0600` lifecycle), and passed the full test suite (`232 passed, 441 subtests passed`, host unmodified).

### M12: 12-Pass Comprehensive Code Audit, Defect Fixes & Regression Verification *(Completed)*
- [x] Completed 12-Pass (5-Wave context-isolated) static and cross-module audit across `pyproject.toml`, `AGENTS.md`, `SPEC.md`, all 11 modules in `src/wg_setup/`, `tests/conftest.py`, 9 unit test modules, and 2 integration E2E suites; confirmed zero `P0` host-safety/security violations (zero `shell=True`, `shutil.copy*`, `sudo`, or external HTTP calls), filtered 2 False Positives, and cataloged 4 `P1`, 34 `P2`, and 9 optional `P3` items.
- [x] Resolved 100% of mandatory `P1` (4/4) and `P2` (34/34) defects in bottom-up dependency order (`Tier 1–2` `models`/`system`/`crypto` → `Tier 3` `config`/`network`/`firewall` → `Tier 4` `service` → `Tier 5–6` `prompts`/`cli`/`conftest`/E2E) with failure-reproducing regression tests; deferred 9 optional `P3` items per user scope decision.
- [x] Achieved Targeted Re-Audit `PASS` approval from `auditor` across all modified scopes (Part A Tier 1–3 & Part B Tier 4–6/E2E, zero remaining `P0`/`P1`/`P2` defects), achieved 100% pass rate across 232 tests (218 unit + 14 integration, +48 new M12 regression tests, including `python3 -m wg_setup` execution) with verified host non-modification, and reviewed `AGENTS.md` `[Project Status]` (no updates required).

### M11: CLI Parser, Package Entrypoint, Stream/TTY Guards & E2E Integration Tests *(Completed)*
- [x] Implemented `src/wg_setup/__main__.py` (`python3 -m wg_setup` entrypoint) and `src/wg_setup/cli.py` (shared parent parser with `argument_default=argparse.SUPPRESS`, mutually exclusive groups, early CLI input validation, non-TTY `stdin`/`stdout` QR guards, complete `ExitCode` `0/1/2/3/4/5/6/130` mapping, pure 7-bit ASCII, and secret redaction) with final `reviewer` approval.
- [x] Authored `tests/conftest.py`, `tests/unit/test_cli.py` (12 tests), `tests/integration/test_init_and_peers_e2e.py` (4 tests), and `tests/integration/test_modes_and_security_e2e.py` (5 tests); achieved 100% pass rate across the entire test suite (175 unit + 9 integration = 184 total tests, including `python3 -m wg_setup` execution) with `MockRunner` + `TemporaryDirectory` isolation, verified `0700`/`0600` permissions, zero plaintext key leakage, and host non-modification.

### M10: Interactive Prompts & Standalone Menu UX *(Completed)*
- [x] Implemented `PromptIO` (injectable `stdin`/`stdout`/`stderr`, TTY detection, `stderr`-only pure 7-bit ASCII output, and secret redaction), 4-line 7-bit ASCII Status Banner and standalone menu (`1~5, 0`, implicit `--output-only` propagation for non-system `--config-dir`), 5 `init` questions + collapsible/expandable security preset (omitting firewall/SSH in `--output-only`), `peer add/remove/show/qr` prompts and missing-`qrencode` system-only/alternative branches, `[y/d/N]` loop (`d` key redacted detailed preview), non-TTY `stdout` QR reconfirmation, and plaintext secret confirmation (`src/wg_setup/prompts.py`) with final `reviewer` approval.
- [x] Authored and passed 19 unit tests in `tests/unit/test_prompts.py` (`MockRunner` + `TemporaryDirectory` + injectable `PromptIO` isolation, host unmodified).

### M9: 6-Stage Execution Pipeline & Undo Stack Rollback Engine *(Completed)*
- [x] Implemented `ExecutionContext` (implicit `--output-only` detection/notice for non-system `--config-dir`, `--dry-run` highest priority), `UndoStack` LIFO rollback and `SIGINT` deferral/restoration (`Exit 5`/`6`/`130`, 7-bit ASCII checkpoint report), `init --force` Steps 0–6 (pushing `Undo_RestoreServiceState` before `Undo_RestoreFiles`, permanent archive preservation in `backups/<iface>-<ts>/`), `--auto-install-deps` (at start of `Execute`, non-rolled-back), independent `init -> first peer` transaction, `peer add/remove/list/show/qr`, and `qrencode` `stdin` piping (`src/wg_setup/service.py`, plus `DryRunCommandRunner` `wg pubkey` delegation enhancement in `src/wg_setup/system.py`) with final `reviewer` approval.
- [x] Authored and passed 22 unit tests in `tests/unit/test_service.py` (`MockRunner` + `TemporaryDirectory` isolation, host unmodified).

### M8: Firewall Backends, Top-Priority SSH Safeguards & NAT *(Completed)*
- [x] Implemented `ufw`/`nftables`/`iptables` (+`ip6tables`) backend detection, target-firewall NAT (`PostDown` `2>/dev/null || true`), multi-SSH IPv4/IPv6 top-priority insertion (`ufw prepend`, `nft insert rule`, `iptables -I INPUT 1`), and snapshot-based atomic rollback (including `NONE -> NFTABLES` calling `disable --now` first) (`src/wg_setup/firewall.py`, plus readonly guard enhancements in `src/wg_setup/system.py`) with final `reviewer` approval.
- [x] Authored and passed 20 unit tests in `tests/unit/test_firewall.py` (`MockRunner` + `TemporaryDirectory` isolation, host unmodified).

### M7: Network Detection, IP Allocation & Multi-Source SSH Port Discovery *(Completed)*
- [x] Implemented server/peer IP allocation (lazy iterator, `unmanaged` conflict exclusion, `/30` & `/126` exhaustion), host route conflict detection, external NIC regex validation & public IP detection, and 4-source multi-SSH port detection (including Ubuntu 24.04 `ssh.socket`) (`src/wg_setup/network.py`, plus readonly prefix enhancements in `src/wg_setup/system.py`) with final `reviewer` approval.
- [x] Authored and passed 15 unit tests in `tests/unit/test_network.py` (`MockRunner` + `TemporaryDirectory` isolation, host unmodified).

### M6: `wg0.conf` SSOT Parser, Renderer & Client Config/Strip Generation *(Completed)*
- [x] Implemented line-based `wg0.conf` SSOT parser/renderer (10 `# WG_SETUP_*` headers, marker validation, lossless `unmanaged` preservation), client `.conf` renderer (omitting `DNS=none`, IPv6 `[...]:port`), `resolve_peer_allowed_ips`, and case-insensitive 9-key direct stripping for `wg syncconf` (`src/wg_setup/config.py`) with final `reviewer` approval.
- [x] Authored and passed 14 unit tests in `tests/unit/test_config.py` (`TemporaryDirectory` isolation, host unmodified).

### M5: Cryptographic Key Generation, Atomic `0700`/`0600` File I/O & Redaction *(Completed)*
- [x] Implemented key generation/validation (`is_valid_wg_key`, `generate_private_key`, `derive_public_key`, `generate_preshared_key`) and `0700`/`0600` atomic I/O (`O_NOFOLLOW | O_NONBLOCK`, `fchmod`, temp files/snapshots/archives, `redact_config_text`) (`src/wg_setup/crypto.py`) with final `reviewer` approval.
- [x] Authored and passed 22 unit tests in `tests/unit/test_crypto.py` (`TemporaryDirectory` + `MockRunner` isolation, host unmodified).

### M4: System Command Abstraction & OS/Runtime Adapter Layer *(Completed)*
- [x] Implemented `SystemPaths`, `CommandRunner` Protocol / `SubprocessCommandRunner` / `DryRunCommandRunner`, and `SystemAdapter` (`src/wg_setup/system.py`) with final `reviewer` approval.
- [x] Authored and passed 25 unit tests in `tests/unit/test_system.py` (`MockRunner` + `TemporaryDirectory` isolation, host unmodified).

### M3: Domain Models & Security Input Validation *(Completed)*
- [x] Implemented `ExitCode`, exception hierarchy (including `WgEnvironmentError`), domain models, and 14 security input validators (`src/wg_setup/__init__.py`, `src/wg_setup/models.py`) with final `reviewer` approval.
- [x] Authored and passed 26 unit tests in `tests/unit/test_models.py`.

### M2: Program Execution Stages & Interactive Flow Design *(Completed)*
- [x] Defined CLI entry modes (standalone interactive menu vs. subcommands) and full execution stages per command.
- [x] Finalized interactive (`init`, `peer add/remove/list/show/qr`) prompt order, defaults/input density, final Plan confirmation, and post-`init` first-peer creation flow.
- [x] Defined per-stage output formats and exit code rules for non-interactive (`--non-interactive`), `--dry-run`, and `--output-only` modes.
- [x] Finalized step-by-step branching and user guidance message flows for major exceptions and failures (existing config, undetected SSH port, inactive firewall, partial failure rollback).
- **Completion Criteria:** Prior to starting feature implementation, all user scenarios, execution stages, and exception transition flows of the program are finalized *(Completed)*.

### M1: Project Structure & Initial Specification Decisions *(Completed)*
- [x] **Decided Tech Stack:** Python 3.10+ (runtime relies on the standard library—`argparse`/`ipaddress`/`subprocess`/`pathlib`—with zero external PyPI dependencies; QR output integrates with system `qrencode`).
- [x] **Decided Directory Structure:** `src/wg_setup/` package + `tests/{unit,integration}/` + `pyproject.toml` (PEP 621 metadata, `wg-setup` CLI entrypoint, and `python3 -m wg_setup` execution support).
- [x] **Designed Testing Strategy & Selected Tools:** 2-tier `pytest`-based testing — (1) unit tests mocking `CommandRunner` and filesystem adapters (`tests/unit`), and (2) E2E integration tests using a temporary `--config-dir` (`tmp_path`) + Mock Runner to verify CLI behavior, file permissions (`0600`/`0700`), and config generation (`tests/integration`). During agent and test execution, modifying the real host's `/etc/wireguard`, firewall, `sysctl`, or `systemd`, or invoking `sudo` MUST NEVER occur.
- [x] **Decided Initial Target OS:** Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12 (maintaining OS/firewall backend abstractions for future expansion such as RHEL-based distributions).

## 4. Finalized Architecture & Foundational Design Spec (Promoted from M1/M2 & Finalized Prior to M3)

### 4.1 Directory Structure
```text
wireguard_script/
├── AGENTS.md
├── SPEC.md
├── pyproject.toml              # requires-python >= 3.10, dev dependency (pytest), console_script (wg-setup)
├── src/
│   └── wg_setup/
│       ├── __init__.py
│       ├── __main__.py         # python3 -m wg_setup execution entrypoint (invokes cli:main)
│       ├── cli.py              # argparse parent-parser subcommand parsing, non-TTY guards, exit code handling
│       ├── prompts.py          # English/7-bit ASCII interactive prompts & standalone menu (unused in --non-interactive)
│       ├── models.py           # ServerConfig, PeerConfig, ExecutionPlan, UndoAction, input validators
│       ├── config.py           # wg0.conf / client .conf parsing, rendering, SSOT headers, markers, strip
│       ├── crypto.py           # Key generation abstraction, 0600/0700 atomic writes, O_NOFOLLOW/O_NONBLOCK, key redaction
│       ├── network.py          # CIDR/IP allocation & conflict checks, public IP, NIC, 4-source multi-SSH port detection (ssh.socket/sshd.socket)
│       ├── firewall.py         # ufw/firewalld/nftables/iptables backends, top-priority multi-SSH+IPv6 allow, NAT, snapshot rollback
│       ├── system.py           # SystemPaths, CommandRunner (live vs. DryRun/Mock), OS/kernel/packages (apt-get/dnf)/sysctl/systemd/SELinux restorecon
│       └── service.py          # 6-stage pipeline, Undo Stack rollback, SIGINT deferral/recovery, init --force orchestration
└── tests/
    ├── conftest.py
    ├── unit/
    └── integration/
```

### 4.2 Architecture & Host Safety Boundaries
- **Supported OS Matrix & Version Matching Rules (`v0.2.0`):**
  - Explicit `ID` allowlist only (loose `ID_LIKE` matching MUST NOT be used; `VERSION_ID` parsing MUST use ASCII-only regex `[0-9]+`, safely rejecting non-numeric strings such as Fedora `rawhide` and non-ASCII digits; `detect_os()` retains its 3-tuple `(os_id, os_version, is_supported)` return signature alongside a `get_os_family()` helper):
    - **Debian family (`apt-get`):** `ubuntu` (`22.04`, `24.04` exact `major.minor`), `debian` (`12` major version).
    - **RHEL/Fedora family (`dnf`):** `rhel`, `rocky`, `almalinux`, `ol` (Oracle Linux), `centos` (CentOS Stream) major versions `9` and `10` (normalizing `VERSION_ID` such as `9.4` → `9`; EL8 is excluded due to lack of in-tree WireGuard in kernel 4.18), and `fedora` integer major version `>= 40`.
  - Runtime remains **Python 3.10+** (`requires-python = ">=3.10"`); on EL9 where `/usr/bin/python3` is 3.9, users install AppStream `python3.11` or `python3.12`.
- **Production Execution + Isolation Model (Option A):** On actual target deployment servers, the user performs server setup and peer application with `root`/`sudo` privileges, while all system commands (`wg`, `wg-quick`, `qrencode`, `ufw`, `firewall-cmd`, `firewall-offline-cmd`, `nft`, `iptables`, `ip6tables`, `sysctl`, `systemctl`, `apt-get`, `dnf`, `getenforce`, `restorecon`, `ss`, `ip`), public IP lookups, and all system file/device paths (`/etc/wireguard`, `/etc/sysctl.d/99-wg-setup.conf`, `/etc/ssh/sshd_config*`, `/etc/systemd/system/ssh.socket*`, `/etc/systemd/system/sshd.socket*`, `/etc/nftables.conf`, `/etc/sysconfig/nftables.conf`, `/etc/sysconfig/iptables`, `/etc/sysconfig/ip6tables`, `/usr/libexec/iptables/iptables.init`, `/usr/libexec/iptables/ip6tables.init`, `/etc/firewalld/*`, `/etc/ufw/*`, `/etc/default/ufw`, `/sys/fs/selinux/enforce`, `/dev/net/tun`, `/proc/sys/...`) MUST be abstracted via `SystemAdapter`/`SystemPaths` (including `SystemPaths.under_root()`), `CommandRunner`, and `--config-dir`.
- **Dry-Run Read-Only Command Whitelist:** `DryRunCommandRunner` MUST enforce strict all-argument read-only validation for `firewall-cmd` (permitting inspection commands even when `--zone=...`, `--policy=...`, or `--permanent` precedes `--state`, `--version`, `--get-default-zone`, `--get-active-zones`, `--get-zones`, `--get-policies`, `--get-zone-of-interface`, `--info-zone`, `--info-policy`, `--list-*`, or `--query-*`, while rejecting all mutating flags `--add-*`, `--remove-*`, `--new-*`, `--delete-*`, `--set-*`, `--reload`, `--direct`, `--offline`) and delegate `getenforce`, while preserving `_DEFAULT_READONLY_PREFIXES` semantics and strictly blocking `firewall-offline-cmd`, `restorecon`, `apt-get`, and `dnf`.
- **Privilege/Isolation & Implicit `--output-only` Boundary for Non-System `--config-dir`:**
  - When running with `--dry-run`, `--output-only`, or a non-system `--config-dir`, the tool MUST NOT require `root` privileges and MUST NOT modify host system settings.
  - If the normalized path of `--config-dir` (`Path(os.path.abspath(config_dir))` and `Path(config_dir).resolve(strict=False)`) differs from the default system path (`/etc/wireguard`, or `SystemPaths.default_config_dir` in tests), **implicit `--output-only`** MUST be applied and propagated to all state-mutating commands (`init`, `peer add`, `peer remove`) and **all state-mutating flows invoked from the standalone `wg-setup` interactive menu (including chained first-peer creation)**.
  - In implicit/explicit `--output-only` mode (as well as `peer qr` and standalone menu `4 -> [1]` under a non-system `--config-dir`), the tool MUST skip `root` checks, OS/kernel/TUN checks, `sysctl`, firewall, SSH port blocking, `systemd`, `wg syncconf`, SELinux `restorecon`, and live `ip route` checks, and MUST NEVER invoke host `apt-get`/`dnf` or display package installation prompts across `init`, `peer add`, and `peer qr` (including interactive mode, `--auto-install-deps`, and standalone menu `4 -> [1]`). (If `wg`—and `qrencode` for QR—are already installed, execution proceeds normally; ONLY when missing dependencies block execution MUST it exit with Exit `3`.)
  - When entering implicit `--output-only` due to a non-system `--config-dir` (`not --dry-run` and explicit `--output-only` not specified), the tool MUST print `[INFO] Non-system --config-dir '<path>' specified; enabling --output-only mode (host sysctl, firewall, systemd, and interface sync skipped).` to `stderr`.
- **Priority & Isolation Invariants:**
  - **`--dry-run` MUST ALWAYS take highest priority over explicit or implicit `--output-only`**, skipping not only file creation but also Exit `3` checks for missing `wg`/`qrencode`.
  - During development and testing, agents and the `pytest` suite MUST NEVER execute real `sudo`, host system modification commands, or external network calls.

### 4.3 CLI Parser Structure & Identifier/Input Security Rules
- **Shared `argparse` Parent Parser:** Global common flags (`--non-interactive`, `--dry-run`, `--output-only`, `--config-dir`, `--interface`) MUST be attached to both the root parser and all subcommand parsers via a shared parent parser configured with `argument_default=argparse.SUPPRESS`. Accordingly, `wg-setup --dry-run init` and `wg-setup init --dry-run` behave identically.
- **Safe Interface Name Validation:** `--interface` (default `wg0`) MUST enforce the regex **`^[a-zA-Z0-9][a-zA-Z0-9_+.-]{0,14}$`**, strictly rejecting `.`, `..`, leading `-`, `/`, and `=`.
- **INI / Command Injection & Whitespace Rejection:** All values written into configuration files—including `--endpoint`, `--dns`, `--allowed-ips`, `--subnet`, `--ipv6-subnet`, `--ssh-port`, peer `<name>`, `--interface`, and detected external NIC names—MUST reject spaces (`' '`), tabs (`'\t'`), newlines (`\r`, `\n`), null bytes (`\x00`), ASCII control characters (`<0x20`, `0x7f`), and INI metacharacters (`#`, `;`, `[`, `]`, `=`). Detected external NIC names MUST additionally be validated against `^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`.
- **Strict Flag Validation (Exit `2` on Error):**
  - `--ssh-port`: Allows both repeated flags (`action="append"`) and CSV (`,`). Each token MUST pass INI/control-character rejection, non-emptiness, **`re.fullmatch(r"[0-9]+", token)`** (rejecting trailing newlines and non-ASCII digits), and `1 <= port <= 65535`.
  - `--allowed-ips`: MUST reject with Exit `2` any empty string (`""`), empty token from leading/trailing/consecutive commas (e.g., `"192.168.1.0/24,"`), or non-strict CIDR with host bits set (`ipaddress.ip_network(tok, strict=True)` failure). Specifying `--allowed-ips` when the effective tunnel mode is `full` MUST also be rejected with Exit `2`.
  - `--dns`: MUST reject empty strings and empty tokens. Case-insensitive `"none"` is permitted ONLY as a standalone token and normalized to `'none'` (mixing IPs with `none`, such as `"1.1.1.1,none"`, MUST fail with Exit `2`). IPv6 Zone IDs (`'%' in tok`, e.g., `fe80::1%eth0`) MUST be immediately rejected with Exit `2`; all other tokens MUST be validated via `ipaddress.ip_address(tok)`.
  - `--output`: If the raw path string ends with `/` (e.g., `/tmp/out/`), it MUST be immediately rejected with Exit `2` regardless of whether the path exists.
- **IPv6 Endpoint Rendering Rule:** If a bare IPv6 literal (e.g., `2001:db8::1`) is supplied to `--endpoint`, it MUST be validated as a valid `IPv6Address` and automatically wrapped in brackets when rendering client `.conf` `Endpoint` as `[2001:db8::1]:<port>`.

### 4.4 State Management (SSOT) & Zero-Downtime Sync
- **Single Source of Truth (SSOT):** `<config_dir>/<iface>.conf` is the sole state store.
  - **Single Storage of Server Private Key & `ListenPort`:** Separate `server.key` / `<iface>.key` files MUST NOT be created; the server `PrivateKey` MUST be stored exclusively inside the `[Interface]` section of `<iface>.conf`. During `peer add`, the server public key MUST be derived from `[Interface] PrivateKey` via `wg pubkey` (`stdin`, `redact_input=True`), and the client `Endpoint` port MUST be read from `[Interface] ListenPort` (`1..65535`). (Missing or corrupted `PrivateKey` or `ListenPort` MUST fail with Exit `4`; exception messages MUST include only the file path and field name and MUST NEVER include the raw key string.)
  - Default tool policy metadata MUST be recorded in top header comments so subsequent `peer add` invocations automatically inherit initial settings:
    - `# WG_SETUP_VERSION=1`
    - `# WG_SETUP_TUNNEL_MODE=full|split`
    - `# WG_SETUP_ALLOWED_IPS=<cidr_csv>`
    - `# WG_SETUP_DNS=<ip_csv|none>`
    - `# WG_SETUP_ENDPOINT=<host_or_ip>`
    - `# WG_SETUP_CLIENT_DIR=<path>`
    - `# WG_SETUP_USE_PSK=true|false`
    - `# WG_SETUP_KEEPALIVE=<0-65535>`
    - `# WG_SETUP_STORE_CLIENT_KEY=true|false`
    - `# WG_SETUP_IPV6_SUBNET=<cidr|none>`
  - Tool-created peers MUST be wrapped and managed in `# BEGIN_PEER <name>` ~ `# END_PEER <name>` blocks, while `unmanaged` peer blocks and user custom directives in `[Interface]` MUST be preserved losslessly (corrupted or mismatched markers MUST abort immediately with an error).
- **`peer add` Tunneling, `AllowedIPs` & `DNS` Inheritance and Override Rules:**
  - Effective mode: `effective_mode = cli_tunnel_mode if cli_tunnel_mode is not None else ssot_tunnel_mode`.
  - `effective_mode == full`: When `--allowed-ips` is omitted, generate `0.0.0.0/0` (`0.0.0.0/0, ::/0` if IPv6 is enabled); specifying `--allowed-ips` simultaneously MUST fail with Exit `2`.
  - `effective_mode == split`:
    - When `--allowed-ips` is specified: replace server extra CIDRs and deduplicate/merge in order `[server IPv4 VPN subnet] + ([server IPv6 VPN subnet] if IPv6 enabled) + [peer-specified CIDR list]`.
    - When `--allowed-ips` is omitted: if `--tunnel-mode` was omitted or matches SSOT `# WG_SETUP_TUNNEL_MODE` (`split`), inherit all of SSOT `# WG_SETUP_ALLOWED_IPS`; if overriding `full -> split`, recalculate to the new mode's default (`[server IPv4 VPN subnet]` + `[server IPv6 VPN subnet]` if IPv6 is enabled).
  - When `DNS=none`, the **`DNS =` line itself MUST be omitted** when rendering client `.conf`.
- **Zero-Downtime Sync (`wg syncconf` Direct Strip):**
  - When `<iface>` is active (up), peer additions and removals MUST be applied via `wg syncconf`. When `<iface>` is inactive (down), update `<iface>.conf` only, skip `wg syncconf`, and print a non-synced warning to `stderr`.
  - `wg syncconf` MUST NOT use external shells or process substitution; Python `strip_wg_quick_directives()` MUST remove comments (`#`, `;`), blank lines, and the 9 `wg-quick`-specific `[Interface]` keys (`address`, `dns`, `mtu`, `table`, `preup`, `postup`, `predown`, `postdown`, `saveconfig` — **case-insensitive**), write the stripped output to a non-`.conf` random temp file inside `<config_dir>` (`0700`) (`<config_dir>/.<iface>.syncconf.<hex>.tmp`, `O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`), invoke `wg syncconf <iface> <tmp_path>`, and immediately `unlink` the temp file in `finally`.

### 4.5 Security, Private Key Management & Symlink/Temp File Rules
- **Atomic `0700`/`0600` Creation:**
  - `<config_dir>`, `<config_dir>/clients/`, `<config_dir>/backups/`, and temporary/backup directories MUST enforce `0700` (symlinks MUST be rejected; `shutil.copy` MUST NEVER be used).
  - Server config (`<iface>.conf`, containing server `PrivateKey`), client `.conf` files, `wg syncconf` stripped temp files, and backup/rollback snapshots MUST all be atomically created inside a `0700` directory using `os.open(..., os.O_WRONLY | os.O_CREAT | ..., 0o600)` with `os.O_NOFOLLOW`.
- **Immediate Cleanup of Temp Files & Snapshots in `finally`:**
  - Stripped temp files for `wg syncconf` MUST be immediately `unlink`ed in `finally` regardless of success or failure.
  - Ephemeral transaction snapshots created for rollback during an operation MUST be immediately deleted in `finally` upon operation success or complete rollback. (However, explicit archive backups created during `init --force` / re-initialization at `backups/<iface>-<timestamp>/` MUST ALWAYS be preserved with `0700`/`0600` permissions regardless of success or failure, and their path MUST be reported.)
- **`--output <path>` Safe Write & Dual-Save Policy:**
  - If the raw path ends with `/`, it MUST be immediately rejected (Exit `2`).
  - During `Preflight`, if the target path already exists (`FileNotFoundError` is permitted for new creation) and `os.lstat(path)` is not `stat.S_ISREG` (symlink, directory, **FIFO, socket, char/block device**), it MUST be immediately rejected (Exit `2`).
  - If the parent directory does not exist or is not a directory, it MUST be rejected (Exit `4`; automatic `mkdir -p` MUST NOT be used).
  - If the target path resolves inside or equal to the normalized `<config_dir>` (e.g., `<iface>.conf`, `clients/*`, `backups/*`), it MUST be rejected (Exit `4`).
  - If an existing regular file is present and `--force` is not specified, it MUST be rejected (Exit `4`).
  - When writing, the tool MUST combine `os.O_NOFOLLOW | os.O_NONBLOCK` (`O_CREAT | O_EXCL` when `force=False`; `O_CREAT` without initial `O_TRUNC` when `force=True`; Exit `2` on `ELOOP`/`EISDIR`/`ENXIO`), immediately re-verify `S_ISREG` via `os.fstat(fd)` (close + Exit `2` on failure), **enforce `os.fchmod(fd, 0o600)` BEFORE writing or truncating data**, and then execute `os.ftruncate(fd, 0)` → write → `os.fsync(fd)`.
  - When `--output <path>` is specified without `--no-store-client-key`, the client config MUST be saved to **both** `<config_dir>/clients/<name>.conf` (`0600`) and `<path>` (`0600`) (when combined with `--no-store-client-key`, save ONLY to `<path>`).
- **`qrencode` Pipe Delivery & Encoding Adaptation:**
  - Config strings MUST NEVER be passed as CLI arguments; they MUST be passed to `qrencode` exclusively via **`stdin` pipe**.
  - If `sys.stdout.encoding` is UTF-8 and `TERM != "dumb"`, use `-t ansiutf8`; otherwise (e.g., `LC_ALL=C`, `TERM=dumb`), automatically fall back to `-t ASCII` (`--qr-format auto|utf8|ascii` supported).
- **Log, Preview & Exception Redaction:**
  - Across all application logs, error/exception messages (including `PrivateKey` parsing errors and `CommandRunner` `redact_input=True` failure logs), Plan summaries, `[d]` detailed previews, and `--dry-run` output, `PrivateKey` and `PresharedKey` MUST be redacted as `***REDACTED***` or `<DRY_RUN_KEY>`; in `peer add --dry-run` when `wg` is absent, the server public key MUST be displayed as `<DRY_RUN_SERVER_PUBLIC_KEY>`.
- **Client Key Storage Policy:**
  - Default storage is `<config_dir>/clients/<name>.conf` (`0600`). When `--no-store-client-key` is specified, the key MUST NOT be stored on server disk, and subsequent `peer qr` or `peer show --reveal-secrets` requests MUST return a key-not-stored error (Exit `4`).

### 4.6 Networking, Tunneling, Firewall & SSH Safeguards
- **Selectable Tunneling:** `init` selects either `Full Tunnel` (`0.0.0.0/0`[, `::/0`]) or `Split Tunnel` (VPN subnet + optional extra CIDRs), and `peer add` supports per-peer overrides.
- **IPv4 / IPv6 / Subnet Size & IP Allocation:**
  - IPv4 default `10.8.0.0/24`; ONLY subnets of **`/30`** or larger (prefix lengths **`/1`–`/30`**, at least 2 usable hosts) are permitted.
  - Optional IPv6 support (`--enable-ipv6`, default `fd42:42:42::/64`); ONLY valid prefix lengths **`/64`–`/126`** (at least 2 hosts) are permitted.
  - The server occupies the first usable host (`.1` / `::1`), and peers MUST be allocated starting from the lowest unused IP excluding all addresses used in `AllowedIPs` of both managed and `unmanaged` peers (Exit `4` on exhaustion).
  - Default DNS: `1.1.1.1` for Full Tunnel, `none` for Split Tunnel (set only when explicitly specified).
  - PSK generated by default (can be disabled via `--no-psk`); default `PersistentKeepalive = 25`.
- **4-Source Multi-SSH Port Detection & Default `22`/Failure Boundary:**
  1. **`sshd_config` + Recursive `Include`:** Strip inline `#` comments (outside quotes); treat keywords case-insensitively. Relative paths in multi-pattern single-line `Include` directives MUST be resolved relative to `sshd_config.parent` (`/etc/ssh`) and sorted lexicographically (cycle guard `visited`/max depth 16, supplemented by `sshd_config.d/*.conf`). Apply a file-local `in_match_block` flag per file so a `Match` block in an included file MUST NOT affect subsequent lines in the calling file. Collect global `Port` and `ListenAddress` ports (`[...]:port`, `ip:port`; ignore bare IPv6).
  2. **`systemd` `ssh.socket` / `sshd.socket` (Ubuntu 24.04 & RHEL/Fedora support):** Probe both `ssh.socket` (Debian/Ubuntu) and `sshd.socket` (RHEL/clones/Fedora). For each socket unit, when `LC_ALL=C systemctl show <unit> -p ActiveState -p UnitFileState -p Listen` succeeds, treat the unit as active ONLY when `ActiveState=active` or `UnitFileState in {enabled, enabled-runtime, static, indirect, generated, transient}`; if `ActiveState=inactive` & `UnitFileState in {disabled, masked, masked-runtime}`, confirm inactive regardless of leftover drop-ins (fall back to disk drop-ins/`sockets.target.wants` ONLY when the `systemctl` query fails). For `Listen=` lines, strip trailing ` (...)` suffixes first and ignore `/...` and `@...` Unix/abstract sockets before extracting ports. Read ONLY the **first existing** unit file from the unit's `SystemPaths` tuple (`etc`→`usr/lib`→`lib`), then merge its `.d/*.conf` drop-ins in lexicographical order (honoring the empty `ListenStream=` reset rule).
  3. **`LC_ALL=C ss -tlnp`:** From `LISTEN` rows matching `"sshd"` or `"sshd-session"` (OpenSSH 9.8+), extract the port from the local socket address via `addr.rsplit(":", 1)[-1]` (supporting IPv4, IPv6, and `[fe80::1%eth0]:22`).
  4. **`SSH_CONNECTION`:** Extract the 4th token (`1..65535`).
  - **Default `22` vs. Detection Failure Boundary:** If `ssh.socket`/`sshd.socket` provides valid ports, `22` MUST NOT be arbitrarily added; otherwise, add default `22` ONLY when `sshd_config_readable == True` and `config_ports` is empty. Declare "detection failure" ONLY when the union of all 4 sources (`detected_ports`) is empty. When `--ssh-port` is provided, protect `sorted(set(detected_ports) | set(cli_ssh_ports))`.
- **Firewall Backends (`ufw`/`firewalld`/`nftables`/`iptables`) Top-Priority SSH + NAT + Snapshot Rollback:**
  - **Backend Detection Priority:** `ufw status` active (`UFW`) → `firewall-cmd --state` running (`FIREWALLD`) → `nft` active/rules present (`NFTABLES`) → `iptables`/`ip6tables` non-default policy/rules present (`IPTABLES`) → inactive (`NONE`). (`FIREWALLD` MUST precede `NFTABLES`/`IPTABLES` because `firewalld` manages `table inet firewalld` under `nftables`.) When inactive, follow the non-interference principle and enable a firewall ONLY when `--enable-firewall` or interactive opt-in is selected, using OS-family-aware priority (**Debian/Ubuntu:** `ufw` → `firewalld` → `nftables` → `iptables`; **RHEL/clones/Fedora:** `firewalld` → `ufw` → `nftables` → `iptables`).
  - **NAT (`PostUp`/`PostDown`):** Generate a dedicated `inet wg_setup_<iface>` `nft` NAT template if the **target firewall backend** after activation is `NFTABLES` or **`FIREWALLD`**, or if `iptables` (`ip6tables`) is absent while `nft` is present; otherwise, if `iptables` is present, generate an `iptables` (+`ip6tables`, omitting redundant `FORWARD` rules when target backend is `UFW` or **`FIREWALLD`**) NAT template. **Every `PostDown` command MUST end with `2>/dev/null || true`.**
  - **Per-Backend Top-Priority SSH + Persistence + Rollback:**
    - `UFW` (`ufw >= 0.36`, `LC_ALL=C`): Save `0600` snapshots of `user.rules`/`user6.rules`/`/etc/default/ufw`, and apply `IPV6=yes` ONLY when kernel IPv6 is available (calling `ufw reload` when modifying active UFW). Invoke **`ufw prepend allow <port>/tcp comment wg-setup-ssh` in descending order** of sorted SSH ports so they occupy top slots `1..K` in ascending order across 0-rule, asymmetric `v4/v6`, and inactive states → WG UDP `ufw allow` → `ufw route allow in on <iface> out on <ext_nic>` → if inactive, run `ufw --force enable` last. Rollback MUST restore snapshots directly + `ufw reload`/`disable` (preventing accidental deletion of pre-existing SSH rules).
    - `FIREWALLD` (Hybrid Split Model): `firewalld` controls INPUT and FORWARD while `wg0.conf` retains subnet-scoped `nft` (fallback `iptables` without `FORWARD`) NAT `PostUp`/`PostDown`.
      - **Zone/Policy Resolution & Naming:** Resolve `<ext_nic>`'s egress zone via `--get-zone-of-interface=<ext_nic>` (falling back to `--get-default-zone` if unassigned) and include that egress zone alongside all active zones + default zone for INPUT rules. Derive safe, `firewalld`-valid zone and policy names from `--interface` (sanitizing `.`/`+` and enforcing length limits) and handle pre-existing zone/policy idempotently on `init --force` (avoiding `NAME_CONFLICT`).
      - **Active `FIREWALLD`:** Snapshot `/etc/firewalld/` XML files (`SystemPaths.firewalld_dir`) and query pre-existing rules/zones/policies (`--query-*`, `--get-zones`, `--get-policies`) before mutating. Apply permanent (`firewall-cmd --permanent`) top-priority SSH rich rules (`rule priority="-32768" port port="<port>" protocol="tcp" accept`) + WG UDP port on all active + default + egress zones, plus a dedicated `<iface>` zone and forwarding policy (`<iface_zone> -> <egress_zone>`, `target=ACCEPT`, safe prior to Step 6 `wg-quick` startup), then run `firewall-cmd --reload` to activate the new zone/policy in runtime (executing in Step 5 *before* Step 6 `wg-quick@wg0` creates `table inet wg_setup_<iface>`, avoiding `FlushAllOnReload` interference). **Rollback:** Restore `/etc/firewalld/` XML snapshots preserving existing directory (`0750`) and file (`0644`/`0640`) permissions (NEVER forcing `0700` on `/etc/firewalld/*`), unlink newly created `.xml`/`.xml.old` files, run best-effort `restorecon` on existing paths only, and run `firewall-cmd --reload` so pre-existing SSH/WG rules are NEVER deleted.
      - **Inactive `NONE -> FIREWALLD`:** Snapshot `/etc/firewalld/` XML state, configure permanent top-priority SSH rich rules + WG UDP + egress zone resolution + dedicated zone & forwarding policy via **`firewall-offline-cmd` (NEVER passing `--permanent`) BEFORE** running `systemctl enable --now firewalld` (preventing any SSH lockout window). **Rollback Order:** Run `systemctl disable --now firewalld` FIRST, then restore `/etc/firewalld/` XML snapshots (preserving directory/file permissions and unlinking newly created `.xml`/`.xml.old` files), then run best-effort `restorecon` on existing paths only.
    - `NFTABLES`: Use `/etc/sysconfig/nftables.conf` on RHEL/clones/Fedora vs `/etc/nftables.conf` on Debian/Ubuntu. For `NONE -> NFTABLES`, record the persistence file existence/snapshot, validate `flush ruleset` + `table inet wg_setup_filter` (`policy drop`, `lo`/`established,related`/`icmp`/`ipv6-icmp`/top-priority SSH `tcp dport`/WG UDP/`forward` `established,related` + `<iface> -> <ext_nic>`) via `nft -c -f`, save the persistence file, and run `systemctl enable --now nftables`. For active `NFTABLES`, insert via reverse-order `nft insert rule` at the top of **all `hook input` and `hook forward` chains (`inet`, `ip`, `ip6`)** from `nft -j list ruleset`, then validate and update the persistence file if `nftables.service` is enabled (print `[WARN]` to `stderr` if disabled). **Rollback Order:** To protect pre-existing runtime tables, rollback **MUST call `systemctl disable --now nftables` FIRST**, then restore the persistence file (or `unlink` if originally absent) + best-effort `restorecon` (existing paths only), then restore `flush ruleset` + runtime snapshot via `nft -f`.
    - `IPTABLES` (`iptables` + `ip6tables`): Save `iptables-save`/`ip6tables-save` snapshots. For `NONE -> IPTABLES`, add `lo`/`RELATED,ESTABLISHED`/`icmp` (`ipv6-icmp`), then reverse-order `-I INPUT 1` (WG UDP first, SSH ports descending), reverse-order `-I FORWARD 1`, set `DROP` policy, and persist via `netfilter-persistent save` (Debian/Ubuntu) or `iptables-services` (`SystemPaths.iptables_init` `save`, plus `SystemPaths.ip6tables_init` `save` when IPv6 is enabled; NEVER probing raw host paths outside `SystemPaths`) on RHEL/clones/Fedora (print `[WARN]` to `stderr` if unavailable, such as on RHEL 10). When active, ALWAYS use reverse-order **`-I INPUT 1`** to prevent index-out-of-bounds errors. Rollback MUST use `iptables-restore`/`ip6tables-restore`.
  - Apply `net.ipv4.ip_forward=1` (and `net.ipv6.conf.all.forwarding=1` when IPv6 is enabled) to `paths.sysctl_conf_path` (`/etc/sysctl.d/99-wg-setup.conf`).
- **Kernel/TUN Verification & SELinux (`Enforcing`) Context Preservation:**
  - `Preflight` retains `/dev/net/tun` verification and MUST NOT hard-fail on `modinfo wireguard` (preventing false-negatives in container environments).
  - On SELinux-enabled hosts (`getenforce` != `Disabled` / `SystemPaths.selinux_enforce`), run best-effort `restorecon` (if installed) on **existing** target paths only (never on unlinked files after rollback) after creating or restoring system paths (`/etc/wireguard`, `/etc/sysctl.d/99-wg-setup.conf`, `/etc/sysconfig/nftables.conf`, `/etc/firewalld/*`); log `[WARN]` to `stderr` if `restorecon` fails without aborting rollback. `restorecon` MUST NEVER be invoked in `--dry-run`, `--output-only`, or non-system `--config-dir` modes.

---

## 5. Finalized Program Execution Stages & Interactive Flows (M2 Detailed Spec + M3 Refinements)

### 5.1 CLI UI Language, Encoding & Stream Separation Policy
- **CLI Output Language Policy (Strict Separation from Documentation/Conversation Language):** Regardless of documentation or development-session language, all CLI help text, banners, tables, prompts, informational messages, warnings, errors, and rollback reports emitted by the program MUST remain in **English** and **pure 7-bit ASCII** (`+---+`, `[OK]`, `[INFO]`, `[WARN]`, `[ERR]`, `[DRY-RUN]`, `->`) to guarantee full compatibility with `LC_ALL=C`, `TERM=dumb`, and existing `tests/`.
- **Strict Stream Separation:**
  - **`stdout`:** Exclusively for machine/pipe consumption or primary requested data (`--dry-run` plan/preview, `peer list` table, `peer show` config body, and `peer qr` QR code body ONLY).
  - **`stderr`:** All interactive UI (banners, menus, prompts, `[d]` detailed previews), diagnostic logs, redirected `apt-get`/`dnf` output, saved-path notices, `[WARN]`, `[ERR]`, and rollback checkpoint reports.

### 5.2 Complete CLI Subcommand & Flag Matrix

| Command | Supported Flags | Notes |
| :--- | :--- | :--- |
| **(Shared Parent Parser)** | `--non-interactive`, `--dry-run`, `--output-only`, `--config-dir <path>`, `--interface <name>` | Permitted both before and after subcommands; non-system `--config-dir` triggers implicit `--output-only` |
| `wg-setup` (standalone) | `--dry-run`, `--output-only`, `--config-dir`, `--interface` | Interactive only (`--non-interactive` MUST fail with Exit `2`); propagates implicit `--output-only` to sub-menus |
| `wg-setup init` | `--endpoint`, `--port` (`51820`), `--subnet` (`10.8.0.0/24`), `--enable-ipv6`, `--ipv6-subnet` (`fd42:42:42::/64`), `--tunnel-mode {full,split}`, `--allowed-ips`, `--dns`, `--use-psk`/`--no-psk` (mutually exclusive), `--keepalive` (`25`), `--store-client-key`/`--no-store-client-key` (mutually exclusive), `--ssh-port` (repeatable/CSV), `--enable-firewall`, `--auto-install-deps`, `--force` | Initial server setup and SSOT header recording |
| `wg-setup peer add [name]` | `--tunnel-mode {full,split}`, `--allowed-ips`, `--dns`, `--keepalive`, `--use-psk`/`--no-psk` (mutually exclusive), `--store-client-key`/`--no-store-client-key` (mutually exclusive), `--output <path>`, `--qr`, `--qr-format {auto,utf8,ascii}`, `--auto-install-deps`, `--force` | `[name]` REQUIRED in non-interactive mode; `--force` is exclusively for overwriting an existing `--output` file; `full` + `--allowed-ips` conflict fails with Exit `2` |
| `wg-setup peer remove [name]` | `--yes` | `[name]` REQUIRED in non-interactive mode; **`--yes` is REQUIRED** under `--non-interactive` (missing fails with Exit `2`); `--yes` in interactive mode skips the final confirmation prompt |
| `wg-setup peer list` | (common flags only) | Read-only table output |
| `wg-setup peer show [name]` | `--reveal-secrets` | `[name]` REQUIRED in non-interactive mode; redacted by default |
| `wg-setup peer qr [name]` | `--qr-format {auto,utf8,ascii}`, `--auto-install-deps` | `[name]` REQUIRED in non-interactive mode; `apt-get`/`dnf` MUST NOT be invoked on non-system `--config-dir` |

### 5.3 CLI Entry Modes & Common 6-Stage Execution Pipeline
- **Standalone `wg-setup` Entry (TTY Interactive Only):**
  1. Print a 4-line 7-bit ASCII **Status Banner** to `stderr` (`OS`, `Interface` status, `Firewall`/detected `SSH ports`, `Peers: N managed, M unmanaged`). When a non-system `--config-dir` is used, propagate the implicit `--output-only` context to all state-mutating menu actions.
  2. When `<config_dir>/<iface>.conf` does not exist: prompt `"Server config not found. Start initial setup (init)? [Y/n]"` → on `Y`, enter the `init` pipeline.
  3. When `<config_dir>/<iface>.conf` exists: display the numbered menu:
     - `1. Add peer`
     - `2. Remove peer` (if `0` managed peers exist, print `[INFO] No managed peers found.` and return to menu)
     - `3. List peers`
     - `4. Show / QR peer` (if `0` managed peers exist, print `[INFO] No managed peers found.` and return to menu; after selecting a peer, show `[1] Print QR code`, `[2] Show masked config`, `[3] Reveal plaintext secrets`, `[0] Back`)
     - `5. Re-initialize server` (display `[WARN] Existing config and clients/ will be archived to backups/ before replacement.` and enter `init` re-initialization mode — single approval at final `[y/d/N]`)
     - `0. Exit`
- **Non-TTY `stdin` Protection Rules:**
  - When `stdin` is not a TTY and `--non-interactive` is not specified, the program MUST immediately terminate with **Exit `2`**.
  - **Exceptions (Read-Only Queries):** Prompt-free read-only query commands—`peer list`, `peer show <name>` (with `<name>` provided and `--reveal-secrets` omitted for masked output), and `peer qr <name>` (with `<name>` provided)—are permitted without `--non-interactive`. In contrast, state-mutating commands (`init`, `peer add`, `peer remove`), `peer show`/`qr` without `<name>`, `--reveal-secrets`, and standalone `wg-setup` MUST fail immediately with Exit `2` on non-TTY `stdin` when `--non-interactive` is omitted, regardless of whether `--dry-run` is present.
- **Common 6-Stage Pipeline:**
  - State-mutating commands (`init`, `peer add`, `peer remove`):
    `1. Preflight` → `2. Collect/Resolve` → `3. BuildPlan` → `4. Confirm` → `5. Execute (Undo Stack)` → `6. Verify`
  - Read-only commands (`peer list`, `peer show`, `peer qr`):
    `1. Preflight(read)` → `2. Resolve` → `(3. Secret Confirm)` → `4. Render`

### 5.4 Detailed Interactive Flows (`init` & `peer`)

#### A. Interactive `init` Flow
1. **`Preflight`:** Scan OS version, kernel/TUN (`/dev/net/tun`), presence of `wg`/`wg-quick` and `qrencode`, existing `<iface>.conf`, external NIC/public IP, routing table conflicts, multi-SSH ports, and active firewall (in explicit/implicit `--output-only`, skip system/firewall/SSH/live-route checks and fall back to `eth0` if external NIC is undetected).
2. **`Collect` (5 Core Questions + 1-Line Collapsible Security Preset):**
   - **(1) Endpoint & Port:** Present the detected public IP as the default (Enter accepts it; if undetected, the user MUST enter it manually) + UDP ListenPort `[51820]`
   - **(2) Subnets:** IPv4 `[10.8.0.0/24]` (minimum subnet `/30`, i.e., `/1`–`/30`, immediate host conflict check) + Enable IPv6? `[y/N]` (if `y`, `[fd42:42:42::/64]`, `/64`–`/126`)
   - **(3) Tunneling & DNS:**
     - `[1] Full Tunnel (0.0.0.0/0[, ::/0]) [default]` vs. `[2] Split Tunnel (VPN subnet + custom CIDRs)`
     - When Split is selected, prompt for AllowedIPs (default: VPN subnet; comma-separated LAN CIDRs may be appended)
     - Prompt for DNS (Full default: `1.1.1.1`, Split default: `none`)
   - **(4) Security Preset & Firewall/SSH:**
     - `"Use standard security defaults (per-peer PSK, Keepalive 25s, store client keys 0600)? [Y/n]"`
       - When `n` is selected, expand 3 detailed questions: (1) `Use per-peer PresharedKey? [Y/n]` → (2) `PersistentKeepalive seconds [25]` → (3) `Store client configs (0600) on server? [Y/n]`
     - In explicit/implicit `--output-only` mode, omit firewall/SSH prompts. In system mode, confirm detected SSH ports and firewall status (when modifying/enabling a firewall and SSH ports are undetected, manual input is REQUIRED; when inactive, prompt `[1] Leave firewall unchanged [default]` / `[2] Register SSH+WG rules and enable firewall`).
3. **`BuildPlan` & `Confirm` (`[y/d/N]`):**
   - Print a summary table to `stderr` (files to create, `0700`/`0600` permissions, subnets, tunneling, firewall/SSH ports, `sysctl`, package installation if needed).
   - Prompt: `"Apply this plan? [y] apply / [d] detailed preview / [N] cancel: "`
     - Empty input/`n`: cancel (return to menu if invoked from menu, or Exit `4` if invoked directly via CLI).
     - `d`: print the full key-redacted config and command list (identical to `--dry-run`) to `stderr`, then re-prompt `[y/d/N]`.
     - Invalid input: print `[WARN] Invalid input. Enter 'y', 'd', or 'n'.` and re-prompt.
     - `y`: proceed to `Execute`.
4. **`Execute` → `Verify` → Chained First Peer:**
   - Execute transaction, then verify via `wg show <iface>` (or file/permission/syntax checks in `--output-only`).
   - After verification succeeds, delete the ephemeral `init` rollback snapshot in `finally`, then ask:
     `"Server initialized. Add your first peer now? [Y/n]"`
   - On `Y`, run an **independent `peer add` transaction** (inheriting `--output-only`/`--dry-run`/implicit `--output-only` context). Even if this first-peer addition is canceled or fails, ONLY `peer add` is rolled back while the verified `init` result is preserved.

#### B. Interactive `peer` Flows & Private Key / `stdout` Protection UX
- **`peer add [name]`:**
  1. `Preflight`: Verify `<iface>.conf` existence and `PrivateKey`/`ListenPort`, check `qrencode` availability upfront, validate peer name (`^[a-zA-Z0-9_-]{1,32}$`) and block duplicates, verify IP pool availability, and run `--output` safety checks.
  2. `Collect`: Load default policy from `<iface>.conf` headers → `"Use server default tunneling/DNS policy? [Y/n]"` (on `n`, override per-peer tunneling/DNS applying §4.4 inheritance/recalculation rules).
  3. **Select Key Storage & Output Method:**
     - `[1] Save on server (0600) + print terminal QR [default]`
     - `[2] Save on server (0600) only (no terminal output)`
     - `[3] One-time output only (do NOT store client key on server)`
     - When `--output <path>` is also specified and `[3]` (`--no-store-client-key`) is not chosen, save to both server `clients/<name>.conf` (`0600`) and `<path>` (`0600`).
     - If `[1]` is chosen and `qrencode` is not installed: notify immediately before `Execute` → `[1] Install qrencode via <apt-get|dnf>` (system mode only; preserves `apt-get` wording on Debian/Ubuntu) / `[2] Switch to file-only save (0600)` / `[3] Abort`.
     - If `[3]` is chosen: display a key-loss warning; the user MUST select one delivery method: `[a] One-time QR` (if missing, install in system mode only or switch to alternative) / `[b] One-time file (--output <path>, 0600, O_NOFOLLOW)` / `[c] One-time plaintext to stdout` (the user MUST confirm screen exposure with `[y/N]`).
  4. `BuildPlan` & `Confirm` (`[y/d/N]`): After confirmation, `Execute` → `Verify`. (If one-time output fails, the entire `peer add` transaction MUST be rolled back.)
  5. **QR Output & Non-TTY `stdout` Protection:**
     - In interactive mode, when outputting a QR code (`peer add` QR option or `peer qr <name>`) and `stdout` is not a TTY (piped/redirected), the tool MUST first obtain reconfirmation on `stderr` with `"[WARN] stdout is not a TTY; QR encodes client PrivateKey. Proceed? [y/N]"` before outputting (if `stdin` is also non-TTY when reconfirmation is needed, the tool MUST fail with Exit `2`).
     - When outputting, print 1 warning line to `stderr` (`[WARN] QR encodes client PrivateKey; clear terminal after scanning.`) and output ONLY the QR body to `stdout`.
- **`peer remove [name]`:**
  - Select a managed peer (excluding `unmanaged`) → `BuildPlan` (block to delete, delete `clients/<name>.conf` if present / skip if absent, apply `wg syncconf` direct strip or display skip notice if down/`--output-only`) → confirm `[y/d/N]` unless `--yes` is specified → execute.
- **`peer list`:**
  - Output a 7-bit ASCII table to `stdout` (`NAME | IP | MANAGED | KEY_STORED`); print warnings for `unmanaged` peers and orphan `clients/*.conf` files (if any) to `stderr`.
- **`peer show [name]`:**
  - First verify the peer is registered as a managed peer in `<iface>.conf` (if unregistered, MUST fail with Exit `4` even if an orphan file exists).
  - Default behavior outputs redacted `PrivateKey = ***REDACTED***` and `PresharedKey = ***REDACTED***` to `stdout`.
  - Peers without stored keys still display metadata (`PublicKey`, `Address`, `Endpoint`, `DNS`, `Keepalive`, `PrivateKey = <NOT STORED ON SERVER>`) with Exit `0`.
  - When plaintext keys are needed, interactive mode MUST prompt `"Display plaintext PrivateKey on terminal (remains in scrollback)? [y/N]"`, and `--reveal-secrets` is REQUIRED in non-interactive mode (Exit `4` if key is not stored).
- **`peer qr [name]`:**
  - Verify managed peer → Exit `4` if `clients/<name>.conf` is missing → check `qrencode` (`apt-get`/`dnf` MUST NOT be invoked in non-system `--config-dir`/`--output-only` mode; Exit `3` if missing) → in interactive mode with non-TTY `stdout`, the user MUST reconfirm via an `stderr` `[y/N]` prompt → print 1 warning line to `stderr` + QR body ONLY to `stdout` (piping config to `qrencode` via `stdin`).

### 5.5 `--non-interactive`, `--dry-run`, `--output-only` & `--auto-install-deps` Behavior & Exit Codes

| Mode Combination | `Preflight` | `Execute` | `Verify` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`--non-interactive`** | No prompts; immediately exit with error on missing required args or detection failure | Live execution with Undo Stack | `wg show` or file verification | `peer add` does not print QR by default (`--qr` REQUIRED); skips non-TTY `stdout` QR reconfirmation (allows automation); `--yes` REQUIRED for `peer remove` |
| **`--dry-run`** | Does not hard-fail (`3`) for missing `root`/kernel/`wg`/`qrencode`; marks `[DRY-RUN: requires ...]` in Plan; validates args/regex/local config conflicts/IP exhaustion normally | **Not executed** (prints full redacted Plan & commands to `stdout`, then Exit `0`) | Not executed | **Highest priority over `--output-only` (explicit & implicit)** (no files created); falls back to `<DRY_RUN_SERVER_PUBLIC_KEY>` if `wg` is absent in `peer add --dry-run`; `peer qr --dry-run [--auto-install-deps]` MUST NOT run `apt-get`/`dnf` and prints redacted notice to `stdout` only (Exit `0`) |
| **`--output-only`** *(and implicit non-system `--config-dir`)* | Skips `root`/kernel/`systemd`/firewall/SELinux/live-route checks and `apt-get`/`dnf` install; `wg` presence REQUIRED for `init`/`peer add` and `qrencode` REQUIRED for `--qr` (`peer remove` does not need `wg`; proceeds if installed, Exit `3` if missing) | Creates/updates files (`0700`/`0600`) only; skips `sysctl`/firewall/`systemd`/`wg syncconf`/`restorecon`/`apt-get`/`dnf` | Verifies file existence, `0700`/`0600` permissions, and INI syntax | Prints unsynced active-interface warning to `stderr` after `peer add/remove`; `peer qr --auto-install-deps` MUST NOT run `apt-get`/`dnf` (Exit `3`) |

- **`--auto-install-deps` Execution, Stream Isolation & Conservative EPEL Policy:**
  - Target packages: `wg`/`wg-quick` → `wireguard-tools`, `qrencode` → `qrencode`.
  - `Preflight` detects missing dependencies only; actual installation MUST run at the **very beginning of `Execute`** after `Confirm` passes (system mode only; installation MUST NOT be performed in non-system `--config-dir`/`--output-only` mode → Exit `3`; installation MUST NOT be performed in `--dry-run` mode → Exit `0`).
  - **Debian/Ubuntu:** `apt-get update -qq` and `apt-get install -y -qq <pkgs>` MUST run with `DEBIAN_FRONTEND=noninteractive`, `LC_ALL=C`, and `stdin=subprocess.DEVNULL`, redirecting both `stdout` and `stderr` exclusively to CLI `stderr` so `stdout` QR output is NEVER polluted.
  - **RHEL/Clones/Fedora:** `dnf install -y -q <pkgs>` MUST run with `LC_ALL=C` and `stdin=subprocess.DEVNULL`, redirecting both `stdout` and `stderr` exclusively to CLI `stderr`. **Conservative EPEL/CRB Policy:** The tool MUST NEVER silently enable third-party repositories (e.g., EPEL/CRB); if `dnf` fails due to missing packages, it MUST exit with Exit `3` (printing OS-specific EPEL/CRB activation guidance to `stderr` on RHEL/clones only, and omitting EPEL guidance on Fedora where packages reside in standard repositories).
  - Because package installation is irreversible, installed packages MUST NOT be removed on subsequent rollback and MUST be recorded in the Undo report as `[NOT TOUCHED] Installed packages retained: <pkgs>` (`apt-get`/`dnf` failure or non-`root` fails with Exit `3`).

- **Exit Code Specification (Complete Mapping):**
  - **`0`**: Normal completion (including `--dry-run`, `--output-only`, `peer list`, masked `peer show`, `peer qr`, and skipping optional first-peer creation after `init`)
  - **`1`**: Unexpected general runtime error
  - **`2`**: CLI argument, syntax, or input validation error:
    - `--interface`/peer name regex failure; space/tab/INI/control-character injection; invalid CIDR, subnet size (IPv4 smaller than `/30`, i.e., prefix `> /30`, or IPv6 outside `/64`–`/126`), port, Keepalive, or Endpoint
    - `--ssh-port` empty value, `re.fullmatch(r"[0-9]+", ...)` failure, or out-of-range (`1..65535`)
    - `--allowed-ips` empty string, empty token from leading/trailing/consecutive commas, non-strict CIDR, or `full` mode + `--allowed-ips` conflict
    - `--dns` empty string, empty token, mixing IPs with `none`, or IPv6 Zone ID (`%`)
    - Non-TTY `stdin` without `--non-interactive` (excluding allowed read-only exceptions), unable to reconfirm interactive non-TTY `stdout` QR (`stdin` also non-TTY), or standalone `wg-setup --non-interactive`
    - `peer remove --non-interactive` without `--yes`
    - `--non-interactive --no-store-client-key` with neither `--qr` nor `--output` specified, or missing `--endpoint` when public IP detection fails
    - `--output` path ending with `/`, or existing target is a non-regular file (symlink, directory, FIFO, socket, device — failing `lstat`/`O_NONBLOCK`/`fstat` `S_ISREG`)
  - **`3`**: Pre-flight environment, privilege, or dependency error:
    - Missing `root` privilege when modifying system path (`/etc/wireguard`), unsupported OS, unsupported kernel/TUN, or missing NAT tools in system mode
    - Missing `wg`/`wg-quick` (or missing `qrencode` when QR is requested) without `--auto-install-deps`, missing in `--output-only`/non-system `--config-dir` mode, or `apt-get`/`dnf` failure (including missing EPEL/CRB packages on RHEL/clones)
  - **`4`**: Safeguard block, domain state conflict, or pre-execution confirmation refusal:
    - Existing `<iface>.conf` (`init` without `--force`), or missing/corrupted `PrivateKey`/`ListenPort` in `<iface>.conf`
    - Non-existent `--output` parent directory, `--output` intruding into managed `<config_dir>` paths, or existing `--output` file without `--force`
    - Calling `peer *` on an uninitialized server, duplicate peer (`peer add`), non-existent peer (`peer remove|show|qr`), or attempting to delete an `unmanaged` peer
    - Calling `peer qr` or `peer show --reveal-secrets` on a peer whose client key is not stored on the server
    - SSH port detection failure when modifying/enabling a firewall (`--ssh-port` omitted), host subnet conflict, or IP pool exhaustion
    - User canceling the operation with `[n]` at the interactive `Confirm` prompt
  - **`5`**: `Execute`/`Verify` failure followed by **complete Undo Stack automatic rollback success**
  - **`6`**: **Partial or complete rollback failure** after `Execute`/`Verify` failure (or **rollback failure after `SIGINT` interrupt**) (**`Exit 6` MUST take precedence over `130`**; print manual recovery instructions and backup/snapshot paths to `stderr`)
  - **`130`**: `Ctrl+C` (`SIGINT`) interrupt followed by complete rollback success (or interrupt prior to execution)

### 5.6 Undo Stack Rollback & Key Exception Branch Flows
- **Undo Stack Compensating Transactions:**
  - Upon entering `Execute`, create an ephemeral transaction snapshot of the previous `<iface>.conf` and `clients/` (`0700`/`0600`, `O_NOFOLLOW`) → push compensating rollback hooks as each stage proceeds.
  - **`init --force` Exact Execution & LIFO Push Order:**
    1. `Step 0`: Record `was_up` and `was_systemd_enabled` + create ephemeral transaction snapshot (`0700`/`0600`, `O_NOFOLLOW`; `shutil.copy` MUST NOT be used).
    2. `Step 1`: Permanently archive existing `<iface>.conf` and `clients/` into `<config_dir>/backups/<iface>-<YYYYMMDDTHHMMSSZ>/` (`0700`) via `0600`/`O_NOFOLLOW` atomic copy (originals not yet deleted).
    3. `Step 2`: If `not output_only` and (`was_up` or `was_systemd_enabled`), stop the existing interface/service and **push `Undo_RestoreServiceState` FIRST** (restoring `enable` only if `was_systemd_enabled=True & was_up=False`, or restarting if `was_up=True`).
    4. `Step 3`: Regardless of `was_up`, **UNCONDITIONALLY push `Undo_RestoreFiles`**, then remove old `clients/*.conf` and atomically write the new `<iface>.conf` (`0600`). *(This guarantees that during LIFO rollback, `Undo_RestoreFiles` MUST execute first to restore the previous config before `Undo_RestoreServiceState` runs.)*
    5. `Step 4–6`: Execute and push compensating hooks in order `[sysctl]` → `[firewall rules]` → `[systemd / wg up]` (for `NONE -> NFTABLES` rollback, execute `systemctl disable --now nftables` FIRST → restore/`unlink` persistence file + best-effort `restorecon` on existing paths → `flush ruleset` + runtime snapshot `nft -f`; for `NONE -> FIREWALLD` rollback, execute `systemctl disable --now firewalld` FIRST → restore `/etc/firewalld/` XML snapshots preserving directory/file permissions and unlinking newly created `.xml`/`.xml.old` → best-effort `restorecon` on existing paths).
  - Both `Execute` and rollback blocks MUST catch `BaseException` (including `KeyboardInterrupt`), defer `SIGINT` during rollback execution to prevent interrupting recovery, and restore the original `SIGINT` handler in `finally`.
  - On failure/`SIGINT`, execute recovery in LIFO reverse order and print a 7-bit ASCII checkpoint report to `stderr` (`[ROLLED BACK]`, `[NOT TOUCHED]`, `[ROLLBACK FAILED]`).
  - When rollback succeeds, clean up ONLY the ephemeral snapshot in `finally` and return Exit `5` for normal failure or Exit `130` for `SIGINT` (`backups/<iface>-<ts>/` MUST ALWAYS be preserved). **If rollback fails, `Exit 6` MUST take precedence for both normal failures and `SIGINT`**, preserving and reporting all snapshot/backup paths.
- **Exception Scenario Branching Summary:**
  1. **Existing Config Present:** Standalone invocation → management menu; `init` → `[1] Cancel (use peer commands)` / `[2] Archive <iface>.conf and clients/ to backups/ (0700/0600) and re-initialize` (`--force` REQUIRED in non-interactive mode; Exit `4` if omitted).
  2. **SSH Port Undetected:** If firewall modification or enabling is requested while the SSH port is undetected, the operation MUST be blocked. In interactive mode, the user MUST enter the SSH port (display the current `SSH_CONNECTION` hint); in non-interactive mode, omission of `--ssh-port` MUST result in Exit `4`. When the firewall is inactive and will not be enabled, display a warning only.
  3. **Firewall Inactive:** The firewall MUST remain unchanged by default; provide manual instructions. It MUST be enabled ONLY upon an explicit interactive choice or `--enable-firewall`, and multi-SSH IPv4/IPv6 rules MUST be registered at top priority first.
  4. **Partial Failure Rollback:** Execute Undo Stack recovery in reverse order and print checkpoint report; if chained first-peer addition fails, keep the initialized server (`init`) intact and roll back ONLY `peer add`.

## 6. Open Questions [Added by `planner` -> Promoted to Milestone After User Answer]
- *(All design confirmation items prior to `M2`, `M3`, and `M14`/`v0.2.0` were resolved and incorporated into §2–§5 — record new questions here if they arise during future milestones.)*

## 7. Backlog / Future Ideas [Agents MAY Record Proposals Only; MUST NOT Implement Without Authorization]
- ~~Target OS expansion: RHEL / Rocky Linux / AlmaLinux (add `firewalld` backend)~~ *(Promoted to `v0.2.0` `M14`–`M18`)*
- `--json` output for automation integration and standardized exit code documentation
- Temporary peer disable/enable (`peer disable` / `peer enable`) and key rotation (`peer rekey`)
- Cloud security group (e.g., AWS SG) UDP port opening guidance checklist output
