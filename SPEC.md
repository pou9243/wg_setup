# SPEC: WireGuard Setup Script

## 1. Core Goals & Non-Goals [User-Only: Agents MUST NOT Modify]
- **Goal:** A reusable CLI tool to easily deploy a WireGuard VPN server on Linux servers and add, remove, and issue QR codes for peers (clients).
- **Non-Goals (Not Implemented for Now):** Web UI dashboard, Windows server support, multi-VPN hub-and-spoke clustering.

## 2. Current Milestone (M12: 12-Pass Comprehensive Code Audit, Defect Fixes & Regression Verification) [Locked: MUST NOT Modify During Implementation]

### M12: 12-Pass Comprehensive Code Audit, Defect Fixes & Regression Verification *(Planned)*
- **Goal:** Comprehensively audit the entire M1–M11 initial implementation codebase (`src/wg_setup/`, `tests/`, `pyproject.toml`) across 12 agent-digestible Passes for integrity, bugs, security boundaries, missing edge cases, cross-module contracts, and `SPEC.md` compliance; fix discovered defects in priority order and perform regression verification to confirm release readiness.
- **Target Scope:** `pyproject.toml`, `AGENTS.md`, `SPEC.md`, `src/wg_setup/*.py` (11 files, 13,379 lines), `tests/conftest.py`, `tests/unit/*.py` (9 files), `tests/integration/*.py` (2 files)
- **Prerequisites:** M1 ~ M11
- **Execution Topology (5-Wave / Context Isolation):**
  - `Wave 1 (Foundation)`: Pass 1 (`models`, packaging)
  - `Wave 2a (Adapters)`: Pass 2 (`system`) ∥ Pass 3 (`crypto`)
  - `Wave 2b (Domain)`: Pass 4 (`config`) ∥ Pass 5 (`network`) ∥ Pass 6 (`firewall`)
  - `Wave 3 (Service)`: Pass 7 (`service` L1–1986) → Pass 8 (`service` L1987–3507)
  - `Wave 4 (UX/CLI)`: Pass 9 (`prompts` L1–1097) → Pass 10 (`prompts` L1098–2119) → Pass 11 (`cli`)
  - `Wave 5 (Final Convergence)`: Pass 12 (Static invariant scan + E2E + `conftest` + Cross-Module contracts + `SPEC.md` traceability)
  - Each Pass agent MUST load ONLY its designated target files, corresponding tests, relevant `SPEC.md` sections, and preceding Pass `Handoff Notes` summaries (20–40 lines), and perform a read-only audit.
- **12-Pass Detailed Audit Checklist:**
  - [ ] **Pass 1 — Packaging, Domain Models & Security Input Validators:** `pyproject.toml`, `AGENTS.md`, `src/wg_setup/{__init__,__main__,models}.py` ↔ `tests/unit/test_models.py` — PEP 668 zero runtime dependencies, `ExitCode` (`0/1/2/3/4/5/6/130`) & exception hierarchy, `repr=False` secret concealment, §4.3 14 input validators (rejecting INI/control chars/`bool`/non-ASCII digits/IPv6 Zone ID/`--output` trailing `/`, and zero secret exposure in exceptions).
  - [ ] **Pass 2 — System Command Abstraction & OS/Runtime Adapter:** `src/wg_setup/system.py` ↔ `tests/unit/test_system.py` — `SystemPaths` isolation & `is_system_config_dir` symlink resolution, `SubprocessCommandRunner` (`shell=False`, `DEVNULL`, `redact_input=True` redaction), `DryRunCommandRunner` readonly guard bypass & `wg pubkey` delegation boundary, `install_packages` `stderr` isolation, `sysctl` restoration, 4 `(was_enabled, was_up)` combinations in `restore_service_state`.
  - [ ] **Pass 3 — Cryptographic Keys, `0700`/`0600` Atomic I/O & Snapshots/Archives:** `src/wg_setup/crypto.py` ↔ `tests/unit/test_crypto.py` — RFC 4648 canonical 32-byte WG key validation, zero secret leakage in exception chains, `ensure_secure_dir` TOCTOU/symlink rejection & non-modification of parent permissions, §4.5 `--output` validation (`O_NOFOLLOW | O_NONBLOCK`, `lstat`/`fstat` `S_ISREG`, `fchmod(0o600)` prior to `ftruncate(0)`), non-`.conf` temp file cleanup in `finally`, `shutil.copy` MUST NOT be used, snapshot/archive integrity.
  - [ ] **Pass 4 — `wg0.conf` SSOT Parser, Renderer, Policy Inheritance & Stripping:** `src/wg_setup/config.py` ↔ `tests/unit/test_config.py` — §4.4 10 `# WG_SETUP_*` headers and `PrivateKey`/`ListenPort` validation & non-leakage, peer marker state machine and lossless round-trip of `unmanaged`/custom lines, `resolve_peer_allowed_ips` inheritance/override (`full` + `--allowed-ips` `Exit 2`, omitting `DNS=none`, IPv6 `[...]:port`), case-insensitive 9-key removal in `strip_wg_quick_directives`.
  - [ ] **Pass 5 — Network Detection, IP Allocation, Route Conflict & 4-Source SSH Discovery:** `src/wg_setup/network.py` ↔ `tests/unit/test_network.py` — §4.6 lazy IP allocation (`unmanaged` host-bit preservation, jump search for subnets > 4096, reuse of deleted IPs, `/30` & `/126` exhaustion `Exit 4`), route conflicts, NIC regex & public IP detection, 4-source SSH port detection (`sshd_config` recursive `Include`/local `in_match_block`, `ssh.socket` `systemctl show` confirmation vs. fallback/`ListenStream=` reset, exact `ss -tlnp` `sshd`/`sshd-session` matching, `SSH_CONNECTION`), and default `22`/detection-failure boundary.
  - [ ] **Pass 6 — Firewall Backends, Top-Priority SSH Safeguards, NAT & Snapshot Rollback:** `src/wg_setup/firewall.py` ↔ `tests/unit/test_firewall.py` — `UFW -> NFTABLES -> IPTABLES -> NONE` detection priority (`LC_ALL=C`), target-backend NAT and `PostDown` `2>/dev/null || true`, inactive non-interference & empty SSH block (`Exit 4`), safe replacement of `/etc/*` system files, per-backend reverse-order top-priority SSH insertion (`ufw prepend`, `nft insert rule` across all chains, `iptables -I INPUT 1`), and rollback ordering (including `NONE -> NFTABLES` calling `systemctl disable --now nftables` first).
  - [ ] **Pass 7 — Service Core, Undo Engine & `init` Pipeline:** `src/wg_setup/service.py` (L1–1986) ↔ `tests/unit/test_service.py` (L1–923) — `ExecutionContext` mode priority (`--dry-run` > `--output-only`, implicit `--output-only` for non-system `--config-dir`), `UndoStack` LIFO & `SIGINT` deferral/restoration, `Exit 6` taking highest priority on rollback failure (over `130`), snapshot cleanup vs. preservation, §5.6 `init --force` Steps 0–6 (non-rollback of `--auto-install-deps`, Step 2 `Undo_RestoreServiceState` → Step 3 `Undo_RestoreFiles` push order, permanent archive preservation, `verify_init`).
  - [ ] **Pass 8 — Service Peer Pipeline (`peer add/remove/list/show/qr`):** `src/wg_setup/service.py` (L1987–3507) ↔ `tests/unit/test_service.py` (L924–1568) — `peer add` (dual save, `--output --force` recovery, `<DRY_RUN_SERVER_PUBLIC_KEY>`, `wg syncconf` temp file deletion in `finally`, full rollback on one-time output failure), `peer remove` (`--yes` REQUIRED, `unmanaged` blocked, `wg` not required in `--output-only`), `peer list` (ASCII table on `stdout` vs. warnings on `stderr`), `peer show` (orphan file blocked, redaction vs. `--reveal-secrets`), `peer qr` (`stdin` pipe, `utf8`/`ascii` fallback, `apt-get` MUST NOT be invoked for non-system `--config-dir`).
  - [ ] **Pass 9 — Interactive `PromptIO`, Banner & Interactive `init` Flow:** `src/wg_setup/prompts.py` (L1–1097) ↔ `tests/unit/test_prompts.py` (L1–1103) — `PromptIO` `stderr`-only, 7-bit ASCII, redaction & `EOF` cancellation, 4-line Status Banner, `[y/d/N]` loop and `confirm_non_tty_qr_output`, `run_interactive_init` (5 questions + security preset, omitting firewall/SSH/`apt-get` in `--output-only`, route conflict re-prompting, independent transaction isolation for `init -> first peer`).
  - [ ] **Pass 10 — Interactive `peer` Flows & Standalone Management Menu UX:** `src/wg_setup/prompts.py` (L1098–2119) ↔ `tests/unit/test_prompts.py` (L1104–1518) — `run_interactive_peer_add` (policy inheritance/override, `[1]/[2]/[3]` one-time delivery, missing `qrencode` system/non-system branching, completing non-TTY QR confirmation before `execute_peer_add`), `remove`/`show`/`qr` 0-peer handling & scrollback warning, standalone menu (`1~5, 0`) implicit `--output-only` propagation and fatal exception (`KeyboardInterrupt`/`Exit 6`/non-TTY QR) propagation vs. normal error menu-return boundary.
  - [ ] **Pass 11 — CLI Parser, Non-TTY Guards, Early Validation & Exit Code Mapping:** `src/wg_setup/cli.py`, `src/wg_setup/__main__.py` ↔ `tests/unit/test_cli.py` — parent parser with `argument_default=argparse.SUPPRESS`, mutually exclusive groups, §5.3 non-TTY `stdin` guard and read-only exceptions, early validation priority (`Exit 2` vs. `4` vs. `3`), 1:1 mapping of `UNSET` options/overrides, `main()` secret redaction across all exceptions, 7-bit ASCII, and exit code completeness.
  - [ ] **Pass 12 — Static Invariant Scan, E2E, Cross-Module Contracts, Test Isolation & Full `SPEC.md` Traceability:** `tests/conftest.py`, `tests/integration/test_{init_and_peers,modes_and_security}_e2e.py`, `SPEC.md` + Pass 1–11 outputs — static pattern scan (`shell=True`, `shutil.copy`, `sudo`, `SystemPaths` bypass paths, non-7-bit ASCII, insecure file writes), private (`_`) API coupling and divergence across duplicate I/O/redaction implementations, local `MockRunner` fidelity & host non-modification invariant, `SPEC.md` §4–§5 full traceability matrix, and Finding aggregation, deduplication & False Positive filtering.
  - [ ] **Fix & Verify — Bottom-Up Defect Fixes, Regression Tests & Targeted Re-Audit:** Fix aggregated defects by severity (`P0` CRITICAL → `P1` HIGH → all `P2` MEDIUM, optional `P3` LOW) and bottom-up dependency order (`Tier 1~3` → `Tier 4` → `Tier 5` → `Tier 6`), add failure-reproducing regression tests, and perform a Targeted Re-Audit on modified modules and directly dependent upstream Passes.
- **Severity Classification & Artifact Conventions:**
  - **Severity:** `P0` (security/host safety boundary breach, plaintext key leak, `0600`/`0700` violation, unprotected SSH, unrecoverable rollback), `P1` (core bug, violation of `SPEC.md` rules/`ExitCode`/`--dry-run`/LIFO/non-TTY guard), `P2` (missing edge case, divergence in duplicate implementations, 7-bit ASCII/stream mix-up, overly permissive Mock), `P3` (maintainability, minor consistency).
  - **Pass Report Format:** `Verdict` (`PASS` | `PASS WITH NOTES` | `FAIL`), `Verified Matrix` (`[OK]`/`[GAP]`/`[BUG]`), `Findings` (`[ID, Severity, File:Line, SPEC Ref, Evidence, Suggested Fix & Test]`), `Handoff Notes`.
- **Completion Criteria:**
  - Complete Pass 1–12 comprehensive audit reports and consolidated traceability matrix.
  - Zero remaining `P0`, `P1`, and `P2` defects (all fixed with failure-reproducing regression tests added) and Targeted Re-Audit approval for all modified scopes.
  - 100% pass rate on the full `pytest` suite (existing 184 tests + new Audit regression tests, including `python3 -m wg_setup`) and verified host non-modification.
  - Review whether to propose updates to the `[Project Status]` section of `AGENTS.md` if needed.

## 3. Completed Milestones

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
│       ├── network.py          # CIDR/IP allocation & conflict checks, public IP, NIC, 4-source multi-SSH port detection
│       ├── firewall.py         # ufw/nftables/iptables backends, top-priority multi-SSH+IPv6 allow, NAT, snapshot rollback
│       ├── system.py           # SystemPaths, CommandRunner (live vs. DryRun/Mock), OS/kernel/packages/sysctl/systemd
│       └── service.py          # 6-stage pipeline, Undo Stack rollback, SIGINT deferral/recovery, init --force orchestration
└── tests/
    ├── conftest.py
    ├── unit/
    └── integration/
```

### 4.2 Architecture & Host Safety Boundaries
- **Production Execution + Isolation Model (Option A):** On actual target deployment servers, the user performs server setup and peer application with `root`/`sudo` privileges, while all system commands (`wg`, `wg-quick`, `qrencode`, `ufw`, `nft`, `iptables`, `ip6tables`, `sysctl`, `systemctl`, `apt-get`, `ss`, `ip`), public IP lookups, and all system file/device paths (`/etc/wireguard`, `/etc/sysctl.d/99-wg-setup.conf`, `/etc/ssh/sshd_config*`, `/etc/systemd/system/ssh.socket*`, `/etc/nftables.conf`, `/etc/ufw/*`, `/etc/default/ufw`, `/dev/net/tun`, `/proc/sys/...`) MUST be abstracted via `SystemAdapter`/`SystemPaths`, `CommandRunner`, and `--config-dir`.
- **Privilege/Isolation & Implicit `--output-only` Boundary for Non-System `--config-dir`:**
  - When running with `--dry-run`, `--output-only`, or a non-system `--config-dir`, the tool MUST NOT require `root` privileges and MUST NOT modify host system settings.
  - If the normalized path of `--config-dir` (`Path(os.path.abspath(config_dir))` and `Path(config_dir).resolve(strict=False)`) differs from the default system path (`/etc/wireguard`, or `SystemPaths.default_config_dir` in tests), **implicit `--output-only`** MUST be applied and propagated to all state-mutating commands (`init`, `peer add`, `peer remove`) and **all state-mutating flows invoked from the standalone `wg-setup` interactive menu (including chained first-peer creation)**.
  - In implicit/explicit `--output-only` mode (as well as `peer qr` and standalone menu `4 -> [1]` under a non-system `--config-dir`), the tool MUST skip `root` checks, OS/kernel/TUN checks, `sysctl`, firewall, SSH port blocking, `systemd`, `wg syncconf`, and live `ip route` checks, and MUST NEVER invoke host `apt-get` or display package installation prompts across `init`, `peer add`, and `peer qr` (including interactive mode, `--auto-install-deps`, and standalone menu `4 -> [1]`). (If `wg`—and `qrencode` for QR—are already installed, execution proceeds normally; ONLY when missing dependencies block execution MUST it exit with Exit `3`.)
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
  2. **`systemd` `ssh.socket` (Ubuntu 24.04 support):** When `LC_ALL=C systemctl show ssh.socket -p ActiveState -p UnitFileState -p Listen` succeeds, treat `ssh.socket` as active ONLY when `ActiveState=active` or `UnitFileState in {enabled, enabled-runtime, static, indirect, generated, transient}`; if `ActiveState=inactive` & `UnitFileState in {disabled, masked, masked-runtime}`, confirm inactive regardless of leftover drop-ins (fall back to disk drop-ins/`sockets.target.wants` ONLY when the `systemctl` query fails). For `Listen=` lines, strip trailing ` (...)` suffixes first and ignore `/...` and `@...` Unix/abstract sockets before extracting ports. Read ONLY the **first existing** unit file from `paths.ssh_socket_units` (`etc`→`usr/lib`→`lib`), then merge `ssh.socket.d/*.conf` in lexicographical order (honoring the empty `ListenStream=` reset rule).
  3. **`LC_ALL=C ss -tlnp`:** From `LISTEN` rows matching `"sshd"` or `"sshd-session"` (OpenSSH 9.8+), extract the port from the local socket address via `addr.rsplit(":", 1)[-1]` (supporting IPv4, IPv6, and `[fe80::1%eth0]:22`).
  4. **`SSH_CONNECTION`:** Extract the 4th token (`1..65535`).
  - **Default `22` vs. Detection Failure Boundary:** If `ssh.socket` provides valid ports, `22` MUST NOT be arbitrarily added; otherwise, add default `22` ONLY when `sshd_config_readable == True` and `config_ports` is empty. Declare "detection failure" ONLY when the union of all 4 sources (`detected_ports`) is empty. When `--ssh-port` is provided, protect `sorted(set(detected_ports) | set(cli_ssh_ports))`.
- **Firewall Backends (`ufw`/`nftables`/`iptables`) Top-Priority SSH + NAT + Snapshot Rollback:**
  - **Backend Detection Priority:** `ufw status` active (`UFW`) → `nft` active/rules present (`NFTABLES`) → `iptables`/`ip6tables` non-default policy/rules present (`IPTABLES`) → inactive (`NONE`). When inactive, follow the non-interference principle and enable a firewall ONLY when `--enable-firewall` or interactive opt-in is selected (`ufw` first → `nft` → `iptables`).
  - **NAT (`PostUp`/`PostDown`):** Generate a dedicated `inet wg_setup_<iface>` `nft` NAT template if the **target firewall backend** after activation is `NFTABLES`, or if `iptables` (`ip6tables`) is absent while `nft` is present; otherwise, if `iptables` is present, generate an `iptables` (+`ip6tables`, including `FORWARD` when non-`UFW`) NAT template. **Every `PostDown` command MUST end with `2>/dev/null || true`.**
  - **Per-Backend Top-Priority SSH + Persistence + Rollback:**
    - `UFW` (`ufw >= 0.36`, `LC_ALL=C`): Save `0600` snapshots of `user.rules`/`user6.rules`/`/etc/default/ufw`, and apply `IPV6=yes` ONLY when kernel IPv6 is available (calling `ufw reload` when modifying active UFW). Invoke **`ufw prepend allow <port>/tcp comment wg-setup-ssh` in descending order** of sorted SSH ports so they occupy top slots `1..K` in ascending order across 0-rule, asymmetric `v4/v6`, and inactive states → WG UDP `ufw allow` → `ufw route allow in on <iface> out on <ext_nic>` → if inactive, run `ufw --force enable` last. Rollback MUST restore snapshots directly + `ufw reload`/`disable` (preventing accidental deletion of pre-existing SSH rules).
    - `NFTABLES`: For `NONE -> NFTABLES`, record `/etc/nftables.conf` existence/snapshot, validate `flush ruleset` + `table inet wg_setup_filter` (`policy drop`, `lo`/`established,related`/`icmp`/`ipv6-icmp`/top-priority SSH `tcp dport`/WG UDP/`forward` `established,related` + `<iface> -> <ext_nic>`) via `nft -c -f`, save `/etc/nftables.conf`, and run `systemctl enable --now nftables`. For active `NFTABLES`, insert via reverse-order `nft insert rule` at the top of **all `hook input` and `hook forward` chains (`inet`, `ip`, `ip6`)** from `nft -j list ruleset`, then validate and update `/etc/nftables.conf` if `nftables.service` is enabled (print `[WARN]` to `stderr` if disabled). **Rollback Order:** To protect pre-existing runtime tables, rollback **MUST call `systemctl disable --now nftables` FIRST**, then restore `/etc/nftables.conf` (or `unlink` if originally absent), then restore `flush ruleset` + runtime snapshot via `nft -f`.
    - `IPTABLES` (`iptables` + `ip6tables`): Save `iptables-save`/`ip6tables-save` snapshots. For `NONE -> IPTABLES`, add `lo`/`RELATED,ESTABLISHED`/`icmp` (`ipv6-icmp`), then reverse-order `-I INPUT 1` (WG UDP first, SSH ports descending), reverse-order `-I FORWARD 1`, set `DROP` policy, and attempt `netfilter-persistent save`. When active, ALWAYS use reverse-order **`-I INPUT 1`** to prevent index-out-of-bounds errors. Rollback MUST use `iptables-restore`/`ip6tables-restore`.
  - Apply `net.ipv4.ip_forward=1` (and `net.ipv6.conf.all.forwarding=1` when IPv6 is enabled) to `paths.sysctl_conf_path` (`/etc/sysctl.d/99-wg-setup.conf`).

---

## 5. Finalized Program Execution Stages & Interactive Flows (M2 Detailed Spec + M3 Refinements)

### 5.1 CLI UI Language, Encoding & Stream Separation Policy
- **CLI Output Language Policy (Strict Separation from Documentation/Conversation Language):** Regardless of documentation or development-session language, all CLI help text, banners, tables, prompts, informational messages, warnings, errors, and rollback reports emitted by the program MUST remain in **English** and **pure 7-bit ASCII** (`+---+`, `[OK]`, `[INFO]`, `[WARN]`, `[ERR]`, `[DRY-RUN]`, `->`) to guarantee full compatibility with `LC_ALL=C`, `TERM=dumb`, and existing `tests/`.
- **Strict Stream Separation:**
  - **`stdout`:** Exclusively for machine/pipe consumption or primary requested data (`--dry-run` plan/preview, `peer list` table, `peer show` config body, and `peer qr` QR code body ONLY).
  - **`stderr`:** All interactive UI (banners, menus, prompts, `[d]` detailed previews), diagnostic logs, redirected `apt-get` output, saved-path notices, `[WARN]`, `[ERR]`, and rollback checkpoint reports.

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
| `wg-setup peer qr [name]` | `--qr-format {auto,utf8,ascii}`, `--auto-install-deps` | `[name]` REQUIRED in non-interactive mode; `apt-get` MUST NOT be invoked on non-system `--config-dir` |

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
     - If `[1]` is chosen and `qrencode` is not installed: notify immediately before `Execute` → `[1] Install qrencode via apt-get` (system mode only) / `[2] Switch to file-only save (0600)` / `[3] Abort`.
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
  - Verify managed peer → Exit `4` if `clients/<name>.conf` is missing → check `qrencode` (`apt-get` MUST NOT be invoked in non-system `--config-dir`/`--output-only` mode; Exit `3` if missing) → in interactive mode with non-TTY `stdout`, the user MUST reconfirm via an `stderr` `[y/N]` prompt → print 1 warning line to `stderr` + QR body ONLY to `stdout` (piping config to `qrencode` via `stdin`).

### 5.5 `--non-interactive`, `--dry-run`, `--output-only` & `--auto-install-deps` Behavior & Exit Codes

| Mode Combination | `Preflight` | `Execute` | `Verify` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`--non-interactive`** | No prompts; immediately exit with error on missing required args or detection failure | Live execution with Undo Stack | `wg show` or file verification | `peer add` does not print QR by default (`--qr` REQUIRED); skips non-TTY `stdout` QR reconfirmation (allows automation); `--yes` REQUIRED for `peer remove` |
| **`--dry-run`** | Does not hard-fail (`3`) for missing `root`/kernel/`wg`/`qrencode`; marks `[DRY-RUN: requires ...]` in Plan; validates args/regex/local config conflicts/IP exhaustion normally | **Not executed** (prints full redacted Plan & commands to `stdout`, then Exit `0`) | Not executed | **Highest priority over `--output-only` (explicit & implicit)** (no files created); falls back to `<DRY_RUN_SERVER_PUBLIC_KEY>` if `wg` is absent in `peer add --dry-run`; `peer qr --dry-run [--auto-install-deps]` MUST NOT run `apt-get` and prints redacted notice to `stdout` only (Exit `0`) |
| **`--output-only`** *(and implicit non-system `--config-dir`)* | Skips `root`/kernel/`systemd`/firewall/live-route checks and `apt-get` install; `wg` presence REQUIRED for `init`/`peer add` and `qrencode` REQUIRED for `--qr` (`peer remove` does not need `wg`; proceeds if installed, Exit `3` if missing) | Creates/updates files (`0700`/`0600`) only; skips `sysctl`/firewall/`systemd`/`wg syncconf`/`apt-get` | Verifies file existence, `0700`/`0600` permissions, and INI syntax | Prints unsynced active-interface warning to `stderr` after `peer add/remove`; `peer qr --auto-install-deps` MUST NOT run `apt-get` (Exit `3`) |

- **`--auto-install-deps` Execution & Stream Isolation Rules:**
  - Target packages: `wg`/`wg-quick` → `wireguard-tools`, `qrencode` → `qrencode`.
  - `Preflight` detects missing dependencies only; actual installation MUST run at the **very beginning of `Execute`** after `Confirm` passes (system mode only; installation MUST NOT be performed in non-system `--config-dir`/`--output-only` mode → Exit `3`; installation MUST NOT be performed in `--dry-run` mode → Exit `0`).
  - `apt-get update -qq` and `apt-get install -y -qq <pkgs>` MUST run with `DEBIAN_FRONTEND=noninteractive`, `LC_ALL=C`, and `stdin=subprocess.DEVNULL`, redirecting both `stdout` and `stderr` of `apt-get` exclusively to CLI `stderr` so `stdout` QR output is NEVER polluted.
  - Because package installation is irreversible, installed packages MUST NOT be removed on subsequent rollback and MUST be recorded in the Undo report as `[NOT TOUCHED] Installed packages retained: <pkgs>` (`apt-get` failure or non-`root` fails with Exit `3`).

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
    - Missing `wg`/`wg-quick` (or missing `qrencode` when QR is requested) without `--auto-install-deps`, missing in `--output-only`/non-system `--config-dir` mode, or `apt-get` failure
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
    5. `Step 4–6`: Execute and push compensating hooks in order `[sysctl]` → `[firewall rules]` → `[systemd / wg up]` (for `NONE -> NFTABLES` rollback, execute `systemctl disable --now nftables` FIRST → restore/`unlink` `/etc/nftables.conf` → `flush ruleset` + runtime snapshot `nft -f`).
  - Both `Execute` and rollback blocks MUST catch `BaseException` (including `KeyboardInterrupt`), defer `SIGINT` during rollback execution to prevent interrupting recovery, and restore the original `SIGINT` handler in `finally`.
  - On failure/`SIGINT`, execute recovery in LIFO reverse order and print a 7-bit ASCII checkpoint report to `stderr` (`[ROLLED BACK]`, `[NOT TOUCHED]`, `[ROLLBACK FAILED]`).
  - When rollback succeeds, clean up ONLY the ephemeral snapshot in `finally` and return Exit `5` for normal failure or Exit `130` for `SIGINT` (`backups/<iface>-<ts>/` MUST ALWAYS be preserved). **If rollback fails, `Exit 6` MUST take precedence for both normal failures and `SIGINT`**, preserving and reporting all snapshot/backup paths.
- **Exception Scenario Branching Summary:**
  1. **Existing Config Present:** Standalone invocation → management menu; `init` → `[1] Cancel (use peer commands)` / `[2] Archive <iface>.conf and clients/ to backups/ (0700/0600) and re-initialize` (`--force` REQUIRED in non-interactive mode; Exit `4` if omitted).
  2. **SSH Port Undetected:** If firewall modification or enabling is requested while the SSH port is undetected, the operation MUST be blocked. In interactive mode, the user MUST enter the SSH port (display the current `SSH_CONNECTION` hint); in non-interactive mode, omission of `--ssh-port` MUST result in Exit `4`. When the firewall is inactive and will not be enabled, display a warning only.
  3. **Firewall Inactive:** The firewall MUST remain unchanged by default; provide manual instructions. It MUST be enabled ONLY upon an explicit interactive choice or `--enable-firewall`, and multi-SSH IPv4/IPv6 rules MUST be registered at top priority first.
  4. **Partial Failure Rollback:** Execute Undo Stack recovery in reverse order and print checkpoint report; if chained first-peer addition fails, keep the initialized server (`init`) intact and roll back ONLY `peer add`.

## 6. Open Questions [Added by `planner` -> Promoted to Milestone After User Answer]
- *(All 6 design confirmation items prior to M2 and M3 were resolved via `planner -> reviewer` final approval and incorporated into §4–§5 — record new questions here if they arise during future milestones.)*

## 7. Backlog / Future Ideas [Agents MAY Record Proposals Only; MUST NOT Implement Without Authorization]
- Target OS expansion: RHEL / Rocky Linux / AlmaLinux (add `firewalld` backend)
- `--json` output for automation integration and standardized exit code documentation
- Temporary peer disable/enable (`peer disable` / `peer enable`) and key rotation (`peer rekey`)
- Cloud security group (e.g., AWS SG) UDP port opening guidance checklist output
