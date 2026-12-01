# WireGuard Setup Script — AGENTS.md

## [Immutable Rules: Agents MUST NOT modify or delete this section]
1. **Project Goal:** Develop a reusable tool that safely and easily automates complex WireGuard server setup and peer management.
2. **Security & Safety Boundaries:**
   - Agents MUST NOT directly modify the real host's `/etc/wireguard`, firewall, or network configuration using `sudo`.
   - Private key generation and output logic MUST enforce log-leakage prevention and `0600` file permissions.
   - Firewall configuration code MUST include safeguards that prevent locking out SSH access.
3. **Testable Design:** All features MUST be written to support both interactive and non-interactive (`--non-interactive` + `--dry-run`) modes.
4. **AGENTS.md Update Policy:**
   - Agents MAY propose updates ONLY to the `[Project Status]` section below.
   - Updates MUST ONLY be proposed upon completion of a feature milestone and ONLY when a new tech stack decision, directory change, new verification command, or recurring pitfall (OS/firewall issue) arises.
   - One-off work logs or completed to-do lists MUST NOT be recorded here, and the total file length MUST be kept within 150 lines.
5. **Communication Language Policy:**
   - Agents MUST communicate with the user in the language used by the user. All code, comments, documentation, and commit messages MUST be written in English.
6. **Branch Isolation Policy:**
   - Agents MUST NOT directly modify, commit to, or push to the main branch. All modifications and changes MUST be performed exclusively on the branch active in the current conversation session.

---

## [Project Status: Agent proposes updates upon milestone completion]
- **Selected Tech Stack:** Python 3.10+ (standard library-focused, QR output: `qrencode`)
- **Supported Target OS:** Ubuntu 22.04 / 24.04, Debian 12 (initially finalized; extensible in the future)
- **Core Directory Structure:** `src/wg_setup/`, `tests/{unit,integration}/`, `pyproject.toml`
- **Verification Command:** `pytest` (host MUST NOT be modified; `--config-dir` and Mock Runner isolation REQUIRED)
- **Known Caveats / Design Decisions:** Zero runtime PyPI dependencies (PEP 668 compliant), `wg0.conf` SSOT, modify active firewalls only + detect SSH ports prior to applying rules
