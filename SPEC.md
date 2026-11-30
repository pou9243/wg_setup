# SPEC: WireGuard Setup Script

## 1. 핵심 목표 & 비목표 [사용자 전용: 에이전트 수정 금지]
- **목표:** 리눅스 서버에 WireGuard VPN 서버를 쉽게 구축하고 피어(클라이언트)를 추가·삭제·QR 발급하는 재사용 CLI 도구.
- **비목표 (당분간 구현 안 함):** 웹 UI 대시보드, Windows 서버 지원, 다중 VPN 허브-스포크 클러스터링.

## 2. 현재 마일스톤 (M12: 12-Pass 전수 Code Audit · 결함 수정 · 회귀 검증) [확정 후 구현 중 수정 금지]

### M12: 12-Pass 전수 Code Audit · 결함 수정 · 회귀 검증 *(진행 예정)*
- **목표:** M1~M11 초기 구현 코드베이스 전체(`src/wg_setup/`, `tests/`, `pyproject.toml`)의 무결성, 버그, 보안 경계, 엣지 케이스 누락, 모듈 간 계약 및 `SPEC.md` 준수 여부를 에이전트가 소화 가능한 12개 Pass 단위로 전수 감사하고, 발견된 결함을 우선순위에 따라 수정·회귀 검증하여 릴리스 준비 상태를 확정한다.
- **대상 범위:** `pyproject.toml`, `AGENTS.md`, `SPEC.md`, `src/wg_setup/*.py` (11개 파일, 13,379줄), `tests/conftest.py`, `tests/unit/*.py` (9개 파일), `tests/integration/*.py` (2개 파일)
- **선행 의존성:** M1 ~ M11
- **실행 토폴로지 (5-Wave / 컨텍스트 격리):**
  - `Wave 1 (기반)`: Pass 1 (`models`, 패키징)
  - `Wave 2a (어댑터)`: Pass 2 (`system`) ∥ Pass 3 (`crypto`)
  - `Wave 2b (도메인)`: Pass 4 (`config`) ∥ Pass 5 (`network`) ∥ Pass 6 (`firewall`)
  - `Wave 3 (서비스)`: Pass 7 (`service` L1–1986) → Pass 8 (`service` L1987–3507)
  - `Wave 4 (UX/CLI)`: Pass 9 (`prompts` L1–1097) → Pass 10 (`prompts` L1098–2119) → Pass 11 (`cli`)
  - `Wave 5 (최종 수렴)`: Pass 12 (정적 불변식 스캔 + E2E + `conftest` + Cross-Module 계약 + `SPEC.md` 추적성)
  - 각 Pass 에이전트는 지정 대상 파일·대응 테스트·`SPEC.md` 해당 절·선행 Pass `Handoff Notes` 요약(20~40줄)만 로드하여 읽기 전용으로 감사한다.
- **12-Pass 상세 점검 체크리스트:**
  - [ ] **Pass 1 — 패키징 · 도메인 모델 · 보안 입력 검증기:** `pyproject.toml`, `AGENTS.md`, `src/wg_setup/{__init__,__main__,models}.py` ↔ `tests/unit/test_models.py` — PEP 668 무의존성, `ExitCode`(`0/1/2/3/4/5/6/130`)·예외 계층, `repr=False` 시크릿 은닉, §4.3 입력 검증기 14종(INI/제어문자/`bool`·비-ASCII 숫자·IPv6 Zone ID·`--output` 끝 `/` 거부 및 예외 시크릿 비노출).
  - [ ] **Pass 2 — 시스템 명령 추상화 & OS/런타임 어댑터:** `src/wg_setup/system.py` ↔ `tests/unit/test_system.py` — `SystemPaths` 격리·`is_system_config_dir` 심볼릭 링크 판정, `SubprocessCommandRunner`(`shell=False`, `DEVNULL`, `redact_input=True` 마스킹), `DryRunCommandRunner` readonly 가드 우회·`wg pubkey` 위임 경계, `install_packages` `stderr` 격리, `sysctl` 복구, `restore_service_state` 4가지 `(was_enabled, was_up)` 조합.
  - [ ] **Pass 3 — 암호화 키 · `0700`/`0600` 원자적 I/O · 스냅샷/아카이브:** `src/wg_setup/crypto.py` ↔ `tests/unit/test_crypto.py` — RFC 4648 canonical 32바이트 WG 키 검증, 예외 체인 시크릿 비유출, `ensure_secure_dir` TOCTOU/심볼릭 링크·상위 권한 미변경, §4.5 `--output` 검사(`O_NOFOLLOW | O_NONBLOCK`, `lstat`/`fstat` `S_ISREG`, `fchmod(0o600)` 선행 후 `ftruncate(0)`), 비-`.conf` 임시파일 `finally` 삭제, `shutil.copy` 미사용, 스냅샷/아카이브 무결성.
  - [ ] **Pass 4 — `wg0.conf` SSOT 파서 · 렌더러 · 정책 승계 · 스트립:** `src/wg_setup/config.py` ↔ `tests/unit/test_config.py` — §4.4 10개 `# WG_SETUP_*` 헤더 및 `PrivateKey`/`ListenPort` 검증·비유출, 피어 마커 상태 머신 및 `unmanaged`/커스텀 라인 무손실 왕복, `resolve_peer_allowed_ips` 승계/오버라이드(`full`+`--allowed-ips` `Exit 2`, `DNS=none` 생략, IPv6 `[...]:port`), `strip_wg_quick_directives` 대소문자 무관 9키 제거.
  - [ ] **Pass 5 — 네트워크 탐지 · IP 할당 · 라우트 충돌 · 4대 소스 SSH 감지:** `src/wg_setup/network.py` ↔ `tests/unit/test_network.py` — §4.6 지연 IP 할당(`unmanaged` 호스트 비트 보존, 4096 초과 서브넷 점프 탐색, 삭제 IP 재사용, `/30`·`/126` 고갈 `Exit 4`), 라우트 충돌·NIC 정규식·공인 IP, 4대 소스 SSH 포트 탐지(`sshd_config` 재귀 `Include`/지역 `in_match_block`, `ssh.socket` `systemctl show` 확정 vs 폴백/`ListenStream=` 리셋, `ss -tlnp` `sshd`/`sshd-session` 정확 매칭, `SSH_CONNECTION`) 및 기본 `22`/감지 실패 경계.
  - [ ] **Pass 6 — 방화벽 백엔드 · SSH 최우선 안전장치 · NAT · 스냅샷 롤백:** `src/wg_setup/firewall.py` ↔ `tests/unit/test_firewall.py` — `UFW -> NFTABLES -> IPTABLES -> NONE` 우선 탐지(`LC_ALL=C`), 목표 백엔드 NAT 및 `PostDown` `2>/dev/null || true`, 비활성 비간섭·빈 SSH 차단(`Exit 4`), `/etc/*` 시스템 파일 안전 교체, 백엔드별 SSH 최우선 역순 삽입(`ufw prepend`, `nft insert rule` 전 체인, `iptables -I INPUT 1`) 및 롤백 순서(`NONE -> NFTABLES` `systemctl disable --now nftables` 선행 포함).
  - [ ] **Pass 7 — 서비스 코어 · Undo Engine · `init` 파이프라인:** `src/wg_setup/service.py` (L1–1986) ↔ `tests/unit/test_service.py` (L1–923) — `ExecutionContext` 모드 우선순위(`--dry-run` > `--output-only`, 비시스템 `--config-dir` 암묵적 `--output-only`), `UndoStack` LIFO·`SIGINT` 지연/복원·롤백 실패 시 `Exit 6` 최우선(`130`보다 우선)·스냅샷 정리 vs 보존, §5.6 `init --force` Step 0~6(`--auto-install-deps` 비롤백, Step 2 `Undo_RestoreServiceState` → Step 3 `Undo_RestoreFiles` 적재 순서, 영구 아카이브 보존, `verify_init`).
  - [ ] **Pass 8 — 서비스 피어 파이프라인 (`peer add/remove/list/show/qr`):** `src/wg_setup/service.py` (L1987–3507) ↔ `tests/unit/test_service.py` (L924–1568) — `peer add`(이중 저장, `--output --force` 복구, `<DRY_RUN_SERVER_PUBLIC_KEY>`, `wg syncconf` 임시파일 `finally` 삭제, 원타임 실패 시 전체 롤백), `peer remove`(`--yes` 필수, `unmanaged` 차단, `--output-only` `wg` 불필요), `peer list`(ASCII 표 `stdout` vs 경고 `stderr`), `peer show`(고아 파일 차단, 마스킹 vs `--reveal-secrets`), `peer qr`(`stdin` 파이프, `utf8`/`ascii` 폴백, 비시스템 `apt-get` 금지).
  - [ ] **Pass 9 — 대화형 `PromptIO` · 배너 · 대화형 `init` 흐름:** `src/wg_setup/prompts.py` (L1–1097) ↔ `tests/unit/test_prompts.py` (L1–1103) — `PromptIO` `stderr` 전용·7-bit ASCII·마스킹·`EOF` 취소, 4줄 Status Banner, `[y/d/N]` 루프 및 `confirm_non_tty_qr_output`, `run_interactive_init`(5개 질문 + 보안 프리셋, `--output-only` 방화벽/SSH/`apt-get` 생략, 라우트 충돌 재입력, `init -> first peer` 독립 트랜잭션 격리).
  - [ ] **Pass 10 — 대화형 `peer` 흐름 & 단독 관리 메뉴 UX:** `src/wg_setup/prompts.py` (L1098–2119) ↔ `tests/unit/test_prompts.py` (L1104–1518) — `run_interactive_peer_add`(정책 승계/오버라이드, `[1]/[2]/[3]` 원타임 전달, `qrencode` 미설치 시스템/비시스템 분기, `execute_peer_add` 전 비-TTY QR 확인 선완료), `remove`/`show`/`qr` 0피어·스크롤백 경고, 단독 메뉴(`1~5, 0`) 암묵적 `--output-only` 전파 및 치명적 예외(`KeyboardInterrupt`/`Exit 6`/비-TTY QR) 전파 vs 일반 오류 복귀 경계.
  - [ ] **Pass 11 — CLI 파서 · 비-TTY 가드 · 조기 검증 · 종료 코드 매핑:** `src/wg_setup/cli.py`, `src/wg_setup/__main__.py` ↔ `tests/unit/test_cli.py` — `argument_default=argparse.SUPPRESS` 부모 파서, 상호 배타 그룹, §5.3 비-TTY `stdin` 가드 및 읽기 전용 예외, 조기 검증 우선순위(`Exit 2` vs `4` vs `3`), `UNSET` 옵션/오버라이드 1:1 매핑, `main()` 전 예외 시크릿 마스킹·7-bit ASCII·종료 코드 완결성.
  - [ ] **Pass 12 — 정적 불변식 스캔 · E2E · Cross-Module 계약 · 테스트 격리 · `SPEC.md` 전수 추적:** `tests/conftest.py`, `tests/integration/test_{init_and_peers,modes_and_security}_e2e.py`, `SPEC.md` + Pass 1~11 산출물 — 정적 패턴 스캔(`shell=True`, `shutil.copy`, `sudo`, `SystemPaths` 우회 경로, 비-7-bit ASCII, 비보안 파일 쓰기), 비공개(`_`) API 결합 및 중복 I/O·마스킹 구현 간 편차, 로컬 `MockRunner` 신뢰성·호스트 미변경 불변식, `SPEC.md` §4~§5 전수 추적 매트릭스 및 Finding 집계·중복 병합·False Positive 필터링.
  - [ ] **Fix & Verify — 상향식 결함 수정 · 회귀 테스트 · Targeted Re-Audit:** 집계된 결함을 심각도(`P0` CRITICAL → `P1` HIGH → `P2` MEDIUM 전수, `P3` LOW 선택) 및 의존성 하향→상향 순서(`Tier 1~3` → `Tier 4` → `Tier 5` → `Tier 6`)로 수정하고 실패 재현 회귀 테스트 추가 후 수정 모듈·직결 상위 Pass 대상 Targeted Re-Audit 수행.
- **심각도 분류 및 산출물 규약:**
  - **심각도:** `P0`(보안/호스트 안전 경계 침해·평문 키 유출·`0600`/`0700` 위반·SSH 미보호·롤백 불가), `P1`(핵심 버그·`SPEC.md` 규약/`ExitCode`/`--dry-run`/LIFO/비-TTY 가드 위반), `P2`(엣지 케이스 누락·중복 구현 편차·7-bit ASCII/스트림 혼선·Mock 과신), `P3`(유지보수성·경미한 일관성).
  - **Pass 리포트 규격:** `Verdict` (`PASS` | `PASS WITH NOTES` | `FAIL`), `Verified Matrix` (`[OK]`/`[GAP]`/`[BUG]`), `Findings` (`[ID, Severity, File:Line, SPEC Ref, Evidence, Suggested Fix & Test]`), `Handoff Notes`.
- **완료 기준:**
  - Pass 1~12 전수 감사 리포트 및 종합 추적 매트릭스 완료.
  - `P0`·`P1`·`P2` 결함 0건(수정 완료 및 각 결함별 실패 재현 회귀 테스트 추가) 및 수정 범위 Targeted Re-Audit 승인.
  - 전체 `pytest` 스위트(기존 184건 + Audit 신규 회귀 테스트, `python3 -m wg_setup` 포함) 100% 통과 및 호스트 미변경 확인.
  - 필요 시 `AGENTS.md` `[프로젝트 현황]` 갱신 제안 검토.

## 3. 완료된 마일스톤

### M11: CLI 파서 · 패키지 엔트리포인트 · 스트림/TTY 가드 · E2E 통합 테스트 *(완료)*
- [x] `src/wg_setup/__main__.py`(`python3 -m wg_setup` 엔트리포인트) 및 `src/wg_setup/cli.py`(`argument_default=argparse.SUPPRESS` 공통 부모 파서, 상호 배타 그룹, 조기 CLI 입력 검증, 비-TTY `stdin`/`stdout` QR 가드, `ExitCode` `0/1/2/3/4/5/6/130` 완결 매핑, 순수 7-bit ASCII 및 시크릿 마스킹) 구현 및 `reviewer` 최종 승인
- [x] `tests/conftest.py`, `tests/unit/test_cli.py`(12건), `tests/integration/test_init_and_peers_e2e.py`(4건), `tests/integration/test_modes_and_security_e2e.py`(5건) 작성 및 전체 테스트 스위트(단위 175건 + 통합 9건 = 총 184건, `python3 -m wg_setup` 실행 포함) 100% 통과 (`MockRunner` + `TemporaryDirectory` 격리, `0700`/`0600` 권한 및 평문 키 미유출, 호스트 미변경 검증 완료)

### M10: 대화형 프롬프트 · 단독 메뉴 UX *(완료)*
- [x] `PromptIO`(주입형 `stdin`/`stdout`/`stderr`, TTY 판별, `stderr` 전용 순수 7-bit ASCII 출력 및 시크릿 마스킹), 4줄 7-bit ASCII Status Banner 및 단독 메뉴(`1~5, 0`, 비시스템 `--config-dir` 암묵적 `--output-only` 전파), `init` 5개 질문 + 보안 프리셋 접기/전개(`--output-only` 방화벽/SSH 생략), `peer add/remove/show/qr` 프롬프트 및 `qrencode` 미설치 시스템 전용/대안 분기, `[y/d/N]` 루프(`d` 키 마스킹 상세 미리보기), `stdout` 비-TTY QR 재확인 및 평문 시크릿 확인 (`src/wg_setup/prompts.py`) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_prompts.py` 19건 단위 테스트 작성 및 통과 (`MockRunner` + `TemporaryDirectory` + 주입형 `PromptIO` 격리, 호스트 미변경)

### M9: 6단계 실행 파이프라인 & Undo Stack 롤백 엔진 *(완료)*
- [x] `ExecutionContext`(비시스템 `--config-dir` 암묵적 `--output-only` 판정·안내, `--dry-run` 최우선), `UndoStack` LIFO 롤백 및 `SIGINT` 지연/복원(`Exit 5`/`6`/`130`, 7-bit ASCII 체크포인트 리포트), `init --force` Step 0~6(`Undo_RestoreServiceState` 후 `Undo_RestoreFiles` 적재, 아카이브 `backups/<iface>-<ts>/` 영구 보존), `--auto-install-deps`(`Execute` 초입·비롤백), `init -> first peer` 독립 트랜잭션, `peer add/remove/list/show/qr` 및 `qrencode` `stdin` 파이프 (`src/wg_setup/service.py`, `src/wg_setup/system.py` `DryRunCommandRunner` `wg pubkey` 위임 보강) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_service.py` 22건 단위 테스트 작성 및 통과 (`MockRunner` + `TemporaryDirectory` 격리, 호스트 미변경)

### M8: 방화벽 백엔드 & SSH 최우선 안전장치 + NAT *(완료)*
- [x] `ufw`/`nftables`/`iptables`(+`ip6tables`) 백엔드 탐지, 목표 방화벽 기준 NAT(`PostDown` `2>/dev/null || true`), 다중 SSH IPv4/IPv6 최우선 삽입(`ufw prepend`, `nft insert rule`, `iptables -I INPUT 1`), 스냅샷 기반 원자적 롤백(`NONE -> NFTABLES` 선행 `disable --now` 순서 포함) (`src/wg_setup/firewall.py`, `src/wg_setup/system.py` readonly 가드 보강) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_firewall.py` 20건 단위 테스트 작성 및 통과 (`MockRunner` + `TemporaryDirectory` 격리, 호스트 미변경)

### M7: 네트워크 감지 · IP 할당 · 다중 SSH 포트 탐색 *(완료)*
- [x] 서버/피어 IP 할당(지연 이터레이터, `unmanaged` 회피, `/30`·`/126` 고갈), 호스트 라우트 충돌 검사, 외부 NIC 정규식 검증·공인 IP 탐지, 4대 소스 다중 SSH 포트 탐지(Ubuntu 24.04 `ssh.socket` 포함) (`src/wg_setup/network.py`, `src/wg_setup/system.py` readonly prefix 보강) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_network.py` 15건 단위 테스트 작성 및 통과 (`MockRunner` + `TemporaryDirectory` 격리, 호스트 미변경)

### M6: `wg0.conf` SSOT 파서 · 렌더러 · 클라이언트 설정/스트립 생성 *(완료)*
- [x] 라인 기반 `wg0.conf` SSOT 파서/렌더러(`# WG_SETUP_*` 10개 헤더, 마커 검증, `unmanaged` 무손실 보존), 클라이언트 `.conf` 렌더러(`DNS=none` 생략, IPv6 `[...]:port`), `resolve_peer_allowed_ips`, `wg syncconf` 대소문자 무관 9키 직접 스트립 (`src/wg_setup/config.py`) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_config.py` 14건 단위 테스트 작성 및 통과 (`TemporaryDirectory` 격리, 호스트 미변경)

### M5: 암호화 키 생성 · 원자적 `0700`/`0600` 파일 I/O · 마스킹 *(완료)*
- [x] 키 생성/검증(`is_valid_wg_key`, `generate_private_key`, `derive_public_key`, `generate_preshared_key`), `0700`/`0600` 원자적 I/O(`O_NOFOLLOW | O_NONBLOCK`, `fchmod`, 임시파일/스냅샷/아카이브, `redact_config_text`) (`src/wg_setup/crypto.py`) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_crypto.py` 22건 단위 테스트 작성 및 통과 (`TemporaryDirectory` + `MockRunner` 격리, 호스트 미변경)

### M4: 시스템 명령 추상화 & OS/런타임 어댑터 계층 *(완료)*
- [x] `SystemPaths`, `CommandRunner` Protocol / `SubprocessCommandRunner` / `DryRunCommandRunner`, `SystemAdapter` (`src/wg_setup/system.py`) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_system.py` 25건 단위 테스트 작성 및 통과 (`MockRunner` + `TemporaryDirectory` 격리, 호스트 미변경)

### M3: 도메인 모델 · 보안 입력 검증 *(완료)*
- [x] `ExitCode`, 예외 계층(`WgEnvironmentError` 포함), 도메인 모델, 보안 입력 검증기 14종 (`src/wg_setup/__init__.py`, `src/wg_setup/models.py`) 구현 및 `reviewer` 최종 승인
- [x] `tests/unit/test_models.py` 26건 단위 테스트 작성 및 통과

### M2: 프로그램 동작 단계 및 인터랙티브 흐름 설계 *(완료)*
- [x] CLI 진입 방식(단독 실행 메뉴 vs 서브커맨드) 및 명령어별 전체 실행 단계 정의
- [x] 대화형(`init`, `peer add/remove/list/show/qr`) 프롬프트 순서, 기본값/입력 밀도, 최종 Plan 확인 및 `init` 직후 첫 피어 생성 흐름 확정
- [x] 비대화형(`--non-interactive`)·`--dry-run`·`--output-only` 동작 시 단계별 출력 형식과 종료 코드 규약 정의
- [x] 주요 예외·실패 상황(기존 설정 존재, SSH 포트 미감지, 방화벽 비활성, 부분 실패 롤백)의 단계별 분기 및 사용자 안내 메시지 흐름 확정
- **완료 기준:** 기능 구현 착수 전, 프로그램의 모든 사용자 시나리오·실행 단계·예외 전이 흐름이 확정됨 *(완료)*

### M1: 프로젝트 구조 및 초기 스펙 결정 *(완료)*
- [x] **프로젝트 구현에 사용할 기술 스택 결정:** Python 3.10+ (런타임은 외부 PyPI 의존성 없는 표준 라이브러리 중심 `argparse`/`ipaddress`/`subprocess`/`pathlib`, QR 출력은 시스템 `qrencode` 연동)
- [x] **프로젝트 구현에 필요한 디렉토리 구조 결정:** `src/wg_setup/` 패키지 + `tests/{unit,integration}/` + `pyproject.toml` (PEP 621 메타데이터 및 `wg-setup` CLI 엔트리포인트, `python3 -m wg_setup` 실행 겸용)
- [x] **구현한 코드를 테스트할 전략 설계 및 테스트 도구 결정:** `pytest` 기반 2계층 테스트 — ① `CommandRunner`·파일시스템 어댑터 모킹 단위 테스트(`tests/unit`), ② `--config-dir` 임시 경로(`tmp_path`) + Mock Runner 기반 E2E CLI·파일 권한(`0600`/`0700`)·설정 생성 통합 테스트(`tests/integration`). 에이전트 및 테스트 실행 시 실제 호스트 `/etc/wireguard`, 방화벽, `sysctl`, `systemd` 변경 및 `sudo` 호출 절대 금지.
- [x] **초기 타겟 운영체제 결정:** Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12 (추후 RHEL 계열 등 확장을 위해 OS/방화벽 백엔드 추상화 유지)

## 4. 확정 아키텍처 및 기반 설계 스펙 (M1/M2 승격 및 M3 착수 전 확정 보강)

### 4.1 디렉토리 구조
```text
wireguard_script/
├── AGENTS.md
├── SPEC.md
├── pyproject.toml              # requires-python >= 3.10, dev 의존성(pytest), console_script(wg-setup)
├── src/
│   └── wg_setup/
│       ├── __init__.py
│       ├── __main__.py         # python3 -m wg_setup 실행 엔트리포인트 (cli:main 호출)
│       ├── cli.py              # argparse 부모 파서 기반 서브커맨드 파싱, 비-TTY 가드, 종료 코드 처리
│       ├── prompts.py          # 영어/7-bit ASCII 대화형 프롬프트 및 단독 메뉴 (--non-interactive 시 미사용)
│       ├── models.py           # ServerConfig, PeerConfig, ExecutionPlan, UndoAction, 입력 검증기
│       ├── config.py           # wg0.conf / 클라이언트 .conf 파싱·렌더링·SSOT 헤더·마커·strip
│       ├── crypto.py           # 키 생성 추상화, 0600/0700 원자적 쓰기, O_NOFOLLOW/O_NONBLOCK, 키 마스킹
│       ├── network.py          # CIDR/IP 할당·충돌 검사, 공인 IP·NIC·4대 소스 다중 SSH 포트 감지
│       ├── firewall.py         # ufw/nftables/iptables 백엔드, 최우선 다중 SSH+IPv6 허용, NAT, 스냅샷 롤백
│       ├── system.py           # SystemPaths, CommandRunner(실행 vs DryRun/Mock), OS/커널/패키지/sysctl/systemd
│       └── service.py          # 6단계 파이프라인, Undo Stack 롤백, SIGINT 지연/복구, init --force 오케스트레이션
└── tests/
    ├── conftest.py
    ├── unit/
    └── integration/
```

### 4.2 아키텍처 및 호스트 안전 경계
- **운영 적용 + 격리 모델(안 A):** 실제 배포 대상 서버에서는 사용자가 `root`/`sudo` 권한으로 서버 구축 및 피어 반영을 수행하되, 모든 시스템 명령(`wg`, `wg-quick`, `qrencode`, `ufw`, `nft`, `iptables`, `ip6tables`, `sysctl`, `systemctl`, `apt-get`, `ss`, `ip`)·공인 IP 조회·모든 시스템 파일/디바이스 경로(`/etc/wireguard`, `/etc/sysctl.d/99-wg-setup.conf`, `/etc/ssh/sshd_config*`, `/etc/systemd/system/ssh.socket*`, `/etc/nftables.conf`, `/etc/ufw/*`, `/etc/default/ufw`, `/dev/net/tun`, `/proc/sys/...`)는 `SystemAdapter`/`SystemPaths`, `CommandRunner` 및 `--config-dir`로 추상화한다.
- **권한·격리 및 비시스템 `--config-dir` 암묵적 `--output-only` 경계:**
  - `--dry-run`, `--output-only`, 또는 비시스템 경로 `--config-dir` 실행 시 `root` 권한을 요구하지 않으며 호스트 시스템 설정을 변경하지 않는다.
  - `--config-dir`의 정규화 경로(`Path(os.path.abspath(config_dir))` 및 `Path(config_dir).resolve(strict=False)`)가 기본 시스템 경로(`/etc/wireguard`, 테스트에서는 `SystemPaths.default_config_dir`)와 다르면 상태 변경 명령(`init`, `peer add`, `peer remove`) 및 **단독 `wg-setup` 대화형 메뉴에서 호출되는 모든 상태 변경 흐름(연계 첫 피어 포함)**에 **암묵적 `--output-only`**를 적용·전파한다.
  - 암묵적/명시적 `--output-only` 모드(및 비시스템 `--config-dir` 환경의 `peer qr`·단독 메뉴 `4 -> [1]`)에서는 `root` 검사, OS/커널/TUN 검사, `sysctl`, 방화벽, SSH 포트 차단, `systemd`, `wg syncconf`, 라이브 `ip route` 검사를 생략하며, `init`, `peer add`, `peer qr`(대화형·`--auto-install-deps`·단독 메뉴 `4 -> [1]` 포함) 전반에서 호스트 `apt-get` 호출 및 설치 프롬프트를 모두 금지한다. (`wg` 및 QR 시 `qrencode`가 이미 설치되어 있으면 정상 진행하고, 미설치로 의존성이 부족한 경우에만 Exit `3`으로 종료한다.)
  - 비시스템 `--config-dir`로 암묵적 `--output-only`에 진입할 때(`not --dry-run` 및 명시적 `--output-only` 미지정) `stderr`에 `[INFO] Non-system --config-dir '<path>' specified; enabling --output-only mode (host sysctl, firewall, systemd, and interface sync skipped).`를 출력한다.
- **우선순위 및 격리 불변식:**
  - **`--dry-run`은 명시적·암묵적 `--output-only`보다 항상 최우선**하며 파일 미생성뿐 아니라 `wg`/`qrencode` 미설치에 의한 Exit `3` 검사도 건너뛴다.
  - 개발·테스트 중 에이전트와 `pytest` 스위트는 실제 `sudo`나 호스트 시스템 변경 명령·외부 네트워크 호출을 절대 실행하지 않는다.

### 4.3 CLI 파서 구조 및 식별자·입력 보안 규약
- **`argparse` 부모 파서 공유:** 전역 공통 플래그(`--non-interactive`, `--dry-run`, `--output-only`, `--config-dir`, `--interface`)는 `argument_default=argparse.SUPPRESS`를 적용한 부모 파서로 루트 파서와 모든 서브커맨드 파서에 공통 부착한다. 따라서 `wg-setup --dry-run init`과 `wg-setup init --dry-run`이 동일하게 동작한다.
- **안전한 인터페이스명 검증:** `--interface` (기본값 `wg0`)는 `.`, `..`, 선행 `-`, `/`, `=`를 원천 차단하는 **`^[a-zA-Z0-9][a-zA-Z0-9_+.-]{0,14}$`** 정규식을 강제한다.
- **INI / 명령어 인젝션 및 공백 차단:** `--endpoint`, `--dns`, `--allowed-ips`, `--subnet`, `--ipv6-subnet`, `--ssh-port`, 피어 `<name>`, `--interface`, 감지된 외부 NIC명 등 설정에 기록되는 모든 값은 공백(`' '`), 탭(`'\t'`), 개행(`\r`, `\n`), 널바이트(`\x00`), ASCII 제어문자(`<0x20`, `0x7f`), INI 메타문자(`#`, `;`, `[`, `]`, `=`)를 거부한다. 감지된 외부 NIC명은 `^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`로 추가 검증한다.
- **세부 플래그 엄격 검증 (오류 시 Exit `2`):**
  - `--ssh-port`: 반복 지정(`action="append"`)과 CSV(`,`)를 모두 허용. 각 토큰은 INI/제어문자 차단 + 비어있지 않음 + **`re.fullmatch(r"[0-9]+", token)`**(끝 개행 및 비ASCII 숫자 차단) + `1 <= port <= 65535` 검증.
  - `--allowed-ips`: 빈 문자열(`""`), 선행/트레일링/연속 콤마로 인한 빈 토큰(`"192.168.1.0/24,"` 등), 호스트 비트가 설정된 비엄격 CIDR(`ipaddress.ip_network(tok, strict=True)` 실패)을 모두 Exit `2`로 거부. 유효 터널 모드가 `full`일 때 `--allowed-ips` 동시 지정 역시 Exit `2`로 거부.
  - `--dns`: 빈 문자열 및 빈 토큰 거부. 대소문자 무관 `"none"`은 단독 토큰일 때만 `'none'`으로 정규화 허용(`"1.1.1.1,none"` 등 IP와 `none` 혼용은 Exit `2`). IPv6 Zone ID(`'%' in tok`, 예: `fe80::1%eth0`)는 즉시 Exit `2`로 거부하며, 그 외 각 토큰은 `ipaddress.ip_address(tok)`로 검증.
  - `--output`: 원시 문자열 경로 끝이 `/`로 끝나면(예: `/tmp/out/`) 존재 여부와 무관하게 즉시 Exit `2`로 거부.
- **IPv6 Endpoint 렌더링 규칙:** `--endpoint`에 순수 IPv6 리터럴(예: `2001:db8::1`)이 입력되면 유효한 `IPv6Address`로 검증한 뒤, 클라이언트 `.conf`의 `Endpoint` 렌더링 시 자동으로 대괄호로 감싸 `[2001:db8::1]:<port>` 형식으로 출력한다.

### 4.4 상태 관리(SSOT) 및 무중단 반영
- **단일 진실 공급원(SSOT):** `<config_dir>/<iface>.conf`를 유일한 상태 저장소로 사용한다.
  - **서버 개인키 및 `ListenPort` 단일 보관:** 별도 `server.key` / `<iface>.key` 파일을 생성하지 않으며, 서버 `PrivateKey`는 `<iface>.conf` `[Interface]` 섹션 내부에만 보관한다. `peer add` 시 `[Interface] PrivateKey`로부터 `wg pubkey`(`stdin`, `redact_input=True`)로 서버 공개키를 도출하고, 클라이언트 `Endpoint` 포트는 `[Interface] ListenPort`(`1..65535`)에서 읽는다. (`PrivateKey` 또는 `ListenPort` 누락/손상 시 Exit `4`, 예외 메시지에는 파일 경로·필드명만 표기하고 원본 키 문자열은 절대 포함하지 않는다.)
  - 상단 헤더 주석에 도구 기본 정책 메타데이터를 기록하여 이후 `peer add`가 초기 설정값을 자동 승계한다:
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
  - 도구로 생성한 피어는 `# BEGIN_PEER <name>` ~ `# END_PEER <name>` 블록으로 감싸 관리하며, `unmanaged` 피어 블록과 `[Interface]`의 사용자 커스텀 지시어는 손실 없이 보존한다(손상·불일치 마커 탐지 시 즉시 에러 중단).
- **`peer add` 터널링·`AllowedIPs`·`DNS` 승계 및 오버라이드 규칙:**
  - 유효 모드: `effective_mode = cli_tunnel_mode if cli_tunnel_mode is not None else ssot_tunnel_mode`.
  - `effective_mode == full`: `--allowed-ips` 미지정 시 `0.0.0.0/0`(IPv6 활성 시 `0.0.0.0/0, ::/0`) 생성(`--allowed-ips` 동시 지정 시 Exit `2`).
  - `effective_mode == split`:
    - `--allowed-ips` 지정 시: 서버 추가 CIDR은 대체하고 `[서버 IPv4 VPN 서브넷] + ([서버 IPv6 VPN 서브넷] if IPv6 enabled) + [피어 지정 CIDR 목록]` 순으로 중복 제거 병합.
    - `--allowed-ips` 미지정 시: `--tunnel-mode`가 생략되었거나 SSOT `# WG_SETUP_TUNNEL_MODE`와 동일(`split`)하면 SSOT `# WG_SETUP_ALLOWED_IPS` 전체를 승계하고, `full -> split` 오버라이드인 경우 새 모드 기본값(`[서버 IPv4 VPN 서브넷]` + IPv6 활성 시 `[서버 IPv6 VPN 서브넷]`)으로 재계산.
  - `DNS=none`인 경우 클라이언트 `.conf` 렌더링 시 **`DNS =` 라인 자체를 생략**한다.
- **무중단 동기화 (`wg syncconf` 직접 스트립):**
  - `<iface>`가 활성 상태일 때 피어 추가·삭제는 `wg syncconf`로 반영한다. `<iface>`가 비활성(down) 상태면 `<iface>.conf`만 갱신하고 `wg syncconf`는 건너뛰며 `stderr`에 미반영 경고를 출력한다.
  - `wg syncconf`는 외부 셸/프로세스 치환 없이 Python `strip_wg_quick_directives()`가 주석(`#`, `;`), 빈 줄 및 `[Interface]`의 `wg-quick` 전용 9개 키(`address`, `dns`, `mtu`, `table`, `preup`, `postup`, `predown`, `postdown`, `saveconfig` — **대소문자 무관**)를 제거해 `<config_dir>`(`0700`) 내 비-`.conf` 난수 임시파일(`.<iface>.syncconf.<hex>.tmp`, `O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`)에 기록한 뒤 `wg syncconf <iface> <tmp_path>`를 호출하고 `finally`에서 즉시 `unlink`한다.

### 4.5 보안·개인키 관리·심볼릭 링크/임시파일 규약
- **원자적 `0700`/`0600` 생성:**
  - `<config_dir>`, `<config_dir>/clients/`, `<config_dir>/backups/`, 임시/백업 디렉토리는 `0700`을 강제한다(심볼릭 링크 거부, `shutil.copy` 사용 금지).
  - 서버 설정(`<iface>.conf`, 서버 `PrivateKey` 포함), 클라이언트 `.conf`, `wg syncconf` 스트립 임시파일, 백업/롤백 스냅샷은 모두 `0700` 디렉토리 내 `os.open(..., os.O_WRONLY | os.O_CREAT | ..., 0o600)` 및 `os.O_NOFOLLOW`로 원자적 생성한다.
- **임시파일·스냅샷 `finally` 즉시 파기:**
  - `wg syncconf`용 스트립 임시파일은 성패와 무관하게 `finally`에서 즉시 `unlink`한다.
  - 작업 중 롤백용으로 생성한 직전 일시 트랜잭션 스냅샷은 작업 성공 또는 완전 롤백 시 `finally`에서 즉시 삭제한다. (단, `init --force`/재초기화 시 명시적으로 보존하는 아카이브 백업 `backups/<iface>-<timestamp>/`은 `0700`/`0600` 권한으로 성패와 무관하게 항상 보존 후 경로를 안내한다.)
- **`--output <path>` 안전 쓰기 및 동시 저장 정책:**
  - 원시 경로가 `/`로 끝나면 즉시 거부(Exit `2`).
  - `Preflight`에서 대상 경로가 이미 존재할 때(`FileNotFoundError`는 신규 생성 허용) `os.lstat(path)`가 `stat.S_ISREG`가 아니면(심볼릭 링크, 디렉토리, **FIFO, 소켓, 문자/블록 장치**) 즉시 거부(Exit `2`).
  - 부모 디렉토리가 존재하지 않거나 디렉토리가 아니면 거부(Exit `4`, 자동 `mkdir -p` 금지).
  - 대상 경로가 정규화된 `<config_dir>` 내부(예: `<iface>.conf`, `clients/*`, `backups/*`) 또는 동일 경로를 침범하면 거부(Exit `4`).
  - 기존 정규 파일이 존재할 때 `--force`가 없으면 거부(Exit `4`).
  - 쓰기 시 `os.O_NOFOLLOW | os.O_NONBLOCK`를 병용(`force=False` 시 `O_CREAT | O_EXCL`, `force=True` 시 초기 `O_TRUNC` 미사용 `O_CREAT`; `ELOOP`/`EISDIR`/`ENXIO` 시 Exit `2`)하고, 직후 `os.fstat(fd)`로 `S_ISREG`를 재검증(미달 시 close + Exit `2`)한 뒤 **데이터 쓰기·절단 전에 `os.fchmod(fd, 0o600)`를 강제**하고 `os.ftruncate(fd, 0)` → 기록 → `os.fsync(fd)` 순으로 완료한다.
  - `--no-store-client-key` 없이 `--output <path>`를 지정한 경우, `<config_dir>/clients/<name>.conf`(`0600`)와 `<path>`(`0600`) **양쪽 모두**에 저장한다(`--no-store-client-key` 병행 시 `<path>`에만 저장).
- **`qrencode` 파이프 전달 및 인코딩 적응:**
  - 설정 문자열은 CLI 인자로 절대 넘기지 않고 **`stdin` 파이프**로만 `qrencode`에 전달한다.
  - `sys.stdout.encoding`이 UTF-8이고 `TERM != "dumb"`이면 `-t ansiutf8`, 그 외(`LC_ALL=C`, `TERM=dumb` 등)이면 `-t ASCII`로 자동 폴백한다(`--qr-format auto|utf8|ascii` 지원).
- **로그·미리보기·예외 마스킹:**
  - 애플리케이션 로그, 오류/예외 메시지(`PrivateKey` 파싱 오류 및 `CommandRunner` `redact_input=True` 실패 로그 포함), Plan 요약, `[d]` 상세 미리보기, `--dry-run` 출력 전체에서 `PrivateKey`와 `PresharedKey`를 `***REDACTED***` 또는 `<DRY_RUN_KEY>`로 마스킹하며, `peer add --dry-run`에서 `wg` 부재 시 서버 공개키는 `<DRY_RUN_SERVER_PUBLIC_KEY>`로 표기한다.
- **클라이언트 키 보관 정책:**
  - 기본은 `<config_dir>/clients/<name>.conf` (`0600`) 보관. `--no-store-client-key` 지정 시 서버 디스크에 저장하지 않으며 추후 `peer qr` 또는 `peer show --reveal-secrets` 요청 시 미보관 오류(Exit `4`)를 반환한다.

### 4.6 네트워크·터널링·방화벽·SSH 안전장치
- **선택형 터널링:** `init`에서 `Full Tunnel`(`0.0.0.0/0`[, `::/0`]) 또는 `Split Tunnel`(VPN 서브넷 + 선택적 추가 CIDR)을 선택하며 `peer add`에서 피어별 오버라이드를 지원한다.
- **IPv4 / IPv6 / 서브넷 크기 및 IP 할당:**
  - IPv4 기본 `10.8.0.0/24`, 최소 **`/30`**(사용 가능 호스트 2개 이상)만 허용.
  - IPv6 선택 지원(`--enable-ipv6`, 기본 `fd42:42:42::/64`), 유효 접두사 **`/64`~`/126`**(호스트 2개 이상)만 허용.
  - 서버는 첫 사용 가능 호스트(`.1` / `::1`)를 점유하며, 피어는 관리 피어와 `unmanaged` 피어의 `AllowedIPs` 사용 주소를 모두 제외한 최소 미사용 IP부터 할당한다(고갈 시 Exit `4`).
  - DNS 기본값: Full Tunnel은 `1.1.1.1`, Split Tunnel은 `none`(명시 시에만 설정).
  - PSK 기본 생성(`--no-psk` 해제 가능), 기본 `PersistentKeepalive = 25`.
- **4대 소스 다중 SSH 포트 감지 및 기본 `22`/실패 판정 경계:**
  1. **`sshd_config` + `Include` 재귀:** 인라인 `#` 주석(따옴표 밖) 제거, 키워드 대소문자 무시. 한 줄 다중 패턴 `Include`의 상대 경로는 `sshd_config.parent`(`/etc/ssh`) 기준으로 해석·사전순 정렬(순환 방지 `visited`/깊이 16, `sshd_config.d/*.conf` 보완). 각 파일마다 파일 단위 지역 `in_match_block`을 적용해 피호출 파일 내 `Match`가 호출자 파일 후속 줄에 영향을 주지 않는다. 글로벌 `Port`와 `ListenAddress` 포트(`[...]:port`, `ip:port`; bare IPv6 무시) 수집.
  2. **`systemd` `ssh.socket` (Ubuntu 24.04 대응):** `LC_ALL=C systemctl show ssh.socket -p ActiveState -p UnitFileState -p Listen` 실행 성공 시 `ActiveState=active` 또는 `UnitFileState in {enabled, enabled-runtime, static, indirect, generated, transient}`일 때만 활성으로 판단하며, `ActiveState=inactive` & `UnitFileState in {disabled, masked, masked-runtime}`이면 잔존 drop-in과 무관하게 비활성 확정(조회 실패 시에만 디스크 drop-in/`sockets.target.wants` 폴백). `Listen=` 줄은 후행 ` (...)` 접미어를 먼저 제거하고 `/...`·`@...` 유닉스/추상 소켓을 무시해 포트 추출. 유닛 파일은 `paths.ssh_socket_units`(`etc`→`usr/lib`→`lib`) 중 **첫 존재하는 1개만** 읽은 뒤 `ssh.socket.d/*.conf` 사전순 병합(`ListenStream=` 빈값 리셋 규칙 준수).
  3. **`LC_ALL=C ss -tlnp`:** `LISTEN` 행 중 `"sshd"` 또는 `"sshd-session"`(OpenSSH 9.8+) 소켓 로컬 주소에서 `addr.rsplit(":", 1)[-1]`로 IPv4/IPv6/`[fe80::1%eth0]:22` 포트 추출.
  4. **`SSH_CONNECTION`:** 4번째 토큰(`1..65535`) 추출.
  - **기본 `22` vs 감지 실패 경계:** `ssh.socket`이 유효 포트를 제공하면 `22`를 임의 추가하지 않으며, 그 외 `sshd_config_readable == True`이고 `config_ports`가 비어 있을 때만 기본 `22`를 추가한다. 4대 소스 합집합(`detected_ports`)이 빈 리스트일 때만 "감지 실패"로 판정한다. `--ssh-port`가 주어지면 `sorted(set(detected_ports) | set(cli_ssh_ports))`를 보호 대상으로 사용한다.
- **방화벽 백엔드(`ufw`/`nftables`/`iptables`) 최우선 SSH + NAT + 스냅샷 롤백:**
  - **백엔드 탐지 우선순위:** `ufw status` active(`UFW`) → `nft` 활성/규칙 존재(`NFTABLES`) → `iptables`/`ip6tables` 비기본 정책/규칙 존재(`IPTABLES`) → 비활성(`NONE`). 비활성 시 비간섭 원칙을 따르며 `--enable-firewall`/대화형 선택 시에만 활성화한다(`ufw` 우선 → `nft` → `iptables`).
  - **NAT(`PostUp`/`PostDown`):** 활성화 후 **목표 방화벽 백엔드**가 `NFTABLES`이거나 `iptables`(`ip6tables`) 부재 + `nft` 존재 시 전용 테이블 `inet wg_setup_<iface>` `nft` NAT 템플릿을, 그 외 `iptables` 존재 시 `iptables`(+`ip6tables`, 비-`UFW` 시 `FORWARD` 포함) NAT 템플릿을 생성한다. **모든 `PostDown` 명령 끝에는 `2>/dev/null || true`를 포함**한다.
  - **백엔드별 최우선 SSH + 영속성 + 롤백:**
    - `UFW`(`ufw >= 0.36`, `LC_ALL=C`): `user.rules`/`user6.rules`/`/etc/default/ufw` `0600` 스냅샷 저장 후 커널 IPv6 가용 시에만 `IPV6=yes` 적용(활성 UFW 수정 시 `ufw reload`). 정렬된 SSH 포트를 **내림차순으로 `ufw prepend allow <port>/tcp comment wg-setup-ssh`** 호출해 0규칙·비대칭 `v4/v6`·비활성 상태 모두 최상단 `1..K` 정렬 배치 → WG UDP `ufw allow` → `ufw route allow in on <iface> out on <ext_nic>` → 비활성 시 마지막에 `ufw --force enable`. 롤백은 스냅샷 직접 복원 + `ufw reload`/`disable`(기존 SSH 규칙 오삭제 방지).
    - `NFTABLES`: `NONE -> NFTABLES`는 `/etc/nftables.conf` 존재 여부·스냅샷 기록 후 `flush ruleset` + `table inet wg_setup_filter`(`policy drop`, `lo`/`established,related`/`icmp`/`ipv6-icmp`/최상단 SSH `tcp dport`/WG UDP/`forward` `established,related` + `<iface> -> <ext_nic>`)를 `nft -c -f` 검증 후 `/etc/nftables.conf` 저장 및 `systemctl enable --now nftables`. 활성 `NFTABLES`는 `nft -j list ruleset`의 **모든 `hook input`·`hook forward` 체인(`inet`, `ip`, `ip6`)** 최상단에 역순 `nft insert rule` 삽입 후 `nftables.service` enabled 시 `/etc/nftables.conf` 검증 갱신(비활성 시 `stderr` `[WARN]`). **롤백 순서:** 기존 런타임 테이블 보호를 위해 **`systemctl disable --now nftables`를 먼저 호출**한 뒤 `/etc/nftables.conf` 복원(원래 미존재 시 `unlink`) 및 `flush ruleset` + 런타임 스냅샷 `nft -f` 복구.
    - `IPTABLES` (`iptables` + `ip6tables`): `iptables-save`/`ip6tables-save` 스냅샷 저장. `NONE -> IPTABLES`는 `lo`/`RELATED,ESTABLISHED`/`icmp`(`ipv6-icmp`) 후 `-I INPUT 1` 역순 삽입(WG UDP 먼저, SSH 내림차순), `FORWARD` `-I FORWARD 1` 역순 삽입 후 `DROP` 정책 및 `netfilter-persistent save` 시도. 활성 시 인덱스 초과를 막기 위해 항상 **`-I INPUT 1`** 역순 삽입. 롤백은 `iptables-restore`/`ip6tables-restore`.
  - `net.ipv4.ip_forward=1`(IPv6 사용 시 `net.ipv6.conf.all.forwarding=1`)을 `paths.sysctl_conf_path`(`/etc/sysctl.d/99-wg-setup.conf`)에 적용한다.

---

## 5. 확정 프로그램 동작 단계 및 인터랙티브 흐름 (M2 상세 스펙 + M3 보강)

### 5.1 CLI UI 언어·인코딩 및 스트림 분리 원칙
- **기본 언어 및 문자셋:** 모든 CLI 도움말, 배너, 표, 프롬프트, 안내, 경고, 오류, 롤백 리포트는 **영어(English)** 및 **순수 7-bit ASCII**(`+---+`, `[OK]`, `[INFO]`, `[WARN]`, `[ERR]`, `[DRY-RUN]`, `->`)만 사용한다(`LC_ALL=C`, `TERM=dumb` 환경 완벽 호환).
- **스트림 엄격 분리:**
  - **`stdout`:** 기계·파이프 소비 또는 1차 요청 데이터 전용(`--dry-run` 계획/미리보기, `peer list` 표, `peer show` 설정 본문, `peer qr` QR 코드 본문만).
  - **`stderr`:** 모든 대화형 UI(배너, 메뉴, 프롬프트, `[d]` 상세 미리보기), 진단 로그, `apt-get` 출력 리다이렉트, 저장 경로 안내, `[WARN]`, `[ERR]`, 롤백 체크포인트 리포트.

### 5.2 전체 CLI 서브커맨드 및 플래그 매트릭스

| 명령 | 지원 플래그 | 비고 |
| :--- | :--- | :--- |
| **(공통 부모 파서)** | `--non-interactive`, `--dry-run`, `--output-only`, `--config-dir <path>`, `--interface <name>` | 서브커맨드 앞/뒤 모두 허용; 비시스템 `--config-dir` 시 암묵적 `--output-only` |
| `wg-setup` (단독) | `--dry-run`, `--output-only`, `--config-dir`, `--interface` | 대화형 전용(`--non-interactive` 시 Exit `2`); 암묵적 `--output-only` 하위 메뉴 전파 |
| `wg-setup init` | `--endpoint`, `--port` (`51820`), `--subnet` (`10.8.0.0/24`), `--enable-ipv6`, `--ipv6-subnet` (`fd42:42:42::/64`), `--tunnel-mode {full,split}`, `--allowed-ips`, `--dns`, `--use-psk`/`--no-psk` (상호 배타), `--keepalive` (`25`), `--store-client-key`/`--no-store-client-key` (상호 배타), `--ssh-port` (반복/CSV), `--enable-firewall`, `--auto-install-deps`, `--force` | 초기 서버 구축 및 SSOT 헤더 기록 |
| `wg-setup peer add [name]` | `--tunnel-mode {full,split}`, `--allowed-ips`, `--dns`, `--keepalive`, `--use-psk`/`--no-psk` (상호 배타), `--store-client-key`/`--no-store-client-key` (상호 배타), `--output <path>`, `--qr`, `--qr-format {auto,utf8,ascii}`, `--auto-install-deps`, `--force` | `[name]` 비대화형 필수; `--force`는 `--output` 기존 파일 덮어쓰기 전용; `full` + `--allowed-ips` 충돌 Exit `2` |
| `wg-setup peer remove [name]` | `--yes` | `[name]` 비대화형 필수; `--non-interactive` 실행 시 **`--yes` 필수**(미지정 Exit `2`); 대화형 `--yes` 시 최종 확인 프롬프트 생략 |
| `wg-setup peer list` | (공통 플래그만 사용) | 읽기 전용 표 출력 |
| `wg-setup peer show [name]` | `--reveal-secrets` | `[name]` 비대화형 필수; 기본 마스킹 |
| `wg-setup peer qr [name]` | `--qr-format {auto,utf8,ascii}`, `--auto-install-deps` | `[name]` 비대화형 필수; 비시스템 `--config-dir`에서 `apt-get` 금지 |

### 5.3 CLI 진입 방식 및 6단계 공통 실행 파이프라인
- **단독 `wg-setup` 진입(TTY 대화형 전용):**
  1. `stderr`에 4줄 7-bit ASCII **Status Banner** 출력 (`OS`, `Interface` 상태, `Firewall`/감지된 `SSH ports`, `Peers: N managed, M unmanaged`). 비시스템 `--config-dir`인 경우 암묵적 `--output-only` 컨텍스트를 메뉴 전체 상태 변경 작업에 전파한다.
  2. `<config_dir>/<iface>.conf` 미존재 시: `"Server config not found. Start initial setup (init)? [Y/n]"` → `Y` 시 `init` 파이프라인 진입.
  3. `<config_dir>/<iface>.conf` 존재 시: 번호 메뉴 표시:
     - `1. Add peer`
     - `2. Remove peer` (관리 피어 `0`개면 `[INFO] No managed peers found.` 안내 후 메뉴 복귀)
     - `3. List peers`
     - `4. Show / QR peer` (관리 피어 `0`개면 `[INFO] No managed peers found.` 안내 후 메뉴 복귀; 피어 선택 후 `[1] Print QR code`, `[2] Show masked config`, `[3] Reveal plaintext secrets`, `[0] Back`)
     - `5. Re-initialize server` (`[WARN] Existing config and clients/ will be archived to backups/ before replacement.` 표시 후 `init` 재초기화 모드로 진입 — 최종 `[y/d/N]`에서 단일 승인)
     - `0. Exit`
- **`stdin` 비-TTY 보호 규칙:**
  - `stdin`이 TTY가 아닌 상태에서 `--non-interactive`가 없으면 즉시 **Exit `2`** 종료.
  - **예외(조회 전용):** 프롬프트 없이 동작하는 읽기 전용 조회 명령 `peer list`, `peer show <name>`(`<name>` 지정 및 `--reveal-secrets` 미지정 마스킹 조회), `peer qr <name>`(`<name>` 지정 시)은 `--non-interactive` 없이도 허용한다. 반면 상태 변경 명령(`init`, `peer add`, `peer remove`), `<name>` 생략 `peer show`/`qr`, `--reveal-secrets`, 및 단독 `wg-setup`은 `--dry-run` 포함 여부와 무관하게 비-TTY `stdin`에서 `--non-interactive` 미지정 시 즉시 Exit `2`로 실패한다.
- **공통 6단계 파이프라인:**
  - 상태 변경 명령(`init`, `peer add`, `peer remove`):
    `1. Preflight` → `2. Collect/Resolve` → `3. BuildPlan` → `4. Confirm` → `5. Execute (Undo Stack)` → `6. Verify`
  - 조회 명령(`peer list`, `peer show`, `peer qr`):
    `1. Preflight(read)` → `2. Resolve` → `(3. Secret Confirm)` → `4. Render`

### 5.4 대화형 단계별 상세 흐름 (`init` & `peer`)

#### A. `init` 대화형 흐름
1. **`Preflight`:** OS 버전, 커널/TUN(`/dev/net/tun`), `wg`/`wg-quick` 및 `qrencode` 존재, 기존 `<iface>.conf`, 외부 NIC/공인 IP, 라우팅 테이블 충돌, 다중 SSH 포트, 활성 방화벽 스캔(`--output-only` 및 암묵적 `--output-only` 시 시스템/방화벽/SSH/라이브 라우트 검사 생략, 외부 NIC 미감지 시 `eth0` 폴백).
2. **`Collect` (5개 핵심 질문 + 보안 프리셋 1줄 접기):**
   - **(1) Endpoint & Port:** 감지된 공인 IP 기본 제시(Enter 수용, 미감지 시 직접 입력 요구) + UDP ListenPort `[51820]`
   - **(2) Subnets:** IPv4 `[10.8.0.0/24]`(최소 `/30`, 호스트 충돌 즉시 검사) + Enable IPv6? `[y/N]`(`y` 시 `[fd42:42:42::/64]`, `/64`~`/126`)
   - **(3) Tunneling & DNS:**
     - `[1] Full Tunnel (0.0.0.0/0[, ::/0]) [default]` vs `[2] Split Tunnel (VPN subnet + custom CIDRs)`
     - Split 선택 시 AllowedIPs 입력(기본: VPN 서브넷, 쉼표 구분 LAN CIDR 추가 가능)
     - DNS 입력(Full 기본: `1.1.1.1`, Split 기본: `none`)
   - **(4) Security Preset & Firewall/SSH:**
     - `"Use standard security defaults (per-peer PSK, Keepalive 25s, store client keys 0600)? [Y/n]"`
       - `n` 선택 시 세부 3문항 전개: ① `Use per-peer PresharedKey? [Y/n]` → ② `PersistentKeepalive seconds [25]` → ③ `Store client configs (0600) on server? [Y/n]`
     - 명시적/암묵적 `--output-only` 모드에서는 방화벽/SSH 프롬프트를 생략한다. 시스템 모드에서는 감지된 SSH 포트 및 방화벽 상태 확인(방화벽 수정/활성화 시 SSH 미감지면 수동 입력 강제; 비활성이면 `[1] Leave firewall unchanged [default]` / `[2] Register SSH+WG rules and enable firewall`).
3. **`BuildPlan` & `Confirm` (`[y/d/N]`):**
   - `stderr`에 요약표(생성 파일, `0700`/`0600` 권한, 서브넷, 터널링, 방화벽/SSH 포트, `sysctl`, 필요 시 패키지 설치) 출력.
   - 프롬프트: `"Apply this plan? [y] apply / [d] detailed preview / [N] cancel: "`
     - 빈 입력/`n`: 취소 (메뉴 실행 시 메뉴 복귀, CLI 직접 호출 시 Exit `4`).
     - `d`: `--dry-run`과 동일한 키 마스킹 설정 전문 + 실행 명령 목록을 `stderr`에 출력 후 `[y/d/N]` 재프롬프트.
     - 잘못된 입력: `[WARN] Invalid input. Enter 'y', 'd', or 'n'.` 출력 후 재프롬프트.
     - `y`: `Execute` 진입.
4. **`Execute` → `Verify` → 첫 피어 연계:**
   - 트랜잭션 실행 후 `wg show <iface>`(또는 `--output-only` 시 파일/권한/구문) 검증.
   - 검증 완료 후 `init`의 일시 롤백 스냅샷을 `finally`에서 삭제한 뒤 연계 질문:
     `"Server initialized. Add your first peer now? [Y/n]"`
   - `Y` 시 **독립된 `peer add` 트랜잭션**을 이어 실행(전달된 `--output-only`/`--dry-run`/암묵적 `--output-only` 컨텍스트 승계). 이 첫 피어 추가를 취소하거나 실패하더라도 `peer add`만 롤백되며 검증 완료된 `init` 결과는 보존된다.

#### B. `peer` 대화형 흐름 및 비밀키·`stdout` 보호 UX
- **`peer add [name]`:**
  1. `Preflight`: `<iface>.conf` 존재 및 `PrivateKey`/`ListenPort` 검증, `qrencode` 가용 여부 사전 파악, 피어 이름 검증(`^[a-zA-Z0-9_-]{1,32}$`) 및 중복 차단, IP 풀 할당 가능 여부 확인, `--output` 안전 검사.
  2. `Collect`: `<iface>.conf` 헤더에서 기본 정책 로드 → `"Use server default tunneling/DNS policy? [Y/n]"`(`n` 시 피어별 터널링/DNS 오버라이드; §4.4 승계/재계산 규칙 적용).
  3. **키 보관 및 출력 방식 선택:**
     - `[1] Save on server (0600) + print terminal QR [default]`
     - `[2] Save on server (0600) only (no terminal output)`
     - `[3] One-time output only (do NOT store client key on server)`
     - `--output <path>`가 함께 지정되었고 `[3]`(`--no-store-client-key`)가 아닌 경우, 서버 `clients/<name>.conf`(`0600`)와 `<path>`(`0600`) 양쪽에 모두 저장한다.
     - `[1]` 선택인데 `qrencode` 미설치 시: `Execute` 진입 전 즉시 안내 → `[1] Install qrencode via apt-get` (시스템 모드 전용) / `[2] Switch to file-only save (0600)` / `[3] Abort`.
     - `[3]` 선택 시 분실 경고 표시 후 전달 방식 필수 선택: `[a] One-time QR` (미설치 시 설치(시스템 모드 전용)/대안 전환) / `[b] One-time file (--output <path>, 0600, O_NOFOLLOW)` / `[c] One-time plaintext to stdout` (`[y/N]` 화면 노출 확인).
  4. `BuildPlan` & `Confirm` (`[y/d/N]`): 확인 후 `Execute` → `Verify`. (원타임 출력 실패 시 `peer add` 트랜잭션 전체 롤백!)
  5. **QR 출력 및 `stdout` 비-TTY 보호:**
     - 대화형 모드에서 QR 출력(`peer add` QR 선택 또는 `peer qr <name>`) 시 `stdout`이 TTY가 아닌 파이프/리다이렉트 환경이면, 출력 전 `stderr`로 `"[WARN] stdout is not a TTY; QR encodes client PrivateKey. Proceed? [y/N]"` 재확인을 받은 뒤에만 출력한다(재확인 필요 시 `stdin`도 비-TTY이면 Exit `2`).
     - 출력 시 `stderr` 경고 1줄(`[WARN] QR encodes client PrivateKey; clear terminal after scanning.`)을 출력한 뒤 `stdout`에는 QR 본문만 출력한다.
- **`peer remove [name]`:**
  - 관리 피어 선택(`unmanaged` 제외) → `BuildPlan`(삭제할 블록, `clients/<name>.conf` 존재 시 삭제 / 미존재 시 생략 표시, `wg syncconf` 직접 스트립 적용 또는 down/`--output-only` 상태 시 스킵 표시) → `--yes` 미지정 시 `[y/d/N]` 확인 → 실행.
- **`peer list`:**
  - `stdout`에 7-bit ASCII 표 출력 (`NAME | IP | MANAGED | KEY_STORED`), `unmanaged` 및 고아 `clients/*.conf` 경고(있을 경우)는 `stderr` 출력.
- **`peer show [name]`:**
  - 먼저 `<iface>.conf`의 관리 피어 등록 여부 검증(미등록 시 고아 파일이 있어도 Exit `4`).
  - 기본 동작은 `PrivateKey = ***REDACTED***`, `PresharedKey = ***REDACTED***` 마스킹 출력(`stdout`).
  - 키 미보관 피어도 `PublicKey`, `Address`, `Endpoint`, `DNS`, `Keepalive`, `PrivateKey = <NOT STORED ON SERVER>` 형태로 메타데이터 확인 가능(Exit `0`).
  - 평문 키가 필요할 때 대화형은 `"Display plaintext PrivateKey on terminal (remains in scrollback)? [y/N]"` 확인, 비대화형은 `--reveal-secrets` 필수(미보관 시 Exit `4`).
- **`peer qr [name]`:**
  - 관리 피어 검증 → `clients/<name>.conf` 미존재 시 Exit `4` → `qrencode` 확인(비시스템 `--config-dir`/`--output-only`에서는 `apt-get` 금지, 미설치 시 Exit `3`) → 대화형 `stdout` 비-TTY 시 `stderr` `[y/N]` 재확인 → `stderr` 경고 1줄 + `stdout` QR 본문만 출력(`stdin` 파이프로 `qrencode` 전달).

### 5.5 `--non-interactive` · `--dry-run` · `--output-only` · `--auto-install-deps` 동작 규약 및 종료 코드

| 모드 조합 | `Preflight` | `Execute` | `Verify` | 비고 |
| :--- | :--- | :--- | :--- | :--- |
| **`--non-interactive`** | 프롬프트 없음; 필수 인자/감지 실패 시 즉시 오류 종료 | Undo Stack 실실행 | `wg show` 또는 파일 검증 | `peer add` 기본 QR 미출력(`--qr` 필수); QR `stdout` 비-TTY 재확인 생략(자동화 허용); `peer remove` 시 `--yes` 필수 |
| **`--dry-run`** | `root`/커널/`wg`/`qrencode` 부재를 하드 실패(`3`)로 막지 않고 Plan에 `[DRY-RUN: requires ...]` 표기; 인자/정규식/로컬 설정 충돌/IP 고갈은 정상 검증 | **미실행** (`stdout`에 마스킹된 전체 Plan·명령 출력 후 Exit `0`) | 미실행 | **`--output-only`(명시적·암묵적)보다 최우선**(파일 미생성); `peer add --dry-run`에서 `wg` 부재 시 `<DRY_RUN_SERVER_PUBLIC_KEY>` 폴백; `peer qr --dry-run [--auto-install-deps]`는 `apt-get` 미실행 및 마스킹 안내만 `stdout` 출력(Exit `0`) |
| **`--output-only`** *(및 비시스템 `--config-dir` 암묵 적용)* | `root`/커널/`systemd`/방화벽/라이브 라우트 검사 및 `apt-get` 설치 생략; `init`/`peer add` 시 `wg` 및 `--qr` 시 `qrencode` 존재 필수 검사(`peer remove`는 `wg` 불필요; 이미 설치 시 정상 진행, 미설치 시 Exit `3`) | 파일(`0700`/`0600`)만 생성·갱신; `sysctl`/방화벽/`systemd`/`wg syncconf`/`apt-get` 생략 | 파일 존재·`0700`/`0600` 권한·INI 구문 검증 | `peer add/remove` 후 활성 인터페이스 미동기화 경고(`stderr`); `peer qr --auto-install-deps`도 `apt-get` 불가(Exit `3`) |

- **`--auto-install-deps` 실행 및 스트림 격리 규약:**
  - 대상 패키지: `wg`/`wg-quick` → `wireguard-tools`, `qrencode` → `qrencode`.
  - `Preflight`에서는 누락 여부만 탐지하고, 실제 설치는 `Confirm` 통과 후 **`Execute` 최선두 단계**에서 실행한다(시스템 모드 전용, 비시스템 `--config-dir`/`--output-only`에서는 금지 → Exit `3`, `--dry-run`에서는 미실행 → Exit `0`).
  - `apt-get update -qq` 및 `apt-get install -y -qq <pkgs>`는 `DEBIAN_FRONTEND=noninteractive`, `LC_ALL=C`, `stdin=subprocess.DEVNULL`로 실행하며, `apt-get`의 `stdout`·`stderr`는 오직 CLI `stderr`로만 전달해 `stdout` QR 출력을 오염시키지 않는다.
  - 패키지 설치는 비가역적이므로 이후 단계 실패로 롤백 시 제거하지 않고 Undo 리포트에 `[NOT TOUCHED] Installed packages retained: <pkgs>`로 기록한다(`apt-get` 실패 또는 비-`root` 시 Exit `3`).

- **종료 코드 규약 (완결 매핑):**
  - **`0`**: 정상 완료 (`--dry-run`, `--output-only`, `peer list`, 마스킹 `peer show`, `peer qr`, `init` 후 선택적 첫 피어 추가 건너뛰기 포함)
  - **`1`**: 예기치 않은 일반 런타임 오류
  - **`2`**: CLI 인자·구문·입력 검증 오류:
    - `--interface`/피어명 정규식 실패, 공백/탭/INI/제어문자 인젝션, 잘못된 CIDR·서브넷 크기(IPv4 `< /30` 또는 IPv6 `/64`~`/126` 외)·포트·Keepalive·Endpoint
    - `--ssh-port` 빈 값·`re.fullmatch(r"[0-9]+", ...)` 실패·범위(`1..65535`) 초과
    - `--allowed-ips` 빈 문자열·선행/트레일링/연속 콤마 빈 토큰·비엄격 CIDR, `full` 모드 + `--allowed-ips` 충돌
    - `--dns` 빈 문자열·빈 토큰·IP와 `none` 혼용·IPv6 Zone ID(`%`) 포함
    - 비-TTY `stdin`에서 `--non-interactive` 미지정(허용된 읽기 전용 예외 제외), 대화형 `stdout` 비-TTY QR 재확인 불가(`stdin` 비-TTY), 단독 `wg-setup --non-interactive`
    - `peer remove --non-interactive`에서 `--yes` 미지정
    - `--non-interactive --no-store-client-key`에서 `--qr`·`--output` 모두 미지정, 공인 IP 감지 실패 시 `--endpoint` 미지정
    - `--output` 경로 끝이 `/`이거나, 기존 대상이 심볼릭 링크·디렉토리·FIFO·소켓·장치 등 비정규 파일(`lstat`/`O_NONBLOCK`/`fstat` `S_ISREG` 미달)인 경우
  - **`3`**: 사전 환경·권한·의존성 오류:
    - 시스템 경로(`/etc/wireguard`) 수정 시 `root` 권한 부재, 미지원 OS, 커널/TUN 미지원, 시스템 모드 NAT 도구 부재
    - `wg`/`wg-quick` 미설치(또는 QR 요청 시 `qrencode` 미설치) 상태에서 `--auto-install-deps` 미지정, `--output-only`/비시스템 `--config-dir` 모드에서 미설치, 또는 `apt-get` 실패
  - **`4`**: 안전장치 차단 / 도메인 상태 충돌 / 실행 전 확인 거절:
    - 기존 `<iface>.conf` 존재(`init` without `--force`), `<iface>.conf` `PrivateKey`/`ListenPort` 누락 또는 손상
    - `--output` 부모 디렉토리 미존재, `--output`이 `<config_dir>` 내부 관리 경로 침범, 기존 `--output` 파일 존재 without `--force`
    - 미초기화 서버에 `peer *` 호출, 피어 중복(`peer add`), 미존재 피어(`peer remove|show|qr`), `unmanaged` 피어 삭제 시도
    - 클라이언트 키 미보관 피어에 `peer qr` 또는 `peer show --reveal-secrets`
    - 방화벽 변경/활성화 시 SSH 포트 감지 실패(`--ssh-port` 미지정), 호스트 서브넷 충돌, IP 풀 고갈
    - 대화형 `Confirm` 프롬프트에서 사용자가 `[n]`으로 작업 취소
  - **`5`**: `Execute`/`Verify` 실패 후 **Undo Stack 자동 롤백 완전 성공**
  - **`6`**: `Execute`/`Verify` 실패(또는 **`SIGINT` 인터럽트 후 롤백 실패**) 시 **롤백 일부/전체 실패** (`130`보다 **`Exit 6` 우선**; 수동 복구 안내 및 백업·스냅샷 경로 `stderr` 출력)
  - **`130`**: `Ctrl+C` (`SIGINT`) 인터럽트 후 롤백 완전 성공(또는 실행 전 인터럽트)

### 5.6 Undo Stack 롤백 및 주요 예외 분기 흐름
- **Undo Stack 보상 트랜잭션:**
  - `Execute` 진입 시 직전 `<iface>.conf`·`clients/` 일시 트랜잭션 스냅샷 생성(`0700`/`0600`, `O_NOFOLLOW`) → 단계 진행 시마다 역연산 훅 적재.
  - **`init --force` 정밀 실행 및 LIFO 적재 순서:**
    1. `Step 0`: `was_up`, `was_systemd_enabled` 기록 + 일시 트랜잭션 스냅샷 생성(`0700`/`0600`, `O_NOFOLLOW`, `shutil.copy` 금지).
    2. `Step 1`: `<config_dir>/backups/<iface>-<YYYYMMDDTHHMMSSZ>/`(`0700`)에 기존 `<iface>.conf`·`clients/`를 `0600`/`O_NOFOLLOW` 원자적 복사로 영구 아카이브(원본 미삭제).
    3. `Step 2`: `not output_only`이고 (`was_up` 또는 `was_systemd_enabled`)이면 기존 인터페이스/서비스 중지 후 **`Undo_RestoreServiceState` 선적재**(`was_systemd_enabled=True & was_up=False`인 경우 `enable`만 복원, `was_up=True`인 경우 재기동).
    4. `Step 3`: `was_up` 여부와 무관하게 **무조건 `Undo_RestoreFiles` 적재** 후 기존 `clients/*.conf` 제거 및 새 `<iface>.conf` 원자적 기록(`0600`). *(이로써 LIFO 롤백 시 반드시 `Undo_RestoreFiles`가 먼저 실행되어 직전 설정을 복원한 뒤 `Undo_RestoreServiceState`가 실행됨.)*
    5. `Step 4~6`: `[sysctl]` → `[firewall rules]` → `[systemd / wg up]` 순으로 실행 및 역연산 훅 적재(`NONE -> NFTABLES` 롤백 시 `systemctl disable --now nftables` 선행 → `/etc/nftables.conf` 복원/`unlink` → `flush ruleset` + 런타임 스냅샷 `nft -f` 순으로 실행).
  - `Execute` 및 롤백 블록은 `BaseException`(`KeyboardInterrupt` 포함)을 포착하며, 롤백 수행 중에는 `SIGINT`를 지연 처리해 롤백 중단을 방지하고 `finally`에서 원래 `SIGINT` 핸들러를 복원한다.
  - 실패/`SIGINT` 시 LIFO 역순으로 복구 실행 후 `stderr`에 7-bit ASCII 체크포인트 리포트 출력(`[ROLLED BACK]`, `[NOT TOUCHED]`, `[ROLLBACK FAILED]`).
  - 롤백 성공 시 `finally`에서 일시 스냅샷만 정리하고 일반 실패는 Exit `5`, `SIGINT`는 Exit `130` 반환(`backups/<iface>-<ts>/`는 항상 보존). **롤백이 실패하면 일반 실패 및 `SIGINT` 모두에서 `Exit 6`이 우선**하며 스냅샷/백업 경로를 모두 보존·안내한다.
- **예외 상황별 분기 요약:**
  1. **기존 설정 존재:** 단독 실행→관리 메뉴; `init`→`[1] 취소(피어 명령 권장)` / `[2] backups/로 <iface>.conf 및 clients/ 아카이브(0700/0600) 후 재초기화` (비대화형 `--force` 필수, 없으면 Exit `4`).
  2. **SSH 포트 미감지:** 방화벽을 수정/활성화할 때만 필수 차단 — 대화형은 수동 입력(현재 `SSH_CONNECTION` 힌트 표시), 비대화형은 `--ssh-port` 없으면 Exit `4`. 방화벽이 꺼져 있고 활성화도 안 할 때는 경고만 표시.
  3. **방화벽 비활성:** 비간섭 원칙(유지 기본 + 수동 안내) / 명시 선택 또는 `--enable-firewall` 시에만 다중 SSH 포트 IPv4/IPv6 최우선 등록 후 활성화.
  4. **부분 실패 롤백:** Undo Stack 역순 복구 후 체크포인트 리포트 출력; 연계 첫 피어 추가 실패 시 서버 `init`은 유지하고 `peer add`만 롤백.

## 6. 미결정 질문 [planner가 추가 → 사용자 답변 후 마일스톤으로 승격]
- *(M2 및 M3 착수 전 6개 설계 확인 항목 모두 `planner -> reviewer` 최종 승인으로 해소되어 §4~§5에 반영됨 — 향후 마일스톤 진행 중 신규 질문 발생 시 기록)*

## 7. 백로그 / 향후 아이디어 [에이전트가 제안만 기록, 임의 구현 금지]
- 타깃 OS 확장: RHEL / Rocky Linux / AlmaLinux (`firewalld` 백엔드 추가)
- 자동화 연동용 `--json` 출력 및 표준화 종료 코드 문서화
- 피어 일시 비활성화(`peer disable` / `peer enable`) 및 키 재발급(`peer rekey`)
- 클라우드 보안 그룹(AWS SG 등) UDP 포트 개방 안내 체크리스트 출력
