# medsec-scan — 디지털 의료기기 소스코드 보안 진단

디지털 의료기기(웹·앱)를 개발하는 동안 소스코드를 스스로 진단하고, 식약처 인허가에 낼 수 있는 증적(보고서·조치관리대장·SBOM)을 만드는 도구입니다.

- **진단 영역**(각각 켜고 끌 수 있음): 소스코드 정적진단(행안부 소프트웨어 보안약점 69개 기준) · 오픈소스 구성요소 취약점과 SBOM · 비밀값 노출 · Dockerfile/배포 설정 · AI 보안(식약처 고시 제2025-30호 제12조, AI 기능이 있으면 자동 적용)
- **지원 언어**: TypeScript/JavaScript(React·Vite·NestJS·Prisma·Capacitor 상세 규칙), Python, Java, Kotlin, Go, C#, PHP, Ruby, Swift·Dart(신뢰도 낮음)
- **원칙**: 진단 결과는 고정 버전 도구가 만듭니다(증적). Claude 는 실행·요약·보조 검토·요청 시 조치 제안만 합니다. 빌드를 막지 않습니다.

> 이 도구는 개발 단계 자체 진단용입니다. 공공 정보화사업 감리의 공식 소스코드 진단(인증 도구 사용)을 대체하지 않으며, 인허가 적합 여부를 판정하지 않습니다.

---

## 1. 받기와 설치

### 1-0. 준비물
| 항목 | 내용 |
|---|---|
| 운영체제 | macOS 또는 Linux. **Windows 는 WSL(Ubuntu)** 안에서 사용합니다(프로젝트도 WSL 안에 두는 것을 권장) |
| 프로그램 | [Claude Code](https://claude.com/claude-code)(설치·로그인), `python3` 3.9 이상, `git`, `curl`, `unzip` |
| 인터넷 | `github.com`(진단 도구 설치, 한 번), `api.osv.dev`(구성요소 취약점 조회 — 막혀 있으면 [5-1 오프라인 DB](#5-1-인터넷이-막힌-곳--오프라인-취약점-db)) |

### 1-1. 내려받기 — 아무 폴더에 한 번
진단할 프로젝트와 **다른 곳**(예: `~/tools`)에 받습니다. 이 저장소 전체가 아니라 그 안의 **`skill/medsec-scan` 폴더만** 각 프로젝트에 복사해 씁니다.

```bash
# 방법 A — git
git clone https://github.com/dumbow40/medsec-scan.git ~/tools/medsec-scan

# 방법 B — 브라우저: https://github.com/dumbow40/medsec-scan → [Code] → [Download ZIP]
#          압축을 풀면 폴더 이름이 medsec-scan-main 입니다
unzip ~/Downloads/medsec-scan-main.zip -d ~/tools && mv ~/tools/medsec-scan-main ~/tools/medsec-scan
```
> 정식 릴리스(Releases 의 zip·SHA256SUMS)가 나오면 그것을 받아도 됩니다. 릴리스 zip 은 `.claude/skills/medsec-scan` 구조로 들어 있어 아래 1-2 의 `cp` 대상 경로만 다릅니다.

### 1-2. 진단할 프로젝트에 넣기 — 프로젝트마다 한 번
스킬 폴더를 **프로젝트 루트의 `.claude/skills/medsec-scan`** 에 복사합니다. 위치가 정확해야 Claude Code 가 스킬을 인식합니다.

```bash
cd <내 프로젝트 루트>                       # package.json·.git 이 있는 최상위 폴더
mkdir -p .claude/skills
cp -R ~/tools/medsec-scan/skill/medsec-scan .claude/skills/
ls .claude/skills/medsec-scan/SKILL.md     # 이 파일이 보이면 정상
```
```
<내 프로젝트>/
├── .claude/
│   └── skills/
│       └── medsec-scan/      ← 여기 (SKILL.md, bin/, engine/, rules/ …)
├── backend/ …
└── frontend/ …
```
- 기존 `.claude` 폴더가 있어도 `skills/medsec-scan` 만 추가되므로 다른 설정과 충돌하지 않습니다.
- 새 버전으로 바꿀 때는 `~/tools/medsec-scan` 에서 `git pull` 후 `.claude/skills/medsec-scan` 폴더를 지우고 다시 복사합니다.
- 팀이 같이 쓰려면 `.claude/skills/medsec-scan` 을 프로젝트 저장소에 커밋해도 됩니다(결과 폴더 `.medsec/` 는 커밋하지 않음 — 1-4).

### 1-3. 진단 도구 설치 — 컴퓨터마다 한 번
```bash
cd <내 프로젝트 루트>
bash .claude/skills/medsec-scan/bin/install-tools.sh                 # 필수 도구 5종
bash .claude/skills/medsec-scan/bin/medsec-scan doctor               # 모두 '고정 버전 ✓' 이면 준비 완료
bash .claude/skills/medsec-scan/bin/install-tools.sh --with-checkov  # (선택) Dockerfile·IaC 추가 점검, Python 3.10 이상
```
- Opengrep·Gitleaks·Syft·OSV-Scanner·Hadolint 를 공식 GitHub 릴리스에서 `tools.lock` 에 고정된 버전으로 받아 **SHA-256 을 검증한 뒤** `~/.cache/medsec-scan/` 에 설치합니다. 해시가 다르면 설치를 중단합니다.
- 설치하지 않고 Claude Code 에서 진단을 요청하면, 설치할지 먼저 물어봅니다.

### 1-4. 결과 폴더를 저장소에서 제외
진단 결과에는 취약점 위치와 상세가 담깁니다. 프로젝트 `.gitignore` 에 추가하세요(Claude Code 가 첫 실행 때 물어봅니다).
```
.medsec/
```

---

## 2. Claude Code 에서 사용 — 프롬프트 작성법

### 2-1. 시작하기
```bash
cd <내 프로젝트 루트>      # .claude/skills/medsec-scan 을 넣은 바로 그 폴더
claude
```
- **반드시 프로젝트 루트에서 실행합니다.** 진단 명령이 `.claude/skills/medsec-scan/…` 상대 경로로 실행되므로, 다른 폴더에서 열면 스킬이나 명령을 찾지 못할 수 있습니다.
- 프롬프트에 `보안 진단해줘` 라고 입력합니다. Claude 가 medsec-scan 스킬을 불러와 진단을 시작하면 정상입니다. `/medsec-scan` 으로 직접 부를 수도 있습니다.
- Claude Code 가 `bash .claude/skills/medsec-scan/bin/medsec-scan …` 명령을 실행해도 되는지 물으면 허용하세요. 진단 도구 실행입니다.
- 처음에는 **진단 대상 확인 질문**(폴더별 언어·프레임워크, AI 기능 감지 여부)이 한 번 나옵니다. 맞으면 "이대로 진단", 틀리면 스택을 알려 주세요.

### 2-2. 프롬프트 쓰는 법
한 문장에 **무엇을 할지 + 범위 + (필요하면) 스택** 을 적습니다.

| 요소 | 쓰는 법 | 예 |
|---|---|---|
| 할 일 | 진단 / 설명 / 조치 / 비교 | "보안 진단해줘", "설명해줘", "조치해줘" |
| 범위 — 폴더 | 프로젝트 루트 기준 폴더 이름 | "backend 폴더만", "server 와 web 만" |
| 범위 — 영역 | 소스코드 · 시크릿 · 구성요소(SBOM·취약점) · Dockerfile/IaC | "시크릿만", "구성요소 취약점만", "Dockerfile 만" |
| 스택 | 자동 탐지가 틀렸을 때만 | "backend 는 NestJS(TypeScript), frontend 는 React+Vite 야" |
| 대상 발견 | 보고서의 **발견 ID**(`MS-` + 8자리) | "MS-3f9a12c4" |

- Claude 는 진단 결과(증적)를 고치지 않고, **코드를 고칠 때는 수정안(diff)을 먼저 보여 주고 승인받은 뒤** 적용합니다. **커밋·푸시는 하지 않습니다.**
- 결과 숫자는 도구가 만든 것이고, Claude 의 의견(오탐 가능성·조치 설명)은 `ai-review.md` 에만 따로 적힙니다.

### 2-3. 상황별 프롬프트 예시

| 하고 싶은 것 | 이렇게 입력 |
|---|---|
| 전체 진단 | `보안 진단해줘` |
| 확인 질문 없이 바로 | `감지된 대로 바로 보안 진단해줘` |
| 특정 폴더만 | `backend 폴더만 보안 진단해줘` |
| 스택을 알려 주고 진단 | `backend 는 Spring Boot(Java), frontend 는 Vue 야. 보안 진단해줘` |
| 영역만 | `시크릿만 점검해줘` · `오픈소스 구성요소 취약점만 진단해줘` · `Dockerfile 만 점검해줘` |
| 결과 요약 다시 보기 | `지난 진단 결과에서 긴급·높음만 정리해줘` |
| 발견 하나 이해하기 | `MS-3f9a12c4 가 왜 문제인지 설명해줘` · `MS-3f9a12c4 조치가이드 보여줘` |
| 조치(코드 수정) | `MS-3f9a12c4 조치해줘` → 수정안 확인 → "적용해" → 해당 영역 재진단 |
| 구성요소 업그레이드 | `MS-b907b024 조치해줘` (구성요소 묶음 ID — 패키지 업그레이드 안내·수정) |
| 조치 후 다시 확인 | `다시 진단해서 지난번과 비교해줘` (사라진·남은·새로 생긴 발견) |
| 설계단계 점검표 | `설계 보안 점검표 작성 도와줘` |
| 인터넷이 막힌 곳 | `취약점 DB 받아줘` · `오프라인 DB 로 진단해줘` (5-1) |
| 도구 유효성 확인 | `도구 유효성 확인해줘` (식약처 고시 제14조 근거) |
| 지원 언어 | `지원 언어 알려줘` |

### 2-4. 진단이 끝나면
1. Claude 가 요약(심각도별 건수, 긴급·높음 목록, 구성요소 업그레이드 기준, 경고)과 결과 폴더 `.medsec/<회차>/` 를 알려 줍니다.
2. **`조치관리대장.xlsx`**(공식 제출본)를 엽니다. 표지 → 대시보드 → 진단결과(1~8) → 조치(9~11) 순서로 되어 있습니다.
3. 조치할 발견은 `MS-xxxxxxxx 조치해줘` 로 수정하거나 직접 고칩니다. 처리 순서는 '9.조치기준' 시트를 따릅니다.
4. '10.조치관리대장' 시트의 **노란 칸**에 조치 내용을 적습니다(조치하지 않는 건은 '예외요청' + 사유·승인자·승인일·만료일).
5. `다시 진단해서 지난번과 비교해줘` 로 재진단한 뒤 표지 결재란을 채워 제출합니다.

## 3. 명령줄에서 사용 (Claude Code 없이)

```bash
MS="bash .claude/skills/medsec-scan/bin/medsec-scan"
$MS doctor                                   # 도구 설치 상태
$MS detect                                   # 진단 대상·언어 탐지 결과
$MS run                                      # 전체 진단
$MS run --target backend --domains sast,secrets
$MS run --stack backend=java,spring --stack frontend=vue,typescript
$MS validate                                 # 규칙 시험(도구 유효성 확인)
$MS profiles                                 # 지원 언어·프레임워크
```
`run` 은 결과와 관계없이 항상 0 으로 끝납니다(빌드 차단 없음).

설정을 바꾸려면 `medsec.example.yml` 을 프로젝트 루트에 `medsec.yml` 로 복사해 고칩니다(영역 on/off, 대상 폴더·스택, 제외 경로, 보고서 형식).

---

## 4. 결과물 (`.medsec/<회차>/`)

| 파일 | 용도 |
|---|---|
| `진단보고서.html` | 증적 보고서. 진단 개요, 결과 요약, 행안부 69개 판정표, 식약처 조항별 근거, 상세 발견(5-1 소스코드, 5-2 구성요소 — 패키지 단위), SBOM |
| `조치관리대장.xlsx` | **공식 제출본** — 진단결과와 조치관리대장을 한 통합문서에 담음. 표지(결재란) · 대시보드 · 1.진단개요 · 2.행안부69 판정 · 3.식약처 근거 · 4.발견 상세 · 5.구성요소 조치묶음 · 6.구성요소 취약점 · 7.SBOM · 8.조치가이드 · 9.조치기준 · 10.조치관리대장 · 11.유형별 일괄조치 · 부록. 개발책임자는 **노란 칸**(조치구분·조치방식·조치내역·담당자·조치일 / 예외 시 예외사유·승인자·승인일·만료일)만 기입한다. 진단 결과 칸은 시트 보호(암호 없음)로 잠겨 있다 |
| `findings.json` | 전체 결과(기계 판독용) |
| `results.sarif` | GitHub 코드 스캐닝·IDE 연동 |
| `sbom.cdx.json`, `sbom.spdx.json` | 소프트웨어 구성요소 명세서(식약처 고시 제16조) |
| `run-manifest.json` | 도구 버전·규칙 해시·설정 해시·산출물 SHA-256 (재현성 증적) |
| `ai-review.md` | Claude 보조 검토 의견(**비증적**, Claude Code 실행 시에만) |
| `logs.txt` | 실행 로그 |

**조치 흐름**: 진단 → 개발책임자 조치(직접 수정 또는 AI 제안 적용) → 조치관리대장 기입 → 재진단(이행점검) → 보고서 재제출

---

## 5. CI/CD

진단 이미지 `ghcr.io/dumbow40/medsec-scan` 을 digest 로 고정해 실행합니다(공개 이미지, 토큰 불필요).

> 진단 이미지는 첫 정식 릴리스(v0.1.0) 때 게시됩니다. 그 전에는 1장의 방법으로 PC 에서 실행하세요.

- **GitHub Actions**: `ci/github-actions.yml` 을 진단 대상 저장소의 `.github/workflows/medsec-scan.yml` 로 복사
  - push·PR·매주 월요일 실행, 결과는 Actions 아티팩트로 보관, 빌드를 막지 않음
- 직접 실행: `docker run --rm -v "$PWD:/work" -w /work ghcr.io/dumbow40/medsec-scan@sha256:<digest> run`
- GitLab CI·Jenkins 템플릿은 다음 버전(P2)에서 제공합니다.
- CI 에서는 AI 보조 검토가 기본으로 꺼져 있습니다.

### 5-1. 인터넷이 막힌 곳 — 오프라인 취약점 DB

회사망처럼 `api.osv.dev` 에 접속할 수 없으면, 인터넷이 되는 PC·서버에서 OSV 취약점 DB 를 주기적으로 받아 두고 그 DB 로 진단합니다.

```bash
# ① 받기(인터넷 되는 곳). 생태계를 생략하면 --root 프로젝트의 잠금 파일로 판단합니다.
bash .claude/skills/medsec-scan/bin/medsec-scan osv-db update --dir /srv/medsec/osv-db --ecosystems npm,PyPI
# ② 상태(기준 시각·경과 일수)
bash .claude/skills/medsec-scan/bin/medsec-scan osv-db status --dir /srv/medsec/osv-db
# ③ 진단 — 환경변수 또는 medsec.yml 의 sca.osv_db 로 지정
MEDSEC_OSV_DB=/srv/medsec/osv-db bash .claude/skills/medsec-scan/bin/medsec-scan run
```

- **주기 실행**: 서버 파일이 바뀌지 않았으면 다시 받지 않으므로 매일 실행해도 됩니다. 예) cron `0 6 * * * bash <스킬 폴더>/bin/medsec-scan osv-db update --dir /srv/medsec/osv-db --ecosystems npm,PyPI` (Windows 는 작업 스케줄러). 받은 폴더를 사내 공유 폴더로 복사해 여러 PC 가 같이 씁니다.
- **크기(2026-11-30 기준)**: npm 약 223MB, PyPI 약 38MB, Go 약 13MB, Maven 약 11MB. 필요한 생태계만 받으세요.
- **보고서 기록**: 출처가 `OSV 오프라인 DB — npm 2026-11-30 20:33 기준` 처럼 DB 기준 시각과 함께 적히고, SHA-256 이 `run-manifest.json` 에 남습니다.
- **경고**: DB 기준 시각이 7일(`sca.osv_db_max_age_days`)보다 오래됐거나, 프로젝트에 필요한 생태계 DB 가 없거나(해당 구성요소 '미점검'), 받은 뒤 파일이 바뀌었으면 보고서에 경고가 표시됩니다.
- **프록시·사내 미러**: 프록시는 `HTTPS_PROXY`, 사내 미러는 `MEDSEC_OSV_DB_URL` 로 지정합니다.
- **CI·Docker**: DB 폴더를 볼륨으로 붙이고 `-e MEDSEC_OSV_DB=/osv-db` 를 줍니다. DB 는 배포본·이미지에 포함하지 않습니다(크기와 출처별 라이선스 — GitHub Advisory CC-BY 4.0 등).

---

## 6. 문제 해결

| 증상 | 해결 |
|---|---|
| `Permission denied` | `bash .claude/skills/medsec-scan/bin/medsec-scan …` 처럼 `bash` 로 실행 |
| `opengrep 이 없습니다` | `install-tools.sh` 실행 |
| 보고서에 "OSV 취약점 DB 를 쓰지 못했습니다" | 회사망에서 `api.osv.dev` 가 막힌 경우. npm 구성요소는 npm 레지스트리 취약점 조회로 자동 대체되고, 그 외 생태계(PyPI·Maven 등)는 '미점검'으로 표시됩니다. 방화벽에서 `api.osv.dev` 허용을 요청하거나 **오프라인 취약점 DB(5-1)** 를 쓰세요 |
| "오프라인 취약점 DB 에 PyPI 가 없어 … 미점검" | `osv-db update --ecosystems PyPI` 로 해당 생태계를 받으세요 |
| "오프라인 취약점 DB 기준 시각이 N일 지났습니다" | `osv-db update` 를 다시 실행(주기 실행 확인) |
| `doctor` 에 '버전 미고정' | PATH 의 다른 버전 도구를 쓰는 중. 증적 재현성을 위해 `install-tools.sh` 로 고정 버전 설치 |
| Checkov 설치 실패(Ubuntu) | `sudo apt install python3-venv` 후 재실행 |
| Swift·Dart 신뢰도 낮음 경고 | 분석 엔진의 언어 지원 수준 때문입니다. 코드 검토를 병행하세요 |

---

## 7. 기준과 한계
- 진단 기준: 행정안전부 소프트웨어 보안약점 기준(설계 20·구현 49), 식품의약품안전처 고시 제2025-30호 「디지털의료기기 전자적 침해행위 보안지침」, CWE, OWASP Top 10:2025, OWASP Top 10 for LLM Applications 2025, OWASP ML Security Top 10
- 설계단계 20개 항목은 자동 판정하지 않고 점검표로 제공합니다. 일부 구현 항목은 '수동 확인 필요'로 표시됩니다.
- 동적진단(DAST)·모의해킹은 범위 밖입니다.
- 라이선스: 이 스킬은 Apache License 2.0(`LICENSE`)을 따릅니다. 진단 도구 등 제3자 구성요소 고지는 `THIRD_PARTY_LICENSES.md`·`licenses/` 를 보세요.
