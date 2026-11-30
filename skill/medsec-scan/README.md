# medsec-scan — 디지털 의료기기 소스코드 보안 진단

디지털 의료기기(웹·앱)를 개발하는 동안 소스코드를 스스로 진단하고, 식약처 인허가에 낼 수 있는 증적(보고서·조치관리대장·SBOM)을 만드는 도구입니다.

- **진단 영역**(각각 켜고 끌 수 있음): 소스코드 정적진단(행안부 소프트웨어 보안약점 69개 기준) · 오픈소스 구성요소 취약점과 SBOM · 비밀값 노출 · Dockerfile/배포 설정 · AI 보안(식약처 고시 제2025-30호 제12조, AI 기능이 있으면 자동 적용)
- **지원 언어**: TypeScript/JavaScript(React·Vite·NestJS·Prisma·Capacitor 상세 규칙), Python, Java, Kotlin, Go, C#, PHP, Ruby, Swift·Dart(신뢰도 낮음)
- **원칙**: 진단 결과는 고정 버전 도구가 만듭니다(증적). Claude 는 실행·요약·보조 검토·요청 시 조치 제안만 합니다. 빌드를 막지 않습니다.

> 이 도구는 개발 단계 자체 진단용입니다. 공공 정보화사업 감리의 공식 소스코드 진단(인증 도구 사용)을 대체하지 않으며, 인허가 적합 여부를 판정하지 않습니다.

---

## 0. 처음 사용하는 분을 위한 따라 하기

이 장만 따라 하면 **설치 → 진단 → 진단 보고서 제출 → 조치 → 조치 보고서 제출**까지 끝납니다. 각 단계 끝의 **확인**이 보이면 다음 단계로 넘어가세요. 더 자세한 설명은 1장부터 있습니다.

### 0-1. 준비 (컴퓨터마다 한 번)
- **macOS**: 터미널 앱(응용 프로그램 → 유틸리티 → 터미널)을 씁니다.
- **Windows**: WSL(Ubuntu) 안에서 씁니다.
  1. PowerShell 을 관리자로 열어 `wsl --install` 을 실행하고 재시작합니다.
  2. 시작 메뉴에서 **Ubuntu** 를 엽니다. 이후 모든 명령은 Ubuntu 창에서 입력합니다.
  3. 진단할 프로젝트도 WSL 안(예: `~/projects/`)에 두기를 권합니다. Windows 폴더(`/mnt/c/…`)도 되지만 느릴 수 있습니다.
- **Claude Code** 를 설치하고 로그인합니다: https://claude.com/claude-code

**확인** — 아래 네 줄이 모두 버전을 출력하면 준비 완료입니다(Python 은 3.9 이상).
```bash
python3 --version
git --version
curl --version | head -1
claude --version
```
없는 것이 있으면 설치합니다.
- macOS: `xcode-select --install` (git·python3 포함)
- Ubuntu: `sudo apt update && sudo apt install -y python3 git curl`

### 0-2. 진단할 프로젝트 폴더로 이동
진단할 프로젝트의 **가장 바깥 폴더(루트)** 로 갑니다. 폴더 이름은 무엇이든 됩니다.
```bash
cd ~/projects/my-app     # 예시 — 내 프로젝트 경로로 바꾸세요
ls -a                    # .git, package.json, src·backend·frontend 같은 최상위 항목이 보이면 맞는 위치
```

### 0-3. 설치 — 아래 4줄을 그대로 붙여 넣기
```bash
rm -rf /tmp/medsec-scan && git clone --depth 1 https://github.com/dumbow40/medsec-scan.git /tmp/medsec-scan
rm -rf .claude/skills/medsec-scan && mkdir -p .claude/skills && cp -R /tmp/medsec-scan/skill/medsec-scan .claude/skills/
grep -qxF '.medsec/' .gitignore 2>/dev/null || echo '.medsec/' >> .gitignore
bash .claude/skills/medsec-scan/bin/install-tools.sh
```
- 진단 도구를 처음 내려받을 때 몇 분 걸릴 수 있습니다(수백 MB). 다음부터는 확인만 하고 넘어갑니다.
- 새 버전이 나오면 같은 4줄을 다시 붙여 넣으면 업데이트됩니다.

**확인** — 마지막에 `[medsec-scan] 모든 도구 설치 완료` 가 나오고, 아래 명령이 파일 경로를 출력하면 성공입니다.
```bash
ls .claude/skills/medsec-scan/SKILL.md
```
회사망 등에서 내려받기가 실패하면 [5장 인터넷 환경별 사용](#5-인터넷-환경별-사용)을 보세요.

### 0-4. Claude Code 열기
같은 폴더에서 실행합니다.
```bash
claude
```
처음 여는 폴더면 이 폴더의 파일을 신뢰할지 묻습니다. 내 프로젝트이므로 허용합니다.

**확인** — Claude Code 입력창이 나타납니다.

### 0-5. 진단 — `보안 진단해줘`
입력창에 `보안 진단해줘` 라고 입력합니다. 진행 중에 Claude 가 묻는 것과 답하는 법입니다.

| Claude 가 묻는 것 | 답 |
|---|---|
| `bash .claude/skills/medsec-scan/bin/medsec-scan …` 명령을 실행해도 되는지 | **허용**. 진단 도구 실행입니다. '다시 묻지 않음' 선택지가 있으면 그것을 고르면 편합니다 |
| 진단 대상 확인(폴더별 언어·프레임워크, AI 기능 감지) | 맞으면 **"이대로 진단"**. 틀리면 `backend 는 NestJS, frontend 는 React 야` 처럼 알려 줍니다 |

진단은 프로젝트 크기에 따라 수십 초~몇 분 걸립니다.

**확인** — Claude 가 요약(심각도별 건수, 긴급·높음 목록, 경고)과 결과 폴더 `.medsec/<회차>/` 를 알려 줍니다. 이 회차가 **1차 회차**입니다.

보고서를 열어 보려면 다음을 실행합니다.
- macOS: `open ".medsec/$(cat .medsec/LATEST)/조치관리대장.xlsx"`
- Windows(WSL): `explorer.exe .medsec` → 회차 폴더 → `조치관리대장.xlsx`

### 0-6. 진단 보고서 제출 — `진단 보고서 제출 파일 만들어줘`
**확인** — Claude 가 `.medsec/진단보고_<1차 회차>.zip` 경로를 알려 줍니다. 이 파일을 진단을 요청한 담당자에게 **사내 보안 메일이나 지정된 파일 공유**로 보냅니다. 공개된 곳에는 올리지 마세요.

### 0-7. 조치
1. **고치기** — `MS-xxxxxxxx 조치해줘` 라고 입력합니다.
   - 발견 ID(`MS-` + 8자리)는 보고서 '4.발견 상세'·'10.조치관리대장' 시트의 첫 열에 있습니다.
   - Claude 가 수정안(diff)을 보여 주면 확인하고 `적용해` 라고 답합니다. 직접 고쳐도 됩니다.
   - Claude 는 커밋하지 않으니, 커밋은 평소처럼 직접 합니다.
2. **기록하기** — **1차 회차**의 `조치관리대장.xlsx` 를 엽니다.
   - 엑셀 위쪽에 '편집 사용' 버튼이 보이면 눌러야 입력할 수 있습니다.
   - '10.조치관리대장' 시트의 **노란 칸만** 입력합니다. 나머지 칸은 진단 결과라 잠겨 있습니다.

   | 처리 | 조치구분(목록에서 선택) | 함께 적을 칸 |
   |---|---|---|
   | 고침 | 조치완료 | 조치방식·조치내역·담당자·조치일(YYYY-MM-DD) |
   | 고치지 않음(위험 수용) | 예외요청 | 예외사유·승인자·승인일·만료일 |

   - 빠진 칸은 분홍색으로 표시됩니다.
   - 같은 유형이 많으면 '11.유형별 일괄조치' 시트에 한 번에 적을 수 있습니다. 처리 순서와 기준은 '9.조치기준' 시트에 있습니다.
3. **표지 결재란**(작성·검토·승인)을 채우고 저장합니다.

### 0-8. 재진단과 조치 보고서 제출
1. `다시 진단해서 지난번과 비교해줘` → 새 회차(**재진단 회차**)가 만들어지고, 사라진 발견·남은 발견·새로 생긴 발견을 알려 줍니다.
2. 재진단 회차에 **남은 발견**은 재진단 회차의 `조치관리대장.xlsx` 노란 칸에 처리 내용(대부분 '예외요청' + 사유)을 적습니다.
3. `조치 보고서 제출 파일 만들어줘` → Claude 가 `.medsec/조치보고_<재진단 회차>.zip`(1차 회차 + 재진단 회차)을 만들어 줍니다.

**확인** — 만들어진 zip 을 담당자에게 사내 보안 경로로 보냅니다.

### 0-9. 막혔을 때
| 증상 | 해결 |
|---|---|
| `claude: command not found` | Claude Code 를 설치한 뒤 터미널을 새로 엽니다 |
| `python3: command not found` 또는 3.9 미만 | 0-1 의 설치 명령 |
| 설치 중 내려받기 실패(`github.com` 접속 불가) | 회사망이면 [5장](#5-인터넷-환경별-사용)(도구·DB 반입) |
| `보안 진단해줘` 에 Claude 가 진단 도구를 쓰지 않음 | `claude` 를 프로젝트 루트(0-2)에서 실행했는지, `.claude/skills/medsec-scan/SKILL.md` 가 있는지 확인합니다. `/medsec-scan` 으로 직접 부를 수도 있습니다 |
| `Permission denied` | 명령 앞에 `bash` 를 붙입니다(예: `bash .claude/skills/medsec-scan/bin/…`) |
| 엑셀 칸에 입력이 안 됨 | '편집 사용'을 눌렀는지 확인합니다. 노란 칸만 입력할 수 있습니다 |
| 그 밖의 문제 | [7장 문제 해결](#7-문제-해결) |

---

## 1. 받기와 설치

### 1-0. 준비물
| 항목 | 내용 |
|---|---|
| 운영체제 | macOS 또는 Linux. **Windows 는 WSL(Ubuntu)** 안에서 사용합니다(프로젝트도 WSL 안에 두는 것을 권장) |
| 프로그램 | [Claude Code](https://claude.com/claude-code)(설치·로그인), `python3` 3.9 이상, `git`, `curl`, `unzip` |
| 인터넷 | `github.com`(진단 도구 설치, 한 번), `api.osv.dev`(구성요소 취약점 조회). 막혀 있거나 인터넷이 전혀 없어도 쓸 수 있습니다 → [5장 인터넷 환경별 사용](#5-인터넷-환경별-사용) |

### 1-1. 가장 간단한 설치 — 프로젝트 루트에서 붙여 넣기

> ⚠️ **이 저장소 전체를 프로젝트 안에 받지 마세요.** 프로젝트에는 `skill/medsec-scan` 폴더만 `.claude/skills/` 아래에 들어가야 합니다. 저장소 전체를 넣으면 Claude Code 가 진단 도구를 인식하지 못하고, 진단 도구 자체의 파일까지 프로젝트 소스와 함께 진단돼 보고서가 정확하지 않게 됩니다. 아래 명령은 이 규칙대로 설치합니다.

진단할 프로젝트의 **루트 폴더**(`.git`·`package.json` 등이 있는 최상위 폴더, 이름은 무엇이든 됨)에서 그대로 붙여 넣습니다. 처음 설치와 업데이트 모두 같은 명령이며, 아래 1-2~1-4 를 한 번에 합니다.

```bash
rm -rf /tmp/medsec-scan && git clone --depth 1 https://github.com/dumbow40/medsec-scan.git /tmp/medsec-scan
rm -rf .claude/skills/medsec-scan && mkdir -p .claude/skills && cp -R /tmp/medsec-scan/skill/medsec-scan .claude/skills/
grep -qxF '.medsec/' .gitignore 2>/dev/null || echo '.medsec/' >> .gitignore
bash .claude/skills/medsec-scan/bin/install-tools.sh
```

다른 방법(따로 받아 두고 여러 프로젝트에 복사, git 없이 ZIP 으로 받기)은 아래 1-1-1 을 보세요.

#### 1-1-1. 따로 받아 두기 — 아무 폴더에 한 번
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
| 제출 파일 만들기 | `진단 보고서 제출 파일 만들어줘` · `조치 보고서 제출 파일 만들어줘` (2-4) |
| 설계단계 점검표 | `설계 보안 점검표 작성 도와줘` |
| 인터넷이 막힌 곳 | `취약점 DB 받아줘` · `오프라인 DB 로 진단해줘` (5장) |
| 도구 유효성 확인 | `도구 유효성 확인해줘` — 배포 전에 수행한 규칙 시험 결과와, 설치된 규칙이 시험한 규칙과 같은지 확인(식약처 고시 제14조 근거) |
| 지원 언어 | `지원 언어 알려줘` |

### 2-4. 진단부터 제출까지
진단 결과는 **두 번** 제출합니다. ① 진단 보고서(처음 진단한 결과) ② 조치 보고서(조치한 뒤 재진단한 결과).

**① 진단 → 진단 보고서 제출**
1. `보안 진단해줘` → Claude 가 요약(심각도별 건수, 긴급·높음 목록, 구성요소 업그레이드 기준, 경고)과 결과 폴더 `.medsec/<회차>/` 를 알려 줍니다. 이 회차를 **1차 회차**라고 합니다.
2. `.medsec/<1차 회차>/조치관리대장.xlsx`(공식 제출본)를 열어 확인합니다. 표지 → 대시보드 → 진단결과(1~8) → 조치(9~11) 순서입니다.
3. Claude Code 에 `진단 보고서 제출 파일 만들어줘` 라고 입력하면 1차 회차 폴더를 압축해 경로를 알려 줍니다. 직접 하려면:
   ```bash
   python3 -m zipfile -c ".medsec/진단보고_<1차 회차>.zip" ".medsec/<1차 회차>/"
   ```
4. 만들어진 zip 을 **진단 보고서**로 제출합니다.

**② 조치**
5. 처리 순서와 수용 기준은 '9.조치기준' 시트를 따릅니다.
6. `MS-xxxxxxxx 조치해줘` 로 수정안을 받아 적용하거나 직접 고칩니다. 같은 유형이 많으면 '11.유형별 일괄조치' 시트를 씁니다.
7. **1차 회차의** `조치관리대장.xlsx` → '10.조치관리대장' 시트의 **노란 칸**에 조치 내용을 적습니다.
   - 고친 건: '조치완료' + 조치내역·조치일
   - 고치지 않는 건: '예외요청' + 예외사유·승인자·승인일·만료일
   - 빠진 칸은 분홍색으로 표시됩니다.
8. 표지 결재란(작성·검토·승인)을 채우고 저장합니다.

**③ 재진단 → 조치 보고서 제출**
9. `다시 진단해서 지난번과 비교해줘` → 새 회차(**재진단 회차**)가 만들어지고, 사라진 발견·남은 발견·새로 생긴 발견을 알려 줍니다.
10. 재진단 회차에 **남은 발견**은 재진단 회차의 `조치관리대장.xlsx` 노란 칸에 처리 내용(대부분 '예외요청' + 사유)을 적습니다.
11. `조치 보고서 제출 파일 만들어줘` 라고 입력하면 두 회차 폴더를 함께 압축합니다. 직접 하려면:
    ```bash
    python3 -m zipfile -c ".medsec/조치보고_<재진단 회차>.zip" ".medsec/<1차 회차>/" ".medsec/<재진단 회차>/"
    ```
12. 만들어진 zip 을 **조치 보고서**로 제출합니다. 1차 대장에는 '무엇을 어떻게 고쳤는지'가, 재진단 결과에는 '실제로 해소됐는지'가 담깁니다.

> 재진단 회차의 대장은 새로 만들어지므로 1차에 적은 내용이 자동으로 옮겨지지 않습니다. 그래서 조치 보고서에는 두 회차를 함께 넣습니다.

**제출할 때 지킬 것**
- 결과에는 취약점 위치와 상세가 담겨 있습니다. 사내 보안 메일이나 지정된 파일 공유로만 보내고, GitHub Issues 같은 공개된 곳에는 올리지 마세요.
- 비밀값은 결과 파일 어디에서나(원본 도구 출력 `raw/` 포함) 가려져 저장됩니다(앞 몇 글자만 남김). 그래도 실제 비밀값이 발견됐다면 키를 폐기·재발급하세요(조치가이드 2-6).
- 엑셀에 기입하면 그 파일의 SHA-256 은 `run-manifest.json` 에 적힌 값과 달라집니다. 이는 정상입니다. 나머지 파일은 같아야 합니다(검토 시 무결성 확인).

## 3. 명령줄에서 사용 (Claude Code 없이)

```bash
MS="bash .claude/skills/medsec-scan/bin/medsec-scan"
$MS doctor                                   # 도구 설치 상태
$MS detect                                   # 진단 대상·언어 탐지 결과
$MS run                                      # 전체 진단
$MS run --target backend --domains sast,secrets
$MS run --stack backend=java,spring --stack frontend=vue,typescript
$MS validate                                 # 도구 유효성 확인(배포 전 규칙 시험 결과 + 규칙 일치 확인)
$MS profiles                                 # 지원 언어·프레임워크
```
`run` 은 결과와 관계없이 항상 0 으로 끝납니다(빌드 차단 없음).

설정을 바꾸려면 `.claude/skills/medsec-scan/medsec.example.yml` 을 프로젝트 루트에 `medsec.yml` 로 복사해 고칩니다(보고서에 표시할 프로젝트 이름, 영역 on/off, 대상 폴더·스택, 제외 경로, 보고서 형식).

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

## 5. 인터넷 환경별 사용

### 5-0. 무엇이 인터넷을 쓰나
| 용도 | 접속 대상 | 언제 | 안 되면 |
|---|---|---|---|
| 진단 도구 설치 | `github.com` | 컴퓨터마다 처음 한 번 | 인터넷 되는 PC 에서 설치한 도구 폴더를 가져온다(5-4) |
| 구성요소 취약점 조회 | `api.osv.dev` | 진단할 때마다 | npm 레지스트리로 대체(5-2) 또는 오프라인 DB(5-3) |
| npm 대체 조회 | `registry.npmjs.org` | `api.osv.dev` 가 막혔을 때 | 오프라인 DB(5-3) |
| Claude Code | Anthropic 서비스 | Claude Code 로 쓸 때 | 명령줄로 실행(3장) — 진단 결과는 같다 |

**나머지 진단(소스코드 정적진단·시크릿·Dockerfile/IaC·AI 보안·SBOM 생성)은 도구가 설치돼 있으면 인터넷 없이 실행됩니다.** Syft 업데이트 확인은 끄고, Checkov 는 내려받기 없이(`--skip-download`) 실행합니다.

**접속 확인**(숫자 200·400 등이 나오면 접속됨, 시간 초과·오류면 막힘)
```bash
curl -s -o /dev/null -m 10 -w 'api.osv.dev        %{http_code}\n' -X POST https://api.osv.dev/v1/query -d '{}'
curl -s -o /dev/null -m 10 -w 'registry.npmjs.org %{http_code}\n' https://registry.npmjs.org/
curl -s -o /dev/null -m 10 -w 'github.com         %{http_code}\n' https://github.com/
```

**어느 경로로 조회했는지**는 진단 요약과 보고서(Excel '1.진단개요', HTML 1절)의 **'구성요소 취약점 출처'** 에 적힙니다.

| 출처 표시 | 뜻 |
|---|---|
| `OSV(api.osv.dev)` | 온라인으로 모든 생태계 조회(5-1) |
| `npm 레지스트리 취약점 조회(GitHub Advisory DB, …)` | `api.osv.dev` 가 막혀 npm 구성요소만 대체 조회. 그 외 생태계는 '미점검' 경고(5-2) |
| `OSV 오프라인 DB — npm 2026-11-30 20:33 기준` | 받아 둔 DB 로 조회. 기준 시각이 함께 적힘(5-3·5-4) |

### 5-1. `api.osv.dev` 에 접속되는 경우 (기본)
따로 할 일이 없습니다. 1~2장대로 쓰면 됩니다.

### 5-2. `api.osv.dev` 만 막힌 경우
- 진단은 그대로 끝까지 실행됩니다. **npm·pnpm·yarn 구성요소는 `registry.npmjs.org` 의 취약점 조회로 자동 대체**합니다(`npm audit` 과 같은 출처인 GitHub Advisory DB).
- 그 외 생태계(PyPI·Maven·Go 등) 구성요소는 **'미점검'** 으로 보고서에 경고가 남습니다.
- React·Vite·NestJS 처럼 npm 생태계만 쓰는 프로젝트는 `npm install` 이 되는 환경이면 대체 조회로 충분합니다. 다른 생태계도 쓰면 5-3 의 오프라인 DB 를 쓰세요.
- 방화벽에서 `api.osv.dev` 허용을 요청할 수도 있습니다.

### 5-3. 오프라인 취약점 DB
`api.osv.dev` 대신, 인터넷이 되는 PC·서버에서 OSV 취약점 DB 를 받아 두고 그 DB 로 진단합니다. 진단하는 PC 는 `api.osv.dev`·`registry.npmjs.org` 에 접속할 필요가 없습니다.

```bash
# ① 받기(인터넷 되는 곳). 생태계를 생략하면 --root 프로젝트의 잠금 파일로 판단합니다.
bash .claude/skills/medsec-scan/bin/medsec-scan osv-db update --dir /srv/medsec/osv-db --ecosystems npm,PyPI
# ② 상태(기준 시각·경과 일수)
bash .claude/skills/medsec-scan/bin/medsec-scan osv-db status --dir /srv/medsec/osv-db
# ③ 진단 — 환경변수 또는 medsec.yml 의 sca.osv_db 로 지정
MEDSEC_OSV_DB=/srv/medsec/osv-db bash .claude/skills/medsec-scan/bin/medsec-scan run
```
Claude Code 에서는 `오프라인 DB(/srv/medsec/osv-db)로 보안 진단해줘` 라고 입력합니다.

- **생태계 이름**(대소문자 정확히): `npm` · `PyPI` · `Maven` · `Go` · `NuGet` · `Packagist` · `RubyGems` · `crates.io` · `Pub` · `SwiftURL`
- **주기 실행**: 서버 파일이 바뀌지 않았으면 다시 받지 않으므로 매일 실행해도 됩니다. 예) cron `0 6 * * * bash <스킬 폴더>/bin/medsec-scan osv-db update --dir /srv/medsec/osv-db --ecosystems npm,PyPI` (Windows 는 작업 스케줄러). 받은 폴더를 사내 공유 폴더로 복사해 여러 PC 가 같이 씁니다.
- **크기(2026-11-30 기준)**: npm 약 223MB, PyPI 약 38MB, Go 약 13MB, Maven 약 11MB. 필요한 생태계만 받으세요.
- **보고서 기록**: 출처가 `OSV 오프라인 DB — npm 2026-11-30 20:33 기준` 처럼 DB 기준 시각과 함께 적히고, SHA-256 이 `run-manifest.json` 에 남습니다.
- **경고**: DB 기준 시각이 7일(`sca.osv_db_max_age_days`)보다 오래됐거나, 프로젝트에 필요한 생태계 DB 가 없거나(해당 구성요소 '미점검'), 받은 뒤 파일이 바뀌었으면 보고서에 경고가 표시됩니다.
- **프록시·사내 미러**: 프록시는 `HTTPS_PROXY`, 사내 미러는 `MEDSEC_OSV_DB_URL` 로 지정합니다.
- DB 는 이 저장소·배포본·이미지에 포함하지 않습니다(크기와 출처별 라이선스 — GitHub Advisory CC-BY 4.0 등). 사용하는 곳에서 받습니다.

### 5-4. 인터넷이 전혀 안 되는 환경 (폐쇄망)
**진단 가능합니다.** 인터넷 되는 PC 에서 아래 세 가지를 준비해 반입하고, 폐쇄망 PC 에서는 **명령줄(3장)로 실행**합니다. Claude Code 는 Anthropic 서비스 접속이 필요하므로 폐쇄망에서는 쓸 수 없지만, 진단 결과(Excel·HTML·SBOM·매니페스트)는 Claude Code 로 실행할 때와 같습니다.
> 확인(2026-11-30): 네트워크를 완전히 끊은 컨테이너(`docker run --network none`)에서 5개 진단 영역이 모두 실행되고, 구성요소 취약점이 오프라인 DB 로 온라인 조회와 같은 결과로 나오는 것을 확인했습니다.

**준비물(인터넷 되는 PC 에서) — 반입 폴더 예: `/media/usb/medsec`**

| # | 무엇 | 만드는 법 |
|---|---|---|
| ① | medsec-scan | `git clone https://github.com/dumbow40/medsec-scan.git /media/usb/medsec/medsec-scan` (또는 Download ZIP) |
| ② | 진단 도구 | **폐쇄망 PC 와 같은 OS·CPU**(예: Linux x86_64 / WSL Ubuntu)인 PC 에서<br>`MEDSEC_HOME=/media/usb/medsec/medsec-tools bash /media/usb/medsec/medsec-scan/skill/medsec-scan/bin/install-tools.sh` |
| ③ | 취약점 DB | `bash /media/usb/medsec/medsec-scan/skill/medsec-scan/bin/medsec-scan osv-db update --dir /media/usb/medsec/osv-db --ecosystems npm` |

**폐쇄망 PC 에서**
```bash
# 반입 폴더를 PC 에 복사 (예: ~/medsec)
cp -R /media/usb/medsec ~/medsec

# 프로젝트에 스킬 넣기 (1-2 와 같음)
cd <내 프로젝트 루트>
mkdir -p .claude/skills && cp -R ~/medsec/medsec-scan/skill/medsec-scan .claude/skills/

# 도구 위치·DB 위치 지정 후 확인·진단
export MEDSEC_HOME=~/medsec/medsec-tools
export MEDSEC_OSV_DB=~/medsec/osv-db
bash .claude/skills/medsec-scan/bin/medsec-scan doctor      # 필수 5종 '고정 버전 ✓' 확인
bash .claude/skills/medsec-scan/bin/medsec-scan run         # 결과: .medsec/<회차>/
```
- `MEDSEC_HOME`·`MEDSEC_OSV_DB` 는 셸을 열 때마다 지정하거나 `~/.bashrc` 에 넣습니다. DB 위치는 프로젝트 `medsec.yml` 의 `sca.osv_db` 로 고정할 수도 있습니다.
- **Checkov(선택)** 는 가상환경으로 설치돼 폴더를 옮기면 동작하지 않습니다. 필요하면 폐쇄망 PC 와 **같은 경로**에 설치해 반입하거나 아래 Docker 방법을 쓰세요. 없어도 Dockerfile·compose 는 내장 점검과 Hadolint 로 진단됩니다.
- 갱신: 새 버전·새 DB 가 필요하면 ①·③ 을 다시 받아 반입합니다(DB 기준 시각이 7일이 지나면 보고서에 경고).
- 필요한 것: 폐쇄망 PC 에 `python3` 3.9 이상, `git`(소스 버전·시크릿 이력 점검용).

**Docker 를 쓸 수 있으면** — 도구가 모두 들어 있는 이미지 하나로 반입합니다(Checkov 포함).
```bash
# 인터넷 되는 PC (폐쇄망 PC 와 같은 CPU 종류에서 빌드)
cd /media/usb/medsec/medsec-scan
docker build -f docker/Dockerfile -t medsec-scan:0.1.0 .
docker save medsec-scan:0.1.0 -o /media/usb/medsec/medsec-scan-0.1.0.tar

# 폐쇄망 PC
docker load -i ~/medsec/medsec-scan-0.1.0.tar
cd <내 프로젝트 루트>
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD:/work" -v ~/medsec/osv-db:/osv-db:ro -e MEDSEC_OSV_DB=/osv-db \
  medsec-scan:0.1.0 run
```

---

## 6. CI/CD

진단 이미지 `ghcr.io/dumbow40/medsec-scan` 을 digest 로 고정해 실행합니다(공개 이미지, 토큰 불필요).

> 진단 이미지는 첫 정식 릴리스(v0.1.0) 때 게시됩니다. 그 전에는 1장의 방법으로 PC 에서 실행하거나, 5-4 처럼 이미지를 직접 빌드하세요.

- **GitHub Actions**: `ci/github-actions.yml` 을 진단 대상 저장소의 `.github/workflows/medsec-scan.yml` 로 복사
  - push·PR·매주 월요일 실행, 결과는 Actions 아티팩트로 보관, 빌드를 막지 않음
- 직접 실행: `docker run --rm -v "$PWD:/work" -w /work ghcr.io/dumbow40/medsec-scan@sha256:<digest> run`
- 인터넷이 막힌 CI: DB 폴더를 볼륨으로 붙이고 `-e MEDSEC_OSV_DB=/osv-db` 를 줍니다(5-3).
- GitLab CI·Jenkins 템플릿은 다음 버전(P2)에서 제공합니다.
- CI 에서는 AI 보조 검토가 기본으로 꺼져 있습니다.

---

## 7. 문제 해결

| 증상 | 해결 |
|---|---|
| `Permission denied` | `bash .claude/skills/medsec-scan/bin/medsec-scan …` 처럼 `bash` 로 실행 |
| `opengrep 이 없습니다` | `install-tools.sh` 실행 |
| 보고서에 "OSV 취약점 DB 를 쓰지 못했습니다" | 회사망에서 `api.osv.dev` 가 막힌 경우. npm 구성요소는 npm 레지스트리 취약점 조회로 자동 대체되고, 그 외 생태계(PyPI·Maven 등)는 '미점검'으로 표시됩니다. 방화벽에서 `api.osv.dev` 허용을 요청하거나 **오프라인 취약점 DB(5-3)** 를 쓰세요 |
| "오프라인 취약점 DB 에 PyPI 가 없어 … 미점검" | `osv-db update --ecosystems PyPI` 로 해당 생태계를 받으세요 |
| "오프라인 취약점 DB 기준 시각이 N일 지났습니다" | `osv-db update` 를 다시 실행(주기 실행 확인) |
| 폐쇄망에서 `doctor` 에 도구 '없음' | `MEDSEC_HOME` 이 반입한 도구 폴더를 가리키는지, 같은 OS·CPU 용으로 설치한 도구인지 확인(5-4) |
| `doctor` 에 '버전 미고정' | PATH 의 다른 버전 도구를 쓰는 중. 증적 재현성을 위해 `install-tools.sh` 로 고정 버전 설치 |
| Checkov 설치 실패(Ubuntu) | `sudo apt install python3-venv` 후 재실행 |
| Swift·Dart 신뢰도 낮음 경고 | 분석 엔진의 언어 지원 수준 때문입니다. 코드 검토를 병행하세요 |

---

## 8. 기준과 한계
- 진단 기준: 행정안전부 소프트웨어 보안약점 기준(설계 20·구현 49), 식품의약품안전처 고시 제2025-30호 「디지털의료기기 전자적 침해행위 보안지침」, CWE, OWASP Top 10:2025, OWASP Top 10 for LLM Applications 2025, OWASP ML Security Top 10
- 설계단계 20개 항목은 자동 판정하지 않고 점검표로 제공합니다. 일부 구현 항목은 '수동 확인 필요'로 표시됩니다.
- 동적진단(DAST)·모의해킹은 범위 밖입니다.
- 라이선스: 이 스킬은 Apache License 2.0(`LICENSE`)을 따릅니다. 진단 도구 등 제3자 구성요소 고지는 `THIRD_PARTY_LICENSES.md`·`licenses/` 를 보세요.
