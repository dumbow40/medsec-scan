# medsec-scan

디지털 의료기기(웹·앱) 개발자를 위한 **소스코드 보안 진단 도구**입니다. Claude Code 스킬 폴더 하나를 프로젝트에 넣고 `보안 진단해줘` 라고 입력하면, 다음을 진단하고 식약처 인허가용 증적(Excel 보고서·HTML 보고서·SBOM·실행 매니페스트)을 만듭니다.

- 소스코드 정적진단(행안부 소프트웨어 보안약점 69개 기준)
- 오픈소스 구성요소 취약점과 SBOM
- 시크릿(비밀값 노출)
- Dockerfile·배포 설정
- AI 보안(식약처 고시 제2025-30호 제12조)

진단 결과는 고정 버전 도구가 만들고, Claude 는 실행·요약·보조 검토·(요청 시) 조치 제안만 합니다. Claude 없이 명령줄이나 CI 에서도 같은 진단을 실행할 수 있습니다.

> 개발 단계 자체 진단용입니다. 공공 정보화사업 감리의 공식 소스코드 진단을 대체하지 않으며, 인허가 적합 여부를 판정하지 않습니다.

---

## 빠른 시작 — 내 프로젝트에 설치하고 진단하기 (macOS · Linux · Windows WSL)

> 처음 쓰시면 **[따라 하기(사용 설명서 0장)](skill/medsec-scan/README.md#0-처음-사용하는-분을-위한-따라-하기)** 를 보세요. 준비물 확인부터 제출까지 단계마다 확인할 내용이 있습니다.

**준비물**: [Claude Code](https://claude.com/claude-code)(설치·로그인), `python3` 3.9 이상, `git`, `curl`

**인터넷**: 도구 설치 때 `github.com`, 구성요소 취약점 조회에 `api.osv.dev` 를 씁니다. 막혀 있거나 인터넷이 전혀 없는 환경(폐쇄망)에서도 쓸 수 있습니다 → [사용 설명서 5장](skill/medsec-scan/README.md#5-인터넷-환경별-사용)

> ⚠️ **이 저장소 전체를 프로젝트 안에 받지 마세요.** 프로젝트에는 `skill/medsec-scan` 폴더만 `.claude/skills/` 아래에 들어가야 합니다. 저장소 전체를 넣으면 Claude Code 가 진단 도구를 인식하지 못하고, 진단 도구 자체의 파일까지 프로젝트 소스와 함께 진단돼 보고서가 정확하지 않게 됩니다. 아래 명령은 이 규칙대로 설치합니다.

### ① 설치 — 진단할 프로젝트의 루트 폴더에서 아래를 그대로 붙여 넣기
처음 설치와 업데이트 모두 같은 명령입니다.

```bash
rm -rf /tmp/medsec-scan && git clone --depth 1 https://github.com/dumbow40/medsec-scan.git /tmp/medsec-scan
rm -rf .claude/skills/medsec-scan && mkdir -p .claude/skills && cp -R /tmp/medsec-scan/skill/medsec-scan .claude/skills/
grep -qxF '.medsec/' .gitignore 2>/dev/null || echo '.medsec/' >> .gitignore
bash .claude/skills/medsec-scan/bin/install-tools.sh
```

- **프로젝트 루트**: 진단할 프로젝트의 최상위 폴더(`.git`·`package.json` 등이 있는 곳)입니다. 폴더 이름은 무엇이든 됩니다. 보고서 표지에는 이 폴더 이름이 프로젝트 이름으로 들어갑니다(정식 명칭을 쓰려면 사용 설명서 3장의 `medsec.yml`).
- 1~2번째 줄: 저장소를 임시 폴더에 받아 **스킬 폴더만** `.claude/skills/medsec-scan` 에 넣습니다.
- 3번째 줄: 진단 결과 폴더(`.medsec/`)가 프로젝트 저장소에 커밋되지 않게 `.gitignore` 에 추가합니다.
- 4번째 줄: 진단 도구를 설치합니다(PC 마다 처음 한 번 내려받고, 이미 있으면 확인만 합니다).

### ② 진단과 제출 — 같은 폴더에서 `claude` 를 실행하고 프롬프트에 입력
| 순서 | 입력 | 결과 |
|---|---|---|
| 1 | `보안 진단해줘` | `.medsec/<회차>/` 에 보고서 생성. **`조치관리대장.xlsx`** 가 공식 제출본(표지·대시보드·진단결과·조치관리대장) |
| 2 | `진단 보고서 제출 파일 만들어줘` | 제출용 zip → **진단 보고서 제출** |
| 3 | `MS-xxxxxxxx 조치해줘` | 수정안을 확인하고 승인하면 적용(커밋은 하지 않음). 1차 대장의 노란 칸에 조치 내용 기입 |
| 4 | `다시 진단해서 지난번과 비교해줘` | 재진단 — 사라진·남은·새로 생긴 발견 |
| 5 | `조치 보고서 제출 파일 만들어줘` | 제출용 zip → **조치 보고서 제출** |

자세한 절차는 [사용 설명서 2-4](skill/medsec-scan/README.md#2-4-진단부터-제출까지)에 있습니다.

### 자주 쓰는 프롬프트
| 하고 싶은 것 | 입력 |
|---|---|
| 특정 폴더만 | `backend 폴더만 보안 진단해줘` |
| 스택을 알려 주고 | `backend 는 NestJS, frontend 는 React+Vite 야. 보안 진단해줘` |
| 영역만 | `시크릿만 점검해줘` · `오픈소스 구성요소 취약점만 진단해줘` |
| 발견 설명·조치 | `MS-3f9a12c4 설명해줘` · `MS-3f9a12c4 조치해줘`(수정안 확인 후 승인, 커밋은 안 함) |
| 조치 후 재확인 | `다시 진단해서 지난번과 비교해줘` |
| 인터넷이 막힌 곳 | `취약점 DB 받아줘` · `오프라인 DB 로 진단해줘` |

**자세한 사용법**: [`skill/medsec-scan/README.md`](skill/medsec-scan/README.md)
- 0장: 처음 사용하는 분을 위한 따라 하기
- 1장: 받기·설치
- 2장: 프롬프트 작성법
- 3장: 명령줄 사용
- 4장: 결과물
- 5장: 인터넷 환경별 사용(`api.osv.dev` 차단, 오프라인 DB, 폐쇄망)
- 6장: CI
- 7장: 문제 해결

---

## 저장소 구조
```
skill/medsec-scan/     배포 대상 스킬 폴더 (프로젝트의 .claude/skills/medsec-scan 으로 복사)
                       validation-report.json — 배포 전에 수행한 규칙 시험 결과(시험 코드는 배포하지 않음)
docker/Dockerfile      CI 진단 이미지
scripts/               배포본 생성(package.sh)·라이브러리 동봉·규칙 정리
.github/workflows/     릴리스(태그 push 시 이미지·zip 게시), CodeQL(하네스 코드 정적 분석 — 시험용 취약 코드·샘플·동봉 라이브러리 제외)
licenses/              번들 도구 라이선스 원문
LICENSE, NOTICE        이 저장소의 라이선스(Apache-2.0)와 고지
```

## 문제·제안
[Issues](https://github.com/dumbow40/medsec-scan/issues) 에 남겨 주세요. 진단 결과(`.medsec/`)나 실제 비밀값·취약점 위치는 올리지 마세요.

## 라이선스
이 저장소의 코드·규칙·조치가이드·문서는 **Apache License 2.0**(`LICENSE`)을 따릅니다. Copyright 2026 Noga-DaaS of HEMPA.

진단에 쓰는 외부 도구는 이 저장소에 포함되지 않습니다. 설치 스크립트가 공식 릴리스에서 내려받거나 진단 이미지에 들어갑니다. 각 도구는 원 저작자의 라이선스를 따릅니다(`THIRD_PARTY_LICENSES.md`, `licenses/`). 진단 결과물(`.medsec/`)의 권리는 진단을 수행한 쪽에 있습니다.
