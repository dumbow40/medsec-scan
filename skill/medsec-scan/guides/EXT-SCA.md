# (행안부 외) 취약한 오픈소스 구성요소

## 무엇이 문제인가
알려진 취약점(CVE·GHSA)이 있는 라이브러리 버전을 쓰면, 공개된 공격 방법이 그대로 적용됩니다. 간접 의존성(라이브러리가 끌어오는 라이브러리)도 같습니다.

## 조치 방법
1. 보고서 5-2절의 **참고 업그레이드 기준** 이상으로 올립니다.
   - 직접 의존성: `npm install <패키지>@<버전>` / `pnpm up <패키지>@<버전>`
   - 간접 의존성: 상위 패키지를 먼저 올리고, 안 되면 버전을 강제합니다.
     - npm: `package.json` 의 `"overrides": { "<패키지>": "<버전>" }`
     - pnpm: `"pnpm": { "overrides": { "<패키지>": "<버전>" } }`
2. 잠금 파일(`package-lock.json`·`pnpm-lock.yaml`)을 함께 커밋합니다.
3. 메이저 버전이 바뀌면 변경 사항(breaking change)을 확인하고 테스트합니다.
4. 수정 버전이 없으면 사용하는 기능이 취약점에 해당하는지 검토하고, 대체 라이브러리 또는 완화책을 적용한 뒤 **예외 요청**(사유·승인자·만료일)으로 관리합니다.
5. 주기적으로(예: 주 1회) 재점검합니다. 새 취약점은 코드 변경이 없어도 생깁니다.

## 조치 확인
업그레이드 후 재진단(`medsec-scan run --domains sca`)에서 해당 묶음 ID 가 사라졌는지 확인합니다. '참고 업그레이드 기준'은 이번에 확인된 취약 범위만으로 계산한 값이므로, 올린 버전에 다른 취약점이 있는지 재진단으로 확인해야 합니다.

## 참고
- OWASP Top 10:2025 A03 Software Supply Chain Failures
- npm overrides: https://docs.npmjs.com/cli/configuring-npm/package-json#overrides
- pnpm overrides: https://pnpm.io/package_json#pnpmoverrides
- 식약처 고시 제2025-30호 제10조(유지 관리), 제16조(SBOM)
