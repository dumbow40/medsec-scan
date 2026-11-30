# (행안부 외) 지원 종료(EOL) 런타임 사용

## 무엇이 문제인가
지원이 끝난 런타임(Node.js·Python·OS 이미지)은 새 취약점이 나와도 보안 패치가 나오지 않습니다.

## 조치 방법
1. 지원 중인 LTS 버전으로 올립니다. Node.js 는 LTS(Active·Maintenance) 단계 버전을 씁니다. 지원 여부는 진단 시점의 매핑표(`mappings/reference.yaml` 의 `node_eol`)와 공식 일정표로 확인합니다.
2. Dockerfile `FROM`, `.nvmrc`, `package.json` 의 `engines`, CI 설정의 버전을 함께 바꿉니다.
3. 올린 뒤 테스트·재진단을 수행합니다.

## 예
```dockerfile
# 취약: FROM node:20-alpine   (지원 종료)
FROM node:22-bookworm-slim@sha256:<digest>
```
```json
"engines": { "node": ">=22 <25" }
```

## 조치 확인
재진단(IaC 영역) 후 같은 발견이 사라졌는지 확인합니다.

## 참고
- Node.js 릴리스 일정: https://nodejs.org/en/about/previous-releases
- endoflife.date: https://endoflife.date/nodejs
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- 식약처 고시 제2025-30호 제10조(유지 관리)
