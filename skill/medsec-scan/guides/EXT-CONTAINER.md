# (행안부 외) 컨테이너·배포 설정 취약점

## 무엇이 문제인가
Dockerfile·docker-compose 설정이 느슨하면 컨테이너 탈출, 비밀값 노출, 내부 서비스 외부 공개로 이어집니다.

## 점검 항목과 조치
| 항목 | 조치 |
|---|---|
| 베이스 이미지 태그 미고정 | `node:22-bookworm-slim@sha256:...` 처럼 digest 고정 |
| root 실행 | `USER node` 등 비root 사용자(2-3 가이드) |
| ENV/ARG 비밀값 | 실행 시 주입·BuildKit secret(2-6 가이드) |
| `.dockerignore` 없음 | `.env*`, `.git`, `node_modules` 제외 |
| HEALTHCHECK 없음 | 상태 확인 명령 추가(오케스트레이터가 비정상 컨테이너 교체) |
| `privileged: true` | 제거. 필요한 권한만 `cap_add` |
| DB·추론 서버 포트 외부 공개 | `ports` 대신 내부 네트워크, 필요 시 `127.0.0.1:` 바인딩 |
| 패키지 설치 후 캐시 잔존 | `npm ci --omit=dev`, 멀티 스테이지 빌드 |

## 안전한 예
```dockerfile
FROM node:22-bookworm-slim@sha256:<digest> AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim@sha256:<digest>
WORKDIR /app
COPY --from=build --chown=node:node /app/dist ./dist
COPY --from=build --chown=node:node /app/node_modules ./node_modules
USER node
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/main.js"]
```
```yaml
# docker-compose.yml — DB 는 외부에 열지 않음
services:
  db:
    image: postgres:17@sha256:<digest>
    expose: ["5432"]          # ports: ["5432:5432"] 금지
```

## 조치 확인
재진단(IaC 영역) 후 같은 발견이 사라졌는지 확인합니다.

## 참고
- Docker 빌드 모범사례: https://docs.docker.com/build/building/best-practices/
- CIS Docker Benchmark, Hadolint 규칙: https://github.com/hadolint/hadolint#rules
- 식약처 고시 제2025-30호 제6조(기술적 보안)
