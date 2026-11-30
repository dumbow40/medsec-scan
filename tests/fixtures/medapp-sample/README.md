# medapp-sample — medsec-scan E2E 시험용 취약 샘플 (실행·배포 금지)

대상 앱과 같은 구성으로 **일부러 취약하게** 만든 시험용 코드다. 모든 비밀값은 가짜다.
- frontend: React + TypeScript + Vite (pnpm), Capacitor 앱
- backend : NestJS + Prisma (npm), Docker, 로컬 LLM(Ollama)로 욕창 이미지 판정
- 기대 탐지 목록: `../../e2e/expected.json`
