# (행안부 외) 로그 내 민감정보

## 무엇이 문제인가
쿼리 파라미터·요청 본문·토큰을 로그에 남기면, 로그를 보는 사람·로그 저장소 유출로 환자 정보와 인증 정보가 노출됩니다. Prisma `log: ['query']` 와 파라미터 출력도 해당됩니다.

## 조치 방법
1. 운영에서 Prisma 쿼리 로그를 끄거나, 파라미터 없이 남깁니다.
2. 로거에 마스킹 규칙을 둡니다(비밀번호·토큰·주민번호·연락처·이미지 데이터).
3. 로그 보관 기간과 접근 권한을 정합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
new PrismaClient({ log: ['query'] });
prisma.$on('query', e => console.log(e.query, e.params));

// 안전
new PrismaClient({ log: process.env.NODE_ENV === 'production' ? ['warn', 'error'] : ['query'] });
// pino 예: 민감 필드 제거
pino({ redact: ['req.headers.authorization', 'req.body.password', '*.ssn', '*.phone', '*.imageBase64'] });
```

## 조치 확인
재진단 후 운영 로그 설정에 쿼리·파라미터 출력이 없는지 확인합니다.

## 참고
- CWE-532: https://cwe.mitre.org/data/definitions/532.html
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- 「개인정보의 안전성 확보조치 기준」(접속기록 보관·점검)
