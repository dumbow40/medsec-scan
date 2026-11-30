# 2-8 적절하지 않은 난수 값 사용

## 무엇이 문제인가
`Math.random()`, Python `random`, Java `java.util.Random` 은 예측 가능한 의사난수입니다. 인증번호·토큰·비밀번호 재설정 링크·파일명에 쓰면 값을 추측할 수 있습니다.

## 조치 방법
암호학적 난수 생성기를 씁니다.
- Node.js: `crypto.randomInt`, `crypto.randomBytes`, `crypto.randomUUID`
- 브라우저: `crypto.getRandomValues`
- Python: `secrets` 모듈 / Java: `SecureRandom`

## 취약한 코드 → 안전한 코드
```ts
// 취약
const otp = Math.floor(Math.random() * 1_000_000).toString().padStart(6, '0');

// 안전
import { randomInt, randomBytes } from 'node:crypto';
const otp = randomInt(0, 1_000_000).toString().padStart(6, '0');
const resetToken = randomBytes(32).toString('base64url');
```
```python
import secrets
otp = f"{secrets.randbelow(1_000_000):06d}"
```

## 조치 확인
재진단 후 보안 용도 값 생성에 `Math.random` 이 남아 있지 않은지 확인합니다.

## 참고
- CWE-330/338: https://cwe.mitre.org/data/definitions/338.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
