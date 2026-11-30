# 2-16 반복된 인증시도 제한 기능 부재

## 무엇이 문제인가
로그인·인증번호 확인에 시도 횟수 제한이 없으면 비밀번호 대입, 6자리 인증번호 전수 대입이 가능합니다.

## 조치 방법
1. 로그인·OTP 검증 API 에 요청 속도 제한(예: 분당 5회)을 둡니다. NestJS 는 `@nestjs/throttler`.
2. 계정 단위로 연속 실패 시 잠금 또는 점증 지연을 둡니다(IP 제한만으로는 분산 공격을 못 막음).
3. 인증번호는 유효시간(예: 3분)과 최대 시도 횟수를 둡니다.
4. 실패 이벤트를 로그로 남겨 이상 징후를 탐지합니다.

## 취약한 코드 → 안전한 코드
```ts
// app.module.ts
imports: [ThrottlerModule.forRoot([{ ttl: 60_000, limit: 100 }])],
providers: [{ provide: APP_GUARD, useClass: ThrottlerGuard }],

// auth.controller.ts — 로그인은 더 엄격하게
@Throttle({ default: { limit: 5, ttl: 60_000 } })
@Post('login') login(@Body() dto: LoginDto) { return this.auth.login(dto); }
```

## 조치 확인
재진단 후 같은 계정으로 연속 실패 시 429 응답 또는 잠금이 되는지 확인합니다.

## 참고
- CWE-307: https://cwe.mitre.org/data/definitions/307.html
- NestJS Rate Limiting: https://docs.nestjs.com/security/rate-limiting
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
