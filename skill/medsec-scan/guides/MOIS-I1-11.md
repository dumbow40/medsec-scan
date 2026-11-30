# 1-11 크로스사이트 요청 위조(CSRF)

## 무엇이 문제인가
쿠키로 인증하는 서비스에서 CSRF 방어가 없으면, 사용자가 다른 사이트를 보는 동안 그 사이트가 우리 서비스에 요청을 보내 사용자 권한으로 처리됩니다.

## 공격 시나리오
의료진이 로그인한 상태에서 악성 페이지를 열면, 숨은 폼이 `POST /patients/123/delete` 를 보내 환자 기록이 삭제됩니다.

## 조치 방법
1. 쿠키 인증이면 **CSRF 토큰**(동기화 토큰 또는 double-submit)과 쿠키 `SameSite=Lax` 이상을 함께 씁니다.
2. Spring Security 의 `csrf().disable()`, Rails `skip_before_action :verify_authenticity_token` 은 API 전용(헤더 Bearer 토큰 인증)인 경우에만 씁니다.
3. `Authorization: Bearer` 헤더 인증만 쓰는 API 는 브라우저가 자동으로 붙이지 않으므로 CSRF 위험이 낮습니다. 대신 토큰 저장 위치를 점검합니다(2-5 가이드).
4. 상태를 바꾸는 요청은 GET 으로 만들지 않습니다.

## 취약한 코드 → 안전한 코드
```java
// 취약(쿠키 세션 사용 중)
http.csrf().disable();
// 안전
http.csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));
```
```ts
// Express/NestJS 쿠키 세션: SameSite + CSRF 토큰(예: csrf-csrf 패키지의 double-submit)
res.cookie('sid', sid, { httpOnly: true, secure: true, sameSite: 'lax' });
```

## 조치 확인
재진단 후 다른 출처의 폼에서 보낸 요청이 403 으로 거부되는지 확인합니다.

## 참고
- CWE-352: https://cwe.mitre.org/data/definitions/352.html
- OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
