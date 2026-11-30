# 2-12 사용자 하드디스크에 저장되는 쿠키를 통한 정보 노출

## 무엇이 문제인가
민감정보를 쿠키에 넣거나, 인증 쿠키에 `HttpOnly`·`Secure`·`SameSite` 속성이 없거나, 만료가 너무 길면 쿠키가 탈취·재사용됩니다.

## 조치 방법
1. 쿠키에는 세션 ID·토큰만 두고 개인정보·건강정보를 넣지 않습니다.
2. 인증 쿠키는 `HttpOnly`(스크립트 접근 차단), `Secure`(HTTPS 전용), `SameSite=Lax/Strict` 를 지정합니다.
3. 만료(`maxAge`)를 짧게 두고, 로그아웃 시 서버에서도 무효화합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
res.cookie('session', token, { maxAge: 365 * 24 * 3600 * 1000 });

// 안전
res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 30 * 60 * 1000, path: '/' });
```

## 조치 확인
재진단 후 브라우저 개발자 도구에서 쿠키 속성(HttpOnly·Secure·SameSite)을 확인합니다.

## 참고
- CWE-539/614/1004: https://cwe.mitre.org/data/definitions/1004.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
