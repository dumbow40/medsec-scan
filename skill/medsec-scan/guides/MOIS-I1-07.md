# 1-7 신뢰되지 않은 URL주소로 자동접속 연결

## 무엇이 문제인가
요청 값으로 받은 주소로 그대로 이동(redirect)시키면, 정상 도메인을 거쳐 피싱 사이트로 보낼 수 있습니다(오픈 리다이렉트). 앱(WebView·Capacitor)이 임의 주소를 열도록 허용해도 같은 문제가 생깁니다.

## 공격 시나리오
`https://우리병원앱/login?next=https://evil.example` 링크를 문자로 보내면, 사용자는 정상 로그인 뒤 가짜 페이지로 이동해 다시 비밀번호를 입력합니다.

## 조치 방법
1. 이동 대상은 **내부 상대 경로만** 허용하거나, 허용 도메인 목록으로 검사합니다.
2. `//evil.com`, `/\evil.com`, `https:` 로 시작하는 값은 거부합니다.
3. Capacitor `server.allowNavigation`, Android/iOS WebView 의 허용 도메인을 필요한 것만 둡니다(와일드카드 `*` 금지).

## 취약한 코드 → 안전한 코드
```ts
// 취약
return res.redirect(req.query.next as string);

// 안전: 내부 경로만
const next = String(req.query.next ?? '/');
const safe = next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\') ? next : '/';
return res.redirect(safe);
```
```ts
// capacitor.config.ts — 취약: allowNavigation: ['*']
server: { allowNavigation: ['api.example-hospital.kr'] }
```

## 조치 확인
재진단 후 `next=https://example.org`, `next=//example.org` 가 첫 화면으로 돌아가는지 확인합니다.

## 참고
- CWE-601: https://cwe.mitre.org/data/definitions/601.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021), KISA 「JavaScript 시큐어코딩 가이드」(2022)
