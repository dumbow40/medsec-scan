# (행안부 외) 과도한 CORS 허용

## 무엇이 문제인가
`origin: '*'` 또는 요청 Origin 을 그대로 반사하면서 `credentials: true` 를 주면, 아무 웹사이트나 로그인한 사용자의 권한으로 API 를 호출하고 응답(환자 정보)을 읽을 수 있습니다.

## 조치 방법
1. 허용 출처를 **명시 목록**으로 둡니다(운영 웹 주소, 앱 스킴 `capacitor://localhost`, `https://localhost` 등).
2. 쿠키 인증을 쓰지 않으면 `credentials: false` 로 둡니다.
3. 개발용 출처(`http://localhost:5173`)는 개발 환경 설정에서만 추가합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
app.enableCors({ origin: true, credentials: true });

// 안전
const ORIGINS = (process.env.CORS_ORIGINS ?? '').split(',').filter(Boolean);
app.enableCors({ origin: ORIGINS, credentials: true, methods: ['GET', 'POST', 'PATCH', 'DELETE'] });
```

## 조치 확인
재진단 후 허용되지 않은 Origin 헤더로 요청했을 때 `Access-Control-Allow-Origin` 이 오지 않는지 확인합니다.

## 참고
- CWE-942: https://cwe.mitre.org/data/definitions/942.html
- MDN CORS: https://developer.mozilla.org/docs/Web/HTTP/CORS
