# (행안부 외) 보안 헤더 미적용

## 무엇이 문제인가
CSP·HSTS·X-Content-Type-Options·X-Frame-Options(또는 CSP frame-ancestors) 같은 보안 헤더가 없으면 XSS·클릭재킹·다운그레이드 공격의 피해가 커집니다.

## 조치 방법
1. NestJS/Express 는 **helmet** 을 적용합니다(기본값으로 주요 헤더 설정).
2. CSP 는 서비스에 맞게 허용 출처를 좁힙니다(인라인 스크립트 금지).
3. HTTPS 전용 서비스는 HSTS 를 켭니다.
4. 정적 프론트엔드는 웹 서버(Nginx·CDN) 설정에서 같은 헤더를 붙입니다.

## 취약한 코드 → 안전한 코드
```ts
// main.ts
import helmet from 'helmet';
app.use(helmet({
  contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], imgSrc: ["'self'", 'data:', 'blob:'] } },
  strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true },
}));
```

## 조치 확인
재진단 후 응답 헤더를 확인합니다(예: `curl -I https://<주소>`).

## 참고
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- helmet: https://helmetjs.github.io/
