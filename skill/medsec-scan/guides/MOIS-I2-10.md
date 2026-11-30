# 2-10 부적절한 전자서명 확인

## 무엇이 문제인가
JWT 를 `jwt.decode` 로 읽기만 하고 서명을 검증하지 않거나, 만료 검사를 끄거나(`ignoreExpiration: true`), 허용 알고리즘을 지정하지 않으면 위조·만료 토큰이 통과합니다.

## 공격 시나리오
페이로드의 `role` 을 `ADMIN` 으로 바꾼 토큰을 보내면 `decode` 만 하는 코드는 관리자로 인식합니다. `alg: none` 이나 RS256 공개키를 HS256 비밀키로 쓰게 만드는 알고리즘 혼동 공격도 있습니다.

## 조치 방법
1. 항상 `jwt.verify` 로 서명을 검증하고 `algorithms` 를 명시합니다.
2. 만료(`exp`) 검사를 끄지 않습니다. 액세스 토큰은 짧게(예: 15분) 둡니다.
3. `issuer`·`audience` 를 함께 검증합니다.
4. NestJS Passport JWT: `ignoreExpiration: false`, `algorithms` 지정.
5. 모델 파일·업데이트 패키지 같은 코드 서명도 검증 후 사용합니다(2-15 가이드).

## 취약한 코드 → 안전한 코드
```ts
// 취약
const payload = jwt.decode(token) as any;
// 취약
super({ jwtFromRequest, secretOrKey, ignoreExpiration: true });

// 안전
const payload = jwt.verify(token, key, { algorithms: ['HS256'], issuer: 'medapp', audience: 'medapp-api' });
// 안전(Passport)
super({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), secretOrKey: cfg.getOrThrow('JWT_SECRET'),
        ignoreExpiration: false, algorithms: ['HS256'], issuer: 'medapp', audience: 'medapp-api' });
```

## 조치 확인
재진단 후 서명을 바꾼 토큰·만료된 토큰으로 401 이 나오는지 확인합니다.

## 참고
- CWE-347: https://cwe.mitre.org/data/definitions/347.html
- OWASP JWT Cheat Sheet(Java 예시 중심이나 검증 원칙은 공통): https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
