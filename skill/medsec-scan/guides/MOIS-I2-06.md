# 2-6 하드코드된 중요정보

## 무엇이 문제인가
비밀번호·API 키·JWT 서명 키·DB 접속 문자열을 소스코드·설정 파일·Dockerfile 에 적으면, 저장소를 볼 수 있는 사람과 이미지를 받은 사람 모두가 알게 됩니다. git 이력에 한 번 들어가면 파일을 지워도 남습니다.

## 공격 시나리오
- 공개 저장소에 올라간 JWT 서명 키로 관리자 토큰을 위조합니다.
- 프론트엔드의 `VITE_` 변수에 넣은 AI API 키는 빌드 결과(JS)에 그대로 들어가 누구나 봅니다.
- Dockerfile `ENV DB_PASSWORD=...` 는 이미지 레이어에 영구히 남습니다.

## 조치 방법
1. **먼저 키를 폐기·재발급(rotate)** 합니다. 코드에서 지우는 것만으로는 부족합니다(git 이력·배포 이미지에 남음).
2. 비밀값은 실행 환경 변수·시크릿 매니저(AWS Secrets Manager, GCP Secret Manager 등)로 주입합니다.
3. `.env` 는 `.gitignore`·`.dockerignore` 에 넣고, `.env.example` 에는 이름만 둡니다.
4. 프론트엔드에는 비밀값을 두지 않습니다. 외부 API 호출은 백엔드가 대신합니다.
5. Docker 빌드 중 필요한 비밀값은 BuildKit `--secret` 으로 넘깁니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
JwtModule.register({ secret: 'my-super-secret' });

// 안전: 설정 서비스에서 주입(값이 없으면 기동 실패)
JwtModule.registerAsync({
  inject: [ConfigService],
  useFactory: (c: ConfigService) => ({ secret: c.getOrThrow<string>('JWT_SECRET'),
                                       signOptions: { expiresIn: '15m', algorithm: 'HS256' } }),
});
```
```dockerfile
# 취약: ENV JWT_SECRET=abc
# 안전: 실행 시 주입 (docker run -e / 오케스트레이터 시크릿)
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
```

## 조치 확인
재진단(시크릿 영역 포함)에서 같은 발견이 사라졌는지 확인합니다. git 이력에서 발견된 키는 **폐기 여부를 조치내역에 기록**합니다.

## 참고
- CWE-798/259/321: https://cwe.mitre.org/data/definitions/798.html
- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- Vite 환경 변수(`VITE_` 는 클라이언트에 노출): https://vite.dev/guide/env-and-mode
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
