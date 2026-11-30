# 6-2 제거되지 않고 남은 디버그 코드

## 무엇이 문제인가
개발 중 넣은 디버그 출력·디버그 모드·소스맵이 운영에 남으면 내부 정보와 민감정보가 노출됩니다.

## 대표 사례
- `console.log(user)`, `console.log(token)` — 환자 정보·토큰이 브라우저 콘솔·서버 로그에 남음
- Django/Flask `DEBUG=True`, NestJS `enableDebugMessages`
- Vite `build.sourcemap: true` 로 운영 배포 → 원본 소스(주석 포함)가 그대로 공개
- 운영에 남은 테스트용 우회 코드(`if (process.env.SKIP_AUTH)`)

## 조치 방법
1. 운영 빌드에서 디버그 출력을 제거합니다(로거 레벨로 관리, 민감값은 마스킹).
2. 디버그 모드는 환경 변수로 끄고 기본값을 '꺼짐'으로 둡니다.
3. 소스맵은 운영 서버에 올리지 않습니다. 오류 추적 서비스에만 비공개로 올리려면 `'hidden'` 을 씁니다.
4. 테스트용 우회 코드는 지웁니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
console.log('login', dto);            // 비밀번호 포함
// vite.config.ts: build: { sourcemap: true }

// 안전
this.logger.log({ msg: 'login attempt', userId: dto.email.replace(/(?<=.).(?=[^@]*@)/g, '*') });
// vite.config.ts
build: { sourcemap: process.env.SOURCEMAP === 'hidden' ? 'hidden' : false }
```

## 조치 확인
재진단 후 운영 빌드 결과물(`dist/`)에 `.map` 파일이 없는지, 콘솔 출력에 민감값이 없는지 확인합니다.

## 참고
- CWE-489/532/540: https://cwe.mitre.org/data/definitions/489.html
- Vite build.sourcemap: https://vite.dev/config/build-options
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 캡슐화
