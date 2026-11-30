# 2-1 적절한 인증 없는 중요 기능 허용

## 무엇이 문제인가
환자 정보 조회·수정·삭제, 관리자 기능 같은 중요 기능에 인증·인가 검사가 없으면 누구나 호출할 수 있습니다.

## 공격 시나리오
프론트엔드 화면에서는 메뉴를 숨겼지만 API `DELETE /patients/:id` 에 Guard 가 없어서, 주소만 알면 로그인 없이 환자 기록을 지울 수 있습니다.

## 조치 방법
1. **기본 차단**: NestJS 전역 Guard(`APP_GUARD`)로 모든 API 에 인증을 걸고, 공개 API 만 `@Public()` 으로 예외 처리합니다.
2. 역할(의사·간호사·관리자)별 인가를 `RolesGuard` 로 추가합니다.
3. 객체 단위 인가: 조회 대상이 **요청자 소속 기관·담당 환자인지** 서비스 계층에서 확인합니다(ID 만 바꿔 다른 환자 조회 방지).

## 취약한 코드 → 안전한 코드
```ts
// 취약: Guard 없음
@Delete(':id') remove(@Param('id') id: string) { return this.svc.remove(id); }

// 안전: 전역 Guard + 공개 API 예외
// app.module.ts
providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }, { provide: APP_GUARD, useClass: RolesGuard }]
// public.decorator.ts
export const Public = () => SetMetadata('isPublic', true);
// 컨트롤러
@Roles('DOCTOR') @Delete(':id')
remove(@Param('id') id: string, @Req() req) { return this.svc.remove(id, req.user); } // 서비스에서 소속 확인
```

## 조치 확인
재진단 후 토큰 없이 호출해 401, 다른 역할로 호출해 403 이 나오는지 확인합니다.

## 참고
- CWE-306: https://cwe.mitre.org/data/definitions/306.html
- NestJS Guards: https://docs.nestjs.com/guards , 인증: https://docs.nestjs.com/security/authentication
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
