# 1-15 보안기능 결정에 사용되는 부적절한 입력값

## 무엇이 문제인가
권한·역할·가격처럼 보안 판단에 쓰는 값을 요청 본문에서 그대로 받으면, 사용자가 값을 바꿔 권한을 얻습니다. 요청 객체를 통째로 DB 에 저장하는 것(대량 할당)도 같은 문제입니다.

## 공격 시나리오
회원정보 수정 요청에 `"role": "ADMIN"` 이나 `"isAdmin": true` 를 추가하면, `prisma.user.update({ data: dto })` 가 그대로 저장해 관리자가 됩니다.

## 조치 방법
1. 역할·사용자 ID 는 **인증 토큰(서버 세션)** 에서 꺼냅니다. 요청 본문 값으로 판단하지 않습니다.
2. NestJS 전역 `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })` 로 DTO 에 없는 필드를 막습니다.
3. DB 저장 시 허용 필드만 골라 넘깁니다(`data: dto` 금지).

## 취약한 코드 → 안전한 코드
```ts
// 취약
if (dto.isAdmin) return this.adminService.grantAll();
await this.prisma.user.update({ where: { id }, data: dto });

// 안전
// main.ts
app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));
// 컨트롤러: 권한은 토큰에서
@Roles('ADMIN') @UseGuards(JwtAuthGuard, RolesGuard)
grant(@Req() req) { return this.adminService.grantAll(req.user.sub); }
// 저장: 허용 필드만
await this.prisma.user.update({ where: { id: req.user.sub }, data: { name: dto.name, phone: dto.phone } });
```

## 조치 확인
재진단 후 요청에 `role`·`isAdmin` 을 넣어 400 응답이 나오는지 확인합니다.

## 참고
- CWE-807: https://cwe.mitre.org/data/definitions/807.html, CWE-915(대량 할당)
- NestJS Validation: https://docs.nestjs.com/techniques/validation
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
