# 4-1 오류 메시지 정보노출

## 무엇이 문제인가
예외의 스택 트레이스·SQL 문·내부 경로·라이브러리 버전을 응답에 그대로 보내면 공격자가 내부 구조를 파악합니다.

## 조치 방법
1. 사용자에게는 일반 메시지와 추적용 ID 만 보내고, 상세 내용은 서버 로그에 남깁니다.
2. NestJS 는 전역 예외 필터로 응답 형식을 통일합니다. Express 는 운영에서 `NODE_ENV=production` 으로 기본 오류 페이지의 스택 출력을 끕니다.
3. 로그에도 비밀번호·토큰·환자 정보는 남기지 않습니다(EXT-LOGGING 가이드).

## 취약한 코드 → 안전한 코드
```ts
// 취약
catch (e) { return res.status(500).json({ error: e.message, stack: e.stack }); }

// 안전: 전역 예외 필터
@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  private readonly log = new Logger('Exception');
  catch(e: unknown, host: ArgumentsHost) {
    const res = host.switchToHttp().getResponse();
    const status = e instanceof HttpException ? e.getStatus() : 500;
    const traceId = randomUUID();
    this.log.error({ traceId, err: e instanceof Error ? e.stack : String(e) });
    res.status(status).json({ message: status === 500 ? '처리 중 오류가 발생했습니다.' : (e as HttpException).message, traceId });
  }
}
```

## 조치 확인
재진단 후 일부러 오류를 일으켜 응답에 스택·SQL·경로가 없는지 확인합니다.

## 참고
- CWE-209: https://cwe.mitre.org/data/definitions/209.html
- NestJS Exception filters: https://docs.nestjs.com/exception-filters
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 에러처리
