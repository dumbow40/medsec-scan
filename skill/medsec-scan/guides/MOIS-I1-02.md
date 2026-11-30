# 1-2 코드 삽입

## 무엇이 문제인가
`eval`, `new Function`, `vm.runInContext`, Python `eval/exec` 에 외부 값을 넘기면 그 값이 프로그램 코드로 실행됩니다.

## 공격 시나리오
계산식·필터 조건을 문자열로 받아 `eval` 하는 기능에 `require('child_process').execSync('cat /etc/passwd')` 를 넣으면 서버 명령이 실행됩니다. Node.js 의 `vm` 모듈은 보안 경계가 아니므로(공식 문서 명시) 격리 수단이 되지 못합니다.

## 조치 방법
1. 동적 코드 실행 함수를 쓰지 않습니다. 필요한 연산은 함수 표(맵)로 미리 정의하고 이름만 고르게 합니다.
2. JSON 해석은 `JSON.parse`, 수식은 전용 파서(예: 허용 연산만 지원하는 라이브러리)를 씁니다.
3. 불가피하면 별도 프로세스·컨테이너에서 권한 없이 실행하고 입력을 허용 목록으로 검증합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
const result = eval(req.body.expression);

// 안전: 허용된 연산만 매핑
const OPS = { sum: (a: number, b: number) => a + b, max: Math.max } as const;
const op = OPS[req.body.op as keyof typeof OPS];
if (!op) throw new BadRequestException('지원하지 않는 연산');
const result = op(Number(req.body.a), Number(req.body.b));
```

## 조치 확인
재진단에서 같은 발견 ID 가 사라졌는지 확인하고, 동적 실행이 남아 있지 않은지 `eval(`·`new Function(` 으로 검색합니다.

## 참고
- CWE-94/95: https://cwe.mitre.org/data/definitions/94.html
- Node.js vm 모듈 경고: https://nodejs.org/api/vm.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021), KISA 「JavaScript 시큐어코딩 가이드」(2022)
