# (행안부 외) 정규식 서비스 거부(ReDoS)

## 무엇이 문제인가
`(a+)+`, `(.*a){10}` 처럼 중첩 반복이 있는 정규식은 특정 입력에서 계산 시간이 기하급수적으로 늘어납니다. Node.js 는 단일 스레드라 한 요청이 서버 전체를 멈춥니다.

## 조치 방법
1. 중첩 반복·겹치는 선택(`(a|a)*`)을 없애도록 정규식을 고칩니다.
2. 검사 전에 입력 길이를 제한합니다.
3. 사용자 입력으로 정규식을 만들지 않습니다(`new RegExp(userInput)` 금지). 필요하면 이스케이프합니다.
4. 복잡한 패턴은 선형 시간 엔진(`re2` 패키지)을 씁니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
const EMAIL = /^([a-zA-Z0-9]+)*@example\.com$/;
new RegExp(req.query.q as string);

// 안전
if (input.length > 254) throw new BadRequestException();
const EMAIL = /^[a-zA-Z0-9._%+-]+@example\.com$/;
const q = String(req.query.q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');   // 이스케이프 후 사용
```

## 조치 확인
재진단 후 같은 발견이 사라졌는지 확인합니다.

## 참고
- CWE-1333: https://cwe.mitre.org/data/definitions/1333.html
- OWASP ReDoS: https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS
