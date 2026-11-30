# 1-10 LDAP 삽입

## 무엇이 문제인가
요청 값을 LDAP 필터 문자열에 이어 붙이면 `*`, `)(` 같은 특수문자로 검색 조건이 바뀝니다.

## 공격 시나리오
병원 AD 연동 로그인에서 `(uid=${user})` 에 `*)(uid=*` 를 넣으면 전체 계정이 조회되거나 인증 검사가 우회됩니다.

## 조치 방법
1. 필터에 넣는 값은 RFC 4515 규칙으로 `* ( ) \ NUL` 을 이스케이프합니다(`*` → `\2a`, `(` → `\28`, `)` → `\29`, `\` → `\5c`).
2. 아이디 형식을 허용 문자(영숫자·`.`·`-`)로 먼저 검증합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
client.search(base, { filter: `(uid=${user})` }, cb);

// 안전: RFC 4515 이스케이프 후 사용
const esc = (v: string) => v.replace(/[\\*()\0]/g, c => '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'));
client.search(base, { filter: `(uid=${esc(user)})` }, cb);
```

## 조치 확인
재진단 후 `*` 를 넣어 여러 계정이 조회되지 않는지 확인합니다.

## 참고
- CWE-90: https://cwe.mitre.org/data/definitions/90.html
- RFC 4515(LDAP 검색 필터 문자열 표현)
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
