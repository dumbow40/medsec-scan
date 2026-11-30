# 1-9 XML 삽입(XPath 삽입)

## 무엇이 문제인가
요청 값을 XPath 식에 이어 붙이면 `' or '1'='1` 같은 값으로 조회 조건이 바뀝니다.

## 공격 시나리오
XML 로 관리하는 사용자 목록을 `//user[name='${id}' and pw='${pw}']` 로 찾으면, 비밀번호 없이 로그인이 됩니다.

## 조치 방법
1. XPath 변수(파라미터) 기능을 써서 값과 식을 분리합니다.
2. 변수 기능이 없으면 허용 문자(영숫자 등)만 통과시키고 따옴표를 거부합니다.
3. 인증 정보는 XML 대신 DB·인증 서비스로 관리합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
xpath.select(`//user[name='${id}']`, doc);

// 안전: 변수 바인딩(xpath 패키지의 parse().select 사용)
xpath.parse('//user[name=$id]').select({ node: doc, variables: { id } });
```

## 조치 확인
재진단 후 `' or '1'='1` 값으로 조회 결과가 나오지 않는지 확인합니다.

## 참고
- CWE-643: https://cwe.mitre.org/data/definitions/643.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
