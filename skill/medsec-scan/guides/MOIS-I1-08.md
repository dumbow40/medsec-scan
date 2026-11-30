# 1-8 부적절한 XML 외부 개체 참조(XXE)

## 무엇이 문제인가
XML 파서가 외부 개체(`<!ENTITY x SYSTEM "file:///etc/passwd">`)를 해석하면 서버 파일을 읽거나 내부망을 호출합니다.

## 공격 시나리오
HL7·CDA 같은 의료 XML 문서를 받는 기능에 외부 개체를 넣은 문서를 올리면, 응답이나 오류 메시지에 서버 파일 내용이 섞여 나옵니다.

## 조치 방법
1. 외부 개체·DTD 처리를 끕니다.
   - Node `libxmljs`: `noent: true` 를 쓰지 않습니다(기본값 false 유지), `nonet: true`
   - Python: 표준 `xml` 대신 **defusedxml** 사용
   - Java: `DocumentBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
2. 가능하면 JSON 으로 주고받습니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
libxmljs.parseXml(body, { noent: true });
// 안전
libxmljs.parseXml(body, { noent: false, nonet: true });
```
```python
# 취약: from xml.etree import ElementTree as ET; ET.fromstring(data)
from defusedxml import ElementTree as ET
ET.fromstring(data)
```
```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
```

## 조치 확인
재진단 후 외부 개체를 넣은 XML 이 오류로 거부되는지 확인합니다.

## 참고
- CWE-611: https://cwe.mitre.org/data/definitions/611.html
- OWASP XXE Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
