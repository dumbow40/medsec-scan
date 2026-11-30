# 1-12 서버사이드 요청 위조(SSRF)

## 무엇이 문제인가
요청 값으로 받은 URL 을 서버가 호출하면, 공격자가 서버를 통해 내부망·클라우드 메타데이터를 호출합니다.

## 공격 시나리오
- "외부 이미지 URL 로 등록" 기능에 `http://169.254.169.254/latest/meta-data/iam/security-credentials/` 를 넣으면 클라우드 접근 키가 노출됩니다.
- `http://localhost:11434/api/...` 를 넣으면 외부에 공개되지 않은 **로컬 LLM 추론 서버**를 마음대로 호출합니다.

## 조치 방법
1. 호출 대상은 **허용 도메인 목록**으로 제한합니다.
2. DNS 를 해석한 실제 IP 가 사설·루프백·링크로컬 대역(10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, ::1, fc00::/7)이면 거부합니다.
3. 리다이렉트를 따라가지 않게 합니다(axios `maxRedirects: 0`). 따라가야 하면 매 단계 다시 검사합니다.
4. 클라우드는 메타데이터 v2(IMDSv2, 토큰 필수)를 켭니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
const img = await axios.get(dto.imageUrl);

// 안전
const ALLOWED = new Set(['images.example-hospital.kr']);
const u = new URL(dto.imageUrl);
if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) throw new BadRequestException();
const { address } = await dns.promises.lookup(u.hostname);
if (ipaddr.process(address).range() !== 'unicast') throw new BadRequestException(); // ipaddr.js: 사설·루프백·링크로컬 거부
const img = await axios.get(u.toString(), { maxRedirects: 0, timeout: 5000 });
```

## 조치 확인
재진단 후 `http://127.0.0.1`, `http://169.254.169.254` 가 거부되는지 확인합니다.

## 참고
- CWE-918: https://cwe.mitre.org/data/definitions/918.html
- OWASP SSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
