# 2-11 부적절한 인증서 유효성 검증

## 무엇이 문제인가
TLS 인증서 검증을 끄면(`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, Python `verify=False`) 암호화는 되지만 상대가 진짜 서버인지 확인하지 않아 중간자 공격에 그대로 노출됩니다.

## 공격 시나리오
같은 Wi-Fi 의 공격자가 가짜 인증서로 백엔드↔AI 추론 서버, 앱↔API 통신을 가로채 환자 이미지와 토큰을 봅니다.

## 조치 방법
1. 검증을 끄는 설정을 모두 제거합니다(개발용이라도 코드에 남기지 않음).
2. 사설 인증서를 쓰는 내부 서버는 그 CA 인증서를 `ca` 옵션(또는 `NODE_EXTRA_CA_CERTS`)으로 신뢰시킵니다.
3. 앱은 필요 시 인증서 고정(pinning)을 검토합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
new https.Agent({ rejectUnauthorized: false });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// 안전: 사설 CA 를 명시적으로 신뢰
new https.Agent({ ca: fs.readFileSync('/etc/ssl/internal-ca.pem') });
```
```python
# 취약: requests.get(url, verify=False)
requests.get(url, verify="/etc/ssl/internal-ca.pem")
```

## 조치 확인
재진단 후 검증 비활성화 설정이 남아 있지 않은지, 배포 환경 변수에 `NODE_TLS_REJECT_UNAUTHORIZED` 가 없는지 확인합니다.

## 참고
- CWE-295: https://cwe.mitre.org/data/definitions/295.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
