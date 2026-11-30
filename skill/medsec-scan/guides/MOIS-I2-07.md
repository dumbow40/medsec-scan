# 2-7 충분하지 않은 키 길이 사용

## 무엇이 문제인가
RSA 1024비트, 짧은 대칭키처럼 키 길이가 부족하면 계산으로 키를 알아낼 수 있습니다.

## 조치 방법
| 알고리즘 | 최소 길이 |
|---|---|
| RSA | 2048비트 이상(장기 보호 데이터는 3072비트 이상) |
| ECC | P-256 이상 |
| AES | 128비트 이상(256 권장) |
| HMAC(JWT HS256 등) | 해시 출력 길이 이상(256비트 = 32바이트 이상의 무작위 키) |

- 기준: KISA 「암호 알고리즘 및 키 길이 이용 안내서」, NIST SP 800-57 Part 1 — 112비트 보안강도(RSA 2048)는 2030년까지, 2031년부터는 128비트(RSA 3072·P-256) 이상.
- **검증필 암호모듈 주의:** 키 길이를 맞추는 것과, 공공·의료 심사에서 요구될 수 있는 **검증필 암호모듈(KCMVP)** 사용은 별개입니다. 이 진단은 길이·알고리즘만 점검하고 모듈 검증 여부는 판정하지 않습니다(2-4 가이드 참고).

## 취약한 코드 → 안전한 코드
```ts
// 취약
crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
// 안전
crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
// JWT HS256 키는 32바이트 이상 무작위 값: crypto.randomBytes(32).toString('base64')
```

## 조치 확인
재진단 후 키 생성·설정 값이 표의 최소 길이 이상인지 확인합니다. 기존에 발급한 짧은 키는 교체합니다.

## 참고
- CWE-326: https://cwe.mitre.org/data/definitions/326.html
- NIST SP 800-57 Part 1 Rev.5: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
