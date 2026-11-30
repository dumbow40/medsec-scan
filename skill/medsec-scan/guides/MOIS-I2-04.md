# 2-4 취약한 암호화 알고리즘 사용

## 무엇이 문제인가
MD5·SHA-1·DES·3DES·RC4, AES-ECB 모드는 충돌·복호 공격이 알려져 있어 데이터 보호 수단이 되지 못합니다. 비밀번호를 빠른 해시(MD5·SHA-256 단독)로 저장하는 것도 이 항목입니다.

## 공격 시나리오
DB 가 유출되면 MD5 로 저장된 비밀번호는 사전·GPU 대입으로 대부분 복원됩니다. ECB 로 암호화한 이미지는 같은 블록이 같은 암호문이 되어 윤곽이 드러납니다.

## 조치 방법
| 용도 | 권장 |
|---|---|
| 대칭 암호 | AES-256-GCM(인증 암호), 매번 새 IV(12바이트 난수) |
| 해시(무결성) | SHA-256 이상 |
| 비밀번호 저장 | Argon2id, bcrypt(비용 12 이상), scrypt |
| 서명·키 교환 | RSA 2048 이상 또는 ECDSA P-256 이상(2-7 가이드) |

KISA 「암호 알고리즘 및 키 길이 이용 안내서」와 국내 검증필 암호모듈 기준을 함께 확인합니다.

> **검증필 암호모듈 주의.** 공공·의료 분야 납품이나 인허가 심사에서는 '안전한 알고리즘을 썼는가'와 별도로 **국가정보원 검증필 암호모듈(KCMVP)을 썼는가**가 쟁점이 될 수 있습니다. 같은 AES-256-GCM 이라도 Node.js `crypto`(OpenSSL)처럼 검증받지 않은 모듈로 구현하면 요구를 충족하지 못한다고 볼 수 있습니다. 이 진단은 **알고리즘·키 길이·운영 모드만** 점검하며 모듈의 검증 여부는 판정하지 않습니다. 적용 대상인지 여부와 모듈 선택은 과제 요구사항·심사기관 확인이 필요합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
crypto.createHash('md5').update(pw).digest('hex');
crypto.createCipheriv('aes-128-ecb', key, null);

// 안전: 비밀번호
import argon2 from 'argon2';
const hash = await argon2.hash(pw, { type: argon2.argon2id });
// 안전: 데이터 암호화(AES-256-GCM)
const iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', key32, iv);
const enc = Buffer.concat([c.update(plain), c.final()]);
const tag = c.getAuthTag();        // iv·tag 를 암호문과 함께 저장
```

## 조치 확인
재진단 후 `md5`, `sha1`, `des`, `ecb`, `rc4` 사용이 남아 있지 않은지 확인합니다. 이미 MD5 로 저장된 비밀번호는 다음 로그인 때 새 방식으로 다시 저장합니다.

## 참고
- CWE-327/328/916: https://cwe.mitre.org/data/definitions/327.html
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
