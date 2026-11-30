# 2-14 솔트 없이 일방향 해쉬 함수 사용

## 무엇이 문제인가
비밀번호를 솔트 없이 해시하면 같은 비밀번호는 같은 해시가 되어, 미리 계산한 표(레인보우 테이블)로 한꺼번에 복원됩니다. SHA-256 처럼 빠른 해시는 솔트가 있어도 대입 공격에 약합니다.

## 조치 방법
비밀번호 전용 함수(**Argon2id, bcrypt, scrypt**)를 씁니다. 이 함수들은 솔트를 자동으로 만들고 계산 비용을 조절할 수 있습니다. 비밀번호가 아닌 값(예: 이메일로 조회용 색인)을 해시할 때는 비밀 키를 쓰는 HMAC-SHA256 을 씁니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
const hash = crypto.createHash('sha256').update(password).digest('hex');

// 안전
import bcrypt from 'bcrypt';
const hash = await bcrypt.hash(password, 12);
const ok = await bcrypt.compare(input, hash);
```

## 조치 확인
재진단 후 비밀번호 해시 코드가 바뀌었는지 확인하고, 기존 해시는 다음 로그인 때 새 방식으로 다시 저장합니다.

## 참고
- CWE-759: https://cwe.mitre.org/data/definitions/759.html
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
