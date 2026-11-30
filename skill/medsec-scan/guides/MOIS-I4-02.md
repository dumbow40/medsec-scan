# 4-2 오류상황 대응 부재

## 무엇이 문제인가
`catch` 블록을 비워 두거나 오류를 무시하면, 인증 실패·저장 실패 같은 상황이 정상 처리로 이어집니다. 의료 데이터에서는 저장 실패를 모른 채 "저장됨"으로 표시하는 결과가 됩니다.

## 조치 방법
1. 빈 `catch` 를 두지 않습니다. 처리할 수 없으면 다시 던지고, 처리했다면 로그와 사용자 안내를 남깁니다.
2. 보안 검사(서명 검증·권한 확인)에서 예외가 나면 **거부(fail-closed)** 로 처리합니다.
3. Promise 는 `await` 하거나 `.catch` 를 붙여 처리되지 않은 거부가 없게 합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
try { await this.storage.save(img); } catch (e) {}
return { ok: true };

// 안전
try {
  await this.storage.save(img);
} catch (e) {
  this.logger.error({ msg: 'wound image save failed', err: (e as Error).message });
  throw new ServiceUnavailableException('이미지를 저장하지 못했습니다. 다시 시도하세요.');
}
return { ok: true };
```

## 조치 확인
재진단 후 같은 발견이 사라졌는지 확인합니다.

## 참고
- CWE-390: https://cwe.mitre.org/data/definitions/390.html
- OWASP Top 10:2025 A10 Mishandling of Exceptional Conditions
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 에러처리
