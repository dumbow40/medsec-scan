# (행안부 외) AI 추론 자원 무제한 사용 — OWASP LLM10

## 무엇이 문제인가
AI 추론(이미지 판독·LLM 호출)은 GPU·메모리를 많이 씁니다. 요청 크기·횟수·시간 제한이 없으면 소수의 요청으로 추론 서버가 멈추고, 실제 환자 판독이 지연됩니다(서비스 거부·비용 폭증).

## 조치 방법
1. **입력 제한**: 이미지 크기·해상도 상한(예: 10MB, 4096px), 추론 전 축소. LLM 은 입력·출력 토큰 상한(`max_tokens`/`num_predict`).
2. **호출 제한**: 사용자·기관 단위 요청 속도 제한(`@nestjs/throttler`), 동시 추론 수 제한(큐).
3. **시간 제한**: 추론 호출에 타임아웃을 두고, 초과 시 재시도 횟수를 제한합니다.
4. **모니터링**: 추론 지연·실패율을 지표로 남깁니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
const r = await axios.post(`${OLLAMA}/api/generate`, { model, prompt });

// 안전
@Throttle({ default: { limit: 10, ttl: 60_000 } })
async judge(img: Buffer) {
  const small = await sharp(img).resize({ width: 1024, height: 1024, fit: 'inside' }).jpeg().toBuffer();
  return this.queue.run(() => axios.post(`${OLLAMA}/api/generate`,
    { model: this.modelTag, prompt: PROMPT, images: [small.toString('base64')], stream: false,
      options: { num_predict: 512 } },
    { timeout: 30_000 }));   // 동시 실행 수를 제한하는 큐(예: p-limit)
}
```

## 조치 확인
재진단 후 같은 발견이 사라졌는지, 큰 이미지·연속 요청에 429/413 응답이 나오는지 확인합니다.

## 참고
- OWASP Top 10 for LLM Applications 2025 — LLM10 Unbounded Consumption: https://genai.owasp.org/llm-top-10/
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- 식약처 고시 제2025-30호 제12조(인공지능 보안)
