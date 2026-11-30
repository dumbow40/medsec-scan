# (행안부 외) AI 출력값 검증 없이 사용 — OWASP LLM05

## 무엇이 문제인가
AI 출력은 신뢰할 수 없는 입력과 같습니다. 출력을 HTML 로 렌더링하거나, 명령·쿼리에 넣거나, 형식 검증 없이 판정 결과로 저장하면 XSS·인젝션·잘못된 판정 저장으로 이어집니다.

## 공격 시나리오
- 이미지 안에 적힌 문구(프롬프트 인젝션)로 모델이 `<script>` 가 섞인 설명을 출력 → 의료진 화면에서 실행
- 모델이 형식을 벗어난 값(단계 "5", 확률 "high")을 내면 그대로 저장되어 통계·알림이 틀어짐

## 조치 방법
1. 출력 형식을 JSON 스키마로 정하고 **검증(zod·class-validator)** 후에만 사용합니다. 실패 시 재시도 또는 "판독 불가" 처리.
2. 화면에는 텍스트로 출력합니다(HTML 렌더링 금지, 1-4 가이드).
3. 출력으로 코드·쿼리·셸을 실행하지 않습니다.
4. 판정 결과에 **모델 이름·버전(revision)·시각**을 함께 저장해 추적합니다.
5. AI 판정은 의료진 확인 전 '보조 정보'로 표시합니다(사용 목적·인허가 범위에 맞게).

## 취약한 코드 → 안전한 코드
```ts
// 취약
const text = r.data.response;
await this.prisma.judgement.create({ data: { woundId, stage: JSON.parse(text).stage } });

// 안전
const Out = z.object({ stage: z.enum(['1', '2', '3', '4', 'unstageable', 'dti']), confidence: z.number().min(0).max(1),
                       note: z.string().max(500) });
const parsed = Out.safeParse(JSON.parse(text));
if (!parsed.success) return this.markUnreadable(woundId);
await this.prisma.judgement.create({ data: { woundId, ...parsed.data, model: this.modelTag, modelRevision: this.modelRev } });
```

## 조치 확인
재진단 후 같은 발견이 사라졌는지, 형식이 틀린 출력이 저장되지 않는지 확인합니다.

## 참고
- OWASP Top 10 for LLM Applications 2025 — LLM05 Improper Output Handling: https://genai.owasp.org/llm-top-10/
- OWASP ML Security Top 10 ML09(Output Integrity Attack)
- 식약처 고시 제2025-30호 제12조(인공지능 보안)
