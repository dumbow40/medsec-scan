// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
// (vite.config.* 경로 한정 규칙은 시험 규약상 이 파일에서 검증하지 않고 E2E 샘플에서 검증한다)

export async function callAi(prompt: string) {
  // ruleid: medsec.vite.secret-in-client-env
  const key = import.meta.env.VITE_OPENAI_API_KEY;
  // ok: medsec.vite.secret-in-client-env
  const base = import.meta.env.VITE_API_BASE_URL;
  return fetch(base + '/ai', { headers: { Authorization: 'Bearer ' + key }, body: prompt });
}
