// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import ollama from 'ollama';
import sharp from 'sharp';
import axios from 'axios';

export async function judgeWound(imageB64: string, note: string, el: HTMLElement, res: any) {
  // ruleid: medsec.ai.prompt-system-concat
  const messages = [{ role: "system", content: `당신은 욕창 등급 판정기입니다. 메모: ${note}` },
                    { role: "user", content: "이미지를 판정하세요", images: [imageB64] }];
  // ruleid: medsec.ai.no-output-limit, medsec.ai.model-unpinned
  const r = await ollama.chat({ model: "qwen2.5vl", messages });
  // ruleid: medsec.ai.llm-output-unvalidated
  el.innerHTML = r.message.content;
  // ok: medsec.ai.no-output-limit, medsec.ai.model-unpinned
  const r2 = await ollama.chat({ model: "qwen2.5vl:7b-q4_K_M", messages, options: { num_predict: 512 } });
  // ok: medsec.ai.llm-output-unvalidated
  el.textContent = r2.message.content;
  // ruleid: medsec.ai.raw-scores-exposed
  return res.json({ grade: 2, logits: [0.1, 0.7, 0.2] });
}

export function safeResult() {
  // ok: medsec.ai.raw-scores-exposed
  return { grade: 2, confidence: "높음" };
}

export async function stripImage(buf: Buffer) {
  // ruleid: medsec.ai.image-keep-metadata
  await sharp(buf).withMetadata().jpeg().toBuffer();
  // ok: medsec.ai.image-keep-metadata
  await sharp(buf).rotate().jpeg().toBuffer();
}

export async function downloadModel() {
  // ruleid: medsec.ai.model-download-no-integrity
  const m = await fetch("https://models.example.com/wound-v3.onnx");
  // ok: medsec.ai.model-download-no-integrity
  const meta = await axios.get("https://models.example.com/meta.json");
  return [m, meta];
}
