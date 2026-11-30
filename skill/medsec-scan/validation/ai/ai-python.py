# medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import pickle
import torch
from transformers import AutoModelForVision2Seq
from huggingface_hub import hf_hub_download
import ollama

# ruleid: medsec.ai.py.trust-remote-code, medsec.ai.py.hf-unpinned-revision
model = AutoModelForVision2Seq.from_pretrained("org/wound-vlm", trust_remote_code=True)
# ok: medsec.ai.py.trust-remote-code, medsec.ai.py.hf-unpinned-revision
model2 = AutoModelForVision2Seq.from_pretrained("org/wound-vlm", revision="3f1c2a9b7e")

# ruleid: medsec.ai.py.unsafe-model-load
w = torch.load("wound_classifier.pt")
# ok: medsec.ai.py.unsafe-model-load
w2 = torch.load("wound_classifier.pt", weights_only=True)
# ruleid: medsec.ai.py.unsafe-model-load
data = pickle.load(open("labels.pkl", "rb"))


def act():
    resp = ollama.chat(model="qwen2.5vl:7b", messages=[])
    # ruleid: medsec.ai.py.llm-output-exec
    eval(resp["message"]["content"])
