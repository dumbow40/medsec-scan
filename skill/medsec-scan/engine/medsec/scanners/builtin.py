"""medsec 내장 점검 — 파일 단위 설정 점검(결정적 규칙, Python 구현).

Opengrep 패턴으로 표현하기 어려운 '파일 전체를 봐야 하는' 점검을 담당한다.
  Dockerfile, docker-compose, .env, schema.prisma, 모델 파일, Capacitor·Android·iOS 설정
각 점검은 CHECKS 표에 행안부 항목과 함께 등록되어 판정표 커버리지에 반영된다.
"""
import fnmatch
import json
import os
import re
from typing import Optional, List

import yaml

from ..model import mask_secrets, new_finding
from ..util import read_lines, rel, walk_files

# 점검ID: (도메인, 행안부 항목, 행안부 외 분류, 심각도, 판정방식, 제목, AI여부)
CHECKS = {
    "medsec.docker.no-user":          ("iac", "MOIS-I2-03", None, "medium", "auto", "컨테이너가 root 권한으로 실행됨", False),
    "medsec.docker.secret-in-env":    ("iac", "MOIS-I2-06", None, "high", "auto", "Dockerfile ENV/ARG에 비밀값 기재", False),
    "medsec.docker.eol-node":         ("iac", None, "EXT-EOL", "high", "auto", "지원 종료(EOL)된 Node.js 베이스 이미지", False),
    "medsec.docker.copy-env":         ("iac", "MOIS-I2-06", None, "medium", "assisted", ".dockerignore 없이 COPY . . — .env 가 이미지에 포함될 수 있음", False),
    "medsec.compose.exposed-port":    ("iac", None, "EXT-CONTAINER", "medium", "assisted", "데이터 저장소 포트가 모든 인터페이스에 공개됨", False),
    "medsec.compose.literal-secret":  ("iac", "MOIS-I2-06", None, "high", "auto", "compose 환경변수에 비밀값 직접 기재", False),
    "medsec.compose.privileged":      ("iac", "MOIS-I2-03", None, "high", "auto", "특권(privileged) 컨테이너", False),
    "medsec.env.committed-secret":    ("secrets", "MOIS-I2-06", None, "high", "auto", ".env 파일에 비밀값 기재", False),
    "medsec.env.vite-public-secret":  ("secrets", "MOIS-I2-06", None, "critical", "auto", "VITE_ 공개 환경변수에 비밀값 — 클라이언트 번들에 포함됨", False),
    "medsec.prisma.hardcoded-url":    ("sast", "MOIS-I2-06", None, "high", "auto", "schema.prisma 접속 URL에 계정·비밀번호 기재", False),
    "medsec.prisma.sensitive-plain":  ("sast", "MOIS-I2-05", None, "low", "assisted", "환자·개인정보로 보이는 필드 평문 저장 여부 확인 필요", False),
    "medsec.ai.ollama-exposed":       ("ai", "MOIS-I2-01", None, "high", "auto", "로컬 LLM 추론 서버(Ollama)가 외부에 공개됨 — 인증 기능 없음", True),
    "medsec.ai.inference-port":       ("ai", "MOIS-I2-01", None, "high", "assisted", "LLM 추론 서버 포트가 모든 인터페이스에 공개됨", True),
    "medsec.ai.mutable-model-image":  ("ai", "MOIS-I2-15", None, "medium", "auto", "추론 서버·모델을 변경 가능한 태그(latest 등)로 사용", True),
    "medsec.ai.vllm-no-api-key":      ("ai", "MOIS-I2-01", None, "high", "auto", "vLLM 서버를 API 키 없이 공개", True),
    "medsec.ai.pickle-weights":       ("ai", "MOIS-I5-05", None, "medium", "assisted", "pickle 기반 모델 가중치 파일(.pt/.pth/.ckpt) 포함 — safetensors 권장", True),
    "medsec.ai.uncensored-model":     ("ai", None, "EXT-EXPOSURE", "medium", "assisted", "안전장치가 제거된(abliterated·uncensored) 모델 사용 — 의료기기 적용 타당성 검토", True),
    "medsec.mobile.cleartext":        ("sast", "MOIS-I2-05", None, "high", "auto", "앱에서 평문(HTTP) 통신 허용", False),
    "medsec.mobile.webview-debug":    ("sast", "MOIS-I6-02", None, "medium", "auto", "앱 웹뷰 디버깅·디버그 빌드 설정", False),
    "medsec.mobile.allow-navigation": ("sast", "MOIS-I1-07", None, "medium", "auto", "앱 웹뷰가 모든 도메인으로 이동 허용", False),
}

SECRET_KEY = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|jwt[_-]?key|credential)")
PLACEHOLDER = re.compile(r"(?i)^(\$\{.*\}|\$[A-Z_]+|<.*>|changeme|change_me|example|your[_-].*|xxx+|\*+|todo|null|none|)$")
DATA_PORTS = {"5432": "PostgreSQL", "3306": "MySQL", "27017": "MongoDB", "6379": "Redis", "9200": "Elasticsearch",
              "1433": "SQL Server", "5672": "RabbitMQ", "11211": "Memcached"}
INFER_PORTS = {"11434": "Ollama", "8000": "vLLM(기본)", "8080": "llama.cpp/TGI(기본)"}


def _f(ctx, cid, file_abs, line, message, extra=None, snippet=None, severity=None):
    dom, mois, ext, sev, det, title, ai = CHECKS[cid]
    raw = snippet if snippet is not None else read_lines(file_abs, line, line)
    f = new_finding(domain=dom, tool="medsec-builtin", rule_id=cid, title=title, message=message,
                    severity=severity or sev, file=rel(file_abs, ctx.root), line=line, mois=mois, ext=ext,
                    detection=det, confidence="high" if det == "auto" else "medium",
                    mfds_extra=["제12조"] if ai else None, extra=extra or {}, snippet=mask_secrets(raw))
    f["snippet_raw"] = raw
    return f


def _read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def coverage_items(ai_on: bool, keep: Optional[dict] = None) -> dict:
    """실제로 실행·보고된 영역의 내장 점검만 '적용 규칙'으로 센다(꺼진 영역의 항목을 '미탐지'로 잘못 표시하지 않도록)."""
    cov = {}
    for cid, (dom, mois, ext, *_rest) in CHECKS.items():
        ai = _rest[-1]
        if ai and not ai_on:
            continue
        if keep is not None and not keep.get(dom):
            continue
        if mois:
            cov.setdefault(mois, []).append(cid)
    return cov


def run(ctx) -> List[dict]:
    out: List[dict] = []
    files = list(walk_files(ctx.root, ctx.cfg.get("exclude")))
    names = {os.path.basename(p) for p in files}
    for p in files:
        b = os.path.basename(p)
        bl = b.lower()
        try:
            if bl == "dockerfile" or bl.startswith("dockerfile.") or bl.endswith(".dockerfile"):
                out += _dockerfile(ctx, p)
            elif fnmatch.fnmatch(bl, "*compose*.y*ml"):
                out += _compose(ctx, p)
            elif bl == ".env" or (bl.startswith(".env.") and not bl.endswith((".example", ".sample", ".template", ".dist"))):
                out += _dotenv(ctx, p)
            elif bl.endswith(".prisma"):
                out += _prisma(ctx, p)
            elif ctx.ai_on and bl.endswith((".pt", ".pth", ".ckpt")):
                out.append(_f(ctx, "medsec.ai.pickle-weights", p, 0,
                              "pickle 형식 가중치는 적재 시 임의 코드가 실행될 수 있습니다. safetensors·GGUF 로 변환하고 해시를 검증하세요.",
                              snippet=b))
            elif bl.startswith("capacitor.config."):
                out += _capacitor(ctx, p)
            elif bl == "androidmanifest.xml":
                out += _android(ctx, p)
            elif bl == "info.plist":
                out += _plist(ctx, p)
            elif ctx.ai_on and (bl == "modelfile" or bl.endswith((".yml", ".yaml", ".json", ".ts", ".js", ".py", ".env", ".toml"))):
                out += _uncensored(ctx, p)
        except Exception as e:  # 점검 하나의 실패가 전체 진단을 멈추지 않게
            ctx.error("내장 점검 오류(%s): %s" % (rel(p, ctx.root), e))
    return out


# ───────────────────────── Dockerfile ─────────────────────────

def _dockerfile(ctx, p):
    out = []
    lines = _read(p).splitlines()
    users = []
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)", s)
        if m:
            img = m.group(1).lower()
            nm = re.match(r"^(?:docker\.io/)?(?:library/)?node:(\d+)", img)
            if nm:
                major = int(nm.group(1))
                eol = ctx.ref["node_eol"]
                if major <= eol["eol_majors_max"] or major in eol["eol_majors_extra"]:
                    out.append(_f(ctx, "medsec.docker.eol-node", p, i,
                                  "Node.js %d 은(는) 지원이 종료되어 보안 패치가 없습니다. 지원 중인 LTS(%s)로 올리세요. (기준: %s)"
                                  % (major, ", ".join("v%d" % v for v in eol["supported_majors"]), eol["source"])))
            if ctx.ai_on and re.match(r"^(ollama/ollama|vllm/vllm-openai)(:latest)?$", img):
                out.append(_f(ctx, "medsec.ai.mutable-model-image", p, i,
                              "추론 서버 이미지를 태그 없이 또는 latest 로 받으면 내용이 바뀔 수 있습니다. 버전 태그와 digest(@sha256:)로 고정하세요."))
        if re.match(r"(?i)^USER\s+", s):
            users.append((i, s.split(None, 1)[1].strip()))
        m = re.match(r"(?i)^(ENV|ARG)\s+(.+)$", s)
        if m:
            for k, v in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*[= ]\s*(\"[^\"]*\"|'[^']*'|\S+)", m.group(2)):
                val = v.strip("\"'")
                if SECRET_KEY.search(k) and not PLACEHOLDER.match(val):
                    out.append(_f(ctx, "medsec.docker.secret-in-env", p, i,
                                  "%s 값이 이미지 레이어에 영구히 남습니다. 런타임 시크릿(환경 주입·시크릿 매니저·BuildKit secret)으로 바꾸세요." % k))
                if ctx.ai_on and k.upper() == "OLLAMA_HOST" and val.startswith("0.0.0.0"):
                    out.append(_f(ctx, "medsec.ai.ollama-exposed", p, i,
                                  "OLLAMA_HOST=0.0.0.0 이면 인증 없이 모델 추론·모델 관리 API가 외부에 열립니다. 127.0.0.1 바인딩 + 인증 프록시를 두세요."))
        if re.match(r"(?i)^COPY\s+\.\s+\S+", s):
            di = os.path.join(os.path.dirname(p), ".dockerignore")
            content = _read(di) if os.path.isfile(di) else ""
            if not re.search(r"(?m)^\s*\**/?\.env", content):
                out.append(_f(ctx, "medsec.docker.copy-env", p, i,
                              ".dockerignore 에 .env 가 없으면 비밀값 파일이 이미지에 복사됩니다. .dockerignore 에 .env* 를 추가하세요."))
    if lines and (not users or users[-1][1].split(":")[0] in ("root", "0")):
        line = users[-1][0] if users else 1
        out.append(_f(ctx, "medsec.docker.no-user", p, line,
                      "컨테이너가 root 로 실행되면 침해 시 피해 범위가 커집니다. 전용 사용자를 만들고 마지막에 USER 로 전환하세요."))
    return out


# ───────────────────────── docker-compose ─────────────────────────

def _line_of(text, needle, start=0):
    idx = text.find(needle, start)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0


def _compose(ctx, p):
    out = []
    text = _read(p)
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        ctx.error("compose 파일 해석 실패(%s): %s" % (rel(p, ctx.root), e))
        return out
    services = doc.get("services") or {}
    if not isinstance(services, dict):
        return out
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image") or "").lower()
        sline = _line_of(text, "%s:" % name)
        for port in svc.get("ports") or []:
            ps = str(port.get("published", "")) + ":" + str(port.get("target", "")) if isinstance(port, dict) else str(port)
            bound_local = ps.startswith(("127.0.0.1:", "localhost:", "[::1]:"))
            container_port = ps.rsplit(":", 1)[-1].split("/")[0]
            ln = _line_of(text, str(port), text.find("%s:" % name)) or sline
            if not bound_local and container_port in DATA_PORTS:
                out.append(_f(ctx, "medsec.compose.exposed-port", p, ln,
                              "%s(%s) 포트가 0.0.0.0 으로 공개됩니다. 외부 접근이 필요 없으면 127.0.0.1: 로 바인딩하거나 ports 를 제거하세요."
                              % (DATA_PORTS[container_port], container_port)))
            if ctx.ai_on and not bound_local and container_port in INFER_PORTS and \
                    any(k in image for k in ("ollama", "vllm", "llama", "text-generation")):
                out.append(_f(ctx, "medsec.ai.inference-port", p, ln,
                              "%s 추론 포트(%s)가 모든 인터페이스에 공개됩니다. 모델 추출·남용을 막도록 내부망 바인딩과 인증 프록시를 두세요."
                              % (INFER_PORTS[container_port], container_port)))
        env = svc.get("environment") or {}
        items = env.items() if isinstance(env, dict) else [tuple(str(e).split("=", 1)) if "=" in str(e) else (str(e), "") for e in env]
        for k, v in items:
            val = "" if v is None else str(v)
            if SECRET_KEY.search(str(k)) and not PLACEHOLDER.match(val):
                out.append(_f(ctx, "medsec.compose.literal-secret", p, _line_of(text, str(k)) or sline,
                              "%s 를 compose 파일에 직접 쓰지 말고 .env(저장소 제외)·시크릿 매니저로 주입하세요." % k))
            if ctx.ai_on and str(k).upper() == "OLLAMA_HOST" and val.startswith("0.0.0.0"):
                out.append(_f(ctx, "medsec.ai.ollama-exposed", p, _line_of(text, str(k)) or sline,
                              "Ollama 는 자체 인증이 없습니다. 0.0.0.0 공개 대신 내부망 바인딩과 인증 프록시를 두세요."))
        if svc.get("privileged") is True:
            out.append(_f(ctx, "medsec.compose.privileged", p, _line_of(text, "privileged", text.find("%s:" % name)) or sline,
                          "privileged 컨테이너는 호스트 장치·커널 기능에 접근합니다. 필요한 capability 만 cap_add 로 주세요."))
        if ctx.ai_on and image:
            if re.match(r"^(ollama/ollama|vllm/vllm-openai|ghcr\.io/ggml-org/llama\.cpp[^:]*|ghcr\.io/huggingface/text-generation-inference)(:latest)?$", image):
                out.append(_f(ctx, "medsec.ai.mutable-model-image", p, _line_of(text, svc.get("image")) or sline,
                              "추론 서버 이미지를 latest 로 쓰면 언제든 바뀝니다. 버전 태그와 digest 로 고정하세요."))
            if "vllm" in image:
                cmdline = " ".join(map(str, svc.get("command") or [])) if isinstance(svc.get("command"), list) else str(svc.get("command") or "")
                envs = " ".join("%s=%s" % kv for kv in items)
                if "--api-key" not in cmdline and "VLLM_API_KEY" not in envs:
                    out.append(_f(ctx, "medsec.ai.vllm-no-api-key", p, sline,
                                  "vLLM OpenAI 호환 서버는 --api-key(또는 VLLM_API_KEY) 없이 실행하면 누구나 호출할 수 있습니다."))
    return out


# ───────────────────────── .env ─────────────────────────

def _dotenv(ctx, p):
    out = []
    for i, ln in enumerate(_read(p).splitlines(), 1):
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", ln)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip().strip("\"'")
        if not SECRET_KEY.search(k) or PLACEHOLDER.match(v):
            continue
        if k.startswith(("VITE_", "NEXT_PUBLIC_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_")):
            out.append(_f(ctx, "medsec.env.vite-public-secret", p, i,
                          "%s 는 빌드 시 프론트엔드 번들에 그대로 들어가 누구나 볼 수 있습니다. 비밀값은 백엔드에서만 쓰고 공개 접두어 변수에 넣지 마세요." % k))
        else:
            out.append(_f(ctx, "medsec.env.committed-secret", p, i,
                          "%s 실제 값이 저장소의 .env 에 있습니다. .gitignore 에 .env 를 추가하고 .env.example 에는 자리표시자만 두세요. 이미 커밋됐다면 값을 교체하세요." % k))
    return out


# ───────────────────────── Prisma ─────────────────────────
SENSITIVE_FIELD = re.compile(r"(?i)^\s*(ssn|rrn|residentNo|residentNumber|jumin\w*|juminNo|patientName|diagnosis\w*|disease\w*|"
                             r"medicalRecord\w*|healthInfo\w*|phone\w*|birth\w*|address\w*|insurance\w*)\s+String")


def _prisma(ctx, p):
    out = []
    text = _read(p)
    for i, ln in enumerate(text.splitlines(), 1):
        if re.search(r'^\s*url\s*=\s*"[a-z+]+://[^"/\s]*:[^"@\s]+@', ln):
            out.append(_f(ctx, "medsec.prisma.hardcoded-url", p, i,
                          'DB 계정·비밀번호가 schema.prisma 에 남습니다. url = env("DATABASE_URL") 로 바꾸고 값은 시크릿으로 주입하세요.'))
        if SENSITIVE_FIELD.match(ln):
            out.append(_f(ctx, "medsec.prisma.sensitive-plain", p, i,
                          "환자·개인정보로 보이는 필드입니다. 저장 시 암호화(필드 암호화·DB 암호화) 여부를 확인하고 설계 점검표 D2-7에 기록하세요."))
    return out


# ───────────────────────── 앱 설정 ─────────────────────────

def _capacitor(ctx, p):
    out = []
    for i, ln in enumerate(_read(p).splitlines(), 1):
        if re.search(r"cleartext['\"]?\s*:\s*true", ln):
            out.append(_f(ctx, "medsec.mobile.cleartext", p, i, "server.cleartext: true 는 HTTP 평문 통신을 허용합니다. 운영 빌드에서는 제거하세요."))
        if re.search(r"webContentsDebuggingEnabled['\"]?\s*:\s*true", ln):
            out.append(_f(ctx, "medsec.mobile.webview-debug", p, i, "웹뷰 디버깅이 켜져 있으면 앱 내부 데이터를 외부에서 들여다볼 수 있습니다. 운영 빌드에서 끄세요."))
        if re.search(r"allowNavigation['\"]?\s*:\s*\[[^\]]*['\"]\*['\"]", ln):
            out.append(_f(ctx, "medsec.mobile.allow-navigation", p, i, "allowNavigation 에 '*' 를 쓰면 임의 도메인을 앱 웹뷰에 띄울 수 있습니다. 필요한 도메인만 나열하세요."))
    return out


def _android(ctx, p):
    out = []
    for i, ln in enumerate(_read(p).splitlines(), 1):
        if re.search(r'android:usesCleartextTraffic\s*=\s*"true"', ln):
            out.append(_f(ctx, "medsec.mobile.cleartext", p, i, "usesCleartextTraffic=true 는 HTTP 평문 통신을 허용합니다."))
        if re.search(r'android:debuggable\s*=\s*"true"', ln):
            out.append(_f(ctx, "medsec.mobile.webview-debug", p, i, "debuggable=true 인 빌드는 배포하면 안 됩니다."))
    return out


def _plist(ctx, p):
    text = _read(p)
    m = re.search(r"<key>NSAllowsArbitraryLoads</key>\s*<true/>", text)
    if m:
        return [_f(ctx, "medsec.mobile.cleartext", p, text.count("\n", 0, m.start()) + 1,
                   "NSAllowsArbitraryLoads=true 는 iOS ATS(전송 보안)를 끕니다. 예외 도메인만 지정하세요.")]
    return []


UNCENSORED = re.compile(r"(?i)\b[\w./:-]*(abliterat\w*|uncensored|unfiltered|nsfw)[\w./:-]*")


def _uncensored(ctx, p):
    out = []
    if os.path.getsize(p) > 512_000:
        return out
    for i, ln in enumerate(_read(p).splitlines(), 1):
        m = UNCENSORED.search(ln)
        if m and re.search(r"(?i)(model|ollama|gguf|hf\.co|huggingface|from\s|FROM\s)", ln):
            out.append(_f(ctx, "medsec.ai.uncensored-model", p, i,
                          "모델 식별자 '%s' 는 안전장치 제거 모델로 보입니다. 환자 판정에 쓰는 경우 위험성 평가와 사용 근거를 문서화하세요." % m.group(0)))
    return out
