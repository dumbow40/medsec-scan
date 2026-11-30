"""IaC·컨테이너 어댑터: Hadolint(Dockerfile), Checkov(선택), Bandit(Python, 선택)."""
import json
import os
from typing import List

from ..model import mask_secrets, new_finding
from ..util import DEFAULT_EXCLUDES, read_lines, rel, run_cmd, walk_files

HADOLINT_SEV = {"error": "medium", "warning": "low", "info": "info"}
HADOLINT_MAP = {"DL3002": "MOIS-I2-03",   # 마지막 USER 가 root
               "DL3064": "MOIS-I2-06"}   # ENV/ARG 에 민감정보
# 내장 점검과 같은 문제를 가리키는 Checkov 항목은 같은 행안부 항목으로 연결해 중복을 합친다
CHECKOV_MAP = {"CKV_DOCKER_3": "MOIS-I2-03", "CKV_DOCKER_8": "MOIS-I2-03"}
# Checkov 오픈소스판은 심각도를 주지 않으므로 기본 '낮음', 권한 관련 항목만 '중간'
CHECKOV_SEV = {"CKV_DOCKER_3": "medium", "CKV_DOCKER_8": "medium"}


def dockerfiles(ctx) -> List[str]:
    out = []
    for p in walk_files(ctx.root, ctx.cfg.get("exclude")):
        b = os.path.basename(p).lower()
        if b == "dockerfile" or b.startswith("dockerfile.") or b.endswith(".dockerfile"):
            out.append(p)
    return out


def hadolint(ctx) -> List[dict]:
    files = dockerfiles(ctx)
    if not files:
        return []
    exe = ctx.tools.path("hadolint")
    if not exe:
        ctx.skip("iac", "hadolint 미설치 (내장 Dockerfile 점검만 수행)")
        return []
    out = []
    for p in files:
        rc, so, se, dur = run_cmd([exe, "--format", "json", "--no-fail", p], cwd=ctx.root, timeout=300)
        try:
            items = json.loads(so or "[]")
        except ValueError:
            ctx.error("hadolint 결과 해석 실패(%s): %s" % (rel(p, ctx.root), (se or so)[:200]))
            continue
        for it in items:
            lvl = it.get("level", "info")
            if lvl == "style":
                continue
            code = it.get("code", "")
            mois = HADOLINT_MAP.get(code)
            out.append(new_finding(domain="iac", tool="hadolint", rule_id="hadolint." + code,
                                   title="Dockerfile %s: %s" % (code, (it.get("message") or "")[:70]), message=it.get("message", ""),
                                   severity=HADOLINT_SEV.get(lvl, "low"), file=rel(p, ctx.root), line=it.get("line", 0),
                                   mois=mois, ext=None if mois else "EXT-CONTAINER", confidence="high",
                                   snippet=read_lines(p, it.get("line", 0), it.get("line", 0))))
    ctx.log("hadolint: Dockerfile %d개" % len(files))
    return out


def checkov(ctx) -> List[dict]:
    exe = ctx.tools.path("checkov")
    if not exe:
        ctx.skip("iac", "checkov 미설치(선택) — install-tools.sh --with-checkov 로 설치 가능")
        return []
    out_dir = os.path.join(ctx.raw_dir, "checkov")
    cmd = [exe, "-d", ctx.root, "--framework", "dockerfile", "kubernetes", "terraform", "github_actions", "helm",
           "-o", "json", "--output-file-path", out_dir, "--quiet", "--compact", "--soft-fail", "--skip-download"]
    for ex in DEFAULT_EXCLUDES + list(ctx.cfg.get("exclude") or []):
        cmd += ["--skip-path", ex]
    rc, so, se, dur = run_cmd(cmd, cwd=ctx.root, timeout=1800,
                              env={"BC_SKIP_MAPPING": "TRUE", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false",
                                   "LOG_LEVEL": "ERROR"})
    ctx.log("checkov rc=%s %.1fs" % (rc, dur))
    path = os.path.join(out_dir, "results_json.json")
    if not os.path.isfile(path):
        if "No files" in (so + se) or rc == 0:
            return []
        ctx.error("checkov 결과 없음: %s" % (se or so)[-300:])
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    reports = data if isinstance(data, list) else [data]
    # 원본 출력의 code_block 에는 소스 줄이 그대로 들어간다 — 제출물·CI 아티팩트로 비밀값이 새지 않게 가려 다시 저장
    for rep in reports:
        res = (rep or {}).get("results") or {}
        for kind in ("failed_checks", "passed_checks", "skipped_checks"):
            for c in res.get(kind) or []:
                if isinstance(c.get("code_block"), list):
                    c["code_block"] = [[ln, mask_secrets(tx)] if isinstance(tx, str) else [ln, tx] for ln, tx in c["code_block"]]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    out = []
    for rep in reports:
        for c in ((rep or {}).get("results") or {}).get("failed_checks") or []:
            fp = c.get("file_abs_path") or os.path.join(ctx.root, (c.get("file_path") or "").lstrip("/"))
            lr = c.get("file_line_range") or [0, 0]
            cid = c.get("check_id", "")
            sev = str(c.get("severity") or CHECKOV_SEV.get(cid, "low")).lower()
            mois = CHECKOV_MAP.get(cid)
            out.append(new_finding(domain="iac", tool="checkov", rule_id="checkov." + cid,
                                   title=c.get("check_name", c.get("check_id", "")),
                                   message="%s (리소스: %s)" % (c.get("check_name", ""), c.get("resource", "")),
                                   severity=sev if sev in ("critical", "high", "medium", "low") else "low",
                                   file=rel(fp, ctx.root), line=lr[0], end_line=lr[1], mois=mois, ext=None if mois else "EXT-CONTAINER",
                                   confidence="high", snippet=read_lines(fp, lr[0], lr[1], limit=4)))
    return out


BANDIT_MAP = {"B105": "MOIS-I2-06", "B106": "MOIS-I2-06", "B107": "MOIS-I2-06", "B303": "MOIS-I2-04",
              "B324": "MOIS-I2-04", "B311": "MOIS-I2-08", "B602": "MOIS-I1-05", "B605": "MOIS-I1-05",
              "B608": "MOIS-I1-01", "B301": "MOIS-I5-05", "B506": "MOIS-I5-05", "B501": "MOIS-I2-11",
              "B201": "MOIS-I6-02", "B307": "MOIS-I1-02", "B102": "MOIS-I1-02", "B320": "MOIS-I1-08",
              "B614": "MOIS-I5-05"}


def bandit(ctx, target: dict) -> List[dict]:
    exe = ctx.tools.path("bandit")
    if not exe:
        return []
    tpath = os.path.normpath(os.path.join(ctx.root, target["path"]))
    rc, so, se, dur = run_cmd([exe, "-r", tpath, "-f", "json", "-q", "-x", ",".join(DEFAULT_EXCLUDES)], timeout=1800)
    try:
        data = json.loads(so or "{}")
    except ValueError:
        return []
    out = []
    for r in data.get("results") or []:
        mois = BANDIT_MAP.get(r.get("test_id"))
        out.append(new_finding(domain="sast", tool="bandit", rule_id="bandit." + r.get("test_id", ""),
                               title=r.get("test_name", ""), message=r.get("issue_text", ""),
                               severity={"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(r.get("issue_severity"), "low"),
                               file=rel(r.get("filename", ""), ctx.root), line=r.get("line_number", 0), mois=mois,
                               ext=None if mois else "EXT-EXPOSURE",
                               cwe=["CWE-%s" % (r.get("issue_cwe") or {}).get("id")] if (r.get("issue_cwe") or {}).get("id") else [],
                               confidence={"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(r.get("issue_confidence"), "medium"),
                               target=target["name"], snippet=(r.get("code") or "").strip()[:400]))
    return out
