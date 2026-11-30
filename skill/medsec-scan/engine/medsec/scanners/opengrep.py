"""Opengrep(SAST) 어댑터 — medsec 자체 규칙팩만 사용한다(Semgrep 레지스트리 규칙 미동봉)."""
import glob
import json
import os
from typing import Dict, List

import yaml

from ..model import SECRET_MOIS, mask_secrets, new_finding
from ..util import DEFAULT_EXCLUDES, RULES_DIR, read_lines, rel, run_cmd


def rule_files(packs: List[str]) -> List[str]:
    files = []
    for pk in packs:
        files += sorted(glob.glob(os.path.join(RULES_DIR, pk, "*.yaml")))
    return files


def rule_catalog(packs: List[str]) -> Dict[str, dict]:
    """규칙ID → medsec 메타데이터 (판정표 커버리지·제목에 사용)."""
    cat = {}
    for p in rule_files(packs):
        with open(p, encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
        for r in doc.get("rules") or []:
            md = (r.get("metadata") or {})
            cat[r["id"]] = {"medsec": md.get("medsec") or {}, "cwe": md.get("cwe") or [], "pack": os.path.basename(os.path.dirname(p)),
                            "languages": r.get("languages") or []}
    return cat


def _match_rule_id(check_id: str, known: Dict[str, dict]) -> str:
    if check_id in known:
        return check_id
    for rid in known:
        if check_id.endswith("." + rid):
            return rid
    return check_id


def _blank_strings(o) -> None:
    """메타변수 값은 따옴표 없이 값만 담기므로(예: abstract_content) 문자열을 모두 앞 2글자만 남기고 가린다."""
    if isinstance(o, dict):
        for k, v in list(o.items()):
            if isinstance(v, str):
                o[k] = (v[:2] + "*" * min(len(v) - 2, 8)) if len(v) > 4 else "****"
            else:
                _blank_strings(v)
    elif isinstance(o, list):
        for v in o:
            _blank_strings(v)


def _mask_raw(data: dict, path: str) -> None:
    """원본 출력(raw)에는 일치한 소스 줄(extra.lines)·메타변수 값이 그대로 들어간다.
    결과 폴더가 CI 아티팩트·제출물로 나가므로 비밀값을 가린 뒤 다시 저장한다(보고서 스니펫과 같은 가림)."""
    for r in data.get("results") or []:
        ex = r.get("extra") or {}
        if ex.get("lines"):
            ex["lines"] = mask_secrets(ex["lines"])
        for mv in (ex.get("metavars") or {}).values():
            _blank_strings(mv)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)


def run(ctx, target: dict, packs: List[str]) -> List[dict]:
    exe = ctx.tools.path("opengrep")
    if not exe:
        ctx.skip("sast", "opengrep 미설치")
        return []
    files = rule_files(packs)
    if not files:
        return []
    catalog = rule_catalog(packs)
    tpath = os.path.normpath(os.path.join(ctx.root, target["path"]))
    out = os.path.join(ctx.raw_dir, "opengrep-%s.json" % target["name"].replace("/", "_"))
    cmd = [exe, "scan", "--json-output=" + out, "--quiet", "--timeout=60", "--max-target-bytes=2000000"]
    for f in files:
        cmd.append("--config=" + f)
    for ex in DEFAULT_EXCLUDES + list(ctx.cfg.get("exclude") or []):
        cmd.append("--exclude=" + ex)
    for child in target.get("children") or []:
        cmd.append("--exclude=/" + os.path.relpath(os.path.join(ctx.root, child), tpath).replace(os.sep, "/"))
    cmd.append(tpath)
    rc, so, se, dur = run_cmd(cmd, cwd=ctx.root, timeout=3600)
    ctx.log("opengrep[%s] rc=%s %.1fs 규칙파일 %d개" % (target["name"], rc, dur, len(files)))
    if not os.path.isfile(out):
        ctx.error("opengrep 실행 실패(%s): %s" % (target["name"], (se or so)[-500:]))
        return []
    with open(out, encoding="utf-8") as f:
        data = json.load(f)
    _mask_raw(data, out)
    for e in data.get("errors") or []:
        lvl = e.get("level", "")
        if lvl in ("error",):
            ctx.error("opengrep 오류: %s" % (e.get("message") or e.get("type"))[:300])
    findings = []
    for r in data.get("results") or []:
        rid = _match_rule_id(r.get("check_id", ""), catalog)
        meta = (r.get("extra") or {}).get("metadata") or {}
        md = meta.get("medsec") or catalog.get(rid, {}).get("medsec") or {}
        path_abs = r.get("path")
        if not os.path.isabs(path_abs):
            path_abs = os.path.join(ctx.root, path_abs)
        line = (r.get("start") or {}).get("line", 0)
        end = (r.get("end") or {}).get("line", line)
        raw = read_lines(path_abs, line, end)
        mois = md.get("mois")
        snippet = mask_secrets(raw) if (mois in SECRET_MOIS or md.get("mask")) else raw
        f = new_finding(
            domain="ai" if md.get("ai") else "sast", tool="opengrep", rule_id=rid,
            title=md.get("title") or rid, message=(r.get("extra") or {}).get("message", "").strip(),
            severity=md.get("severity") or "medium", file=rel(path_abs, ctx.root), line=line, end_line=end,
            mois=mois, ext=md.get("ext"), cwe=meta.get("cwe") or [], confidence=md.get("confidence", "medium"),
            detection=md.get("detection", "auto"), target=target["name"], mfds_extra=md.get("mfds_extra"),
            guide=md.get("guide"), snippet=snippet)
        f["snippet_raw"] = raw
        findings.append(f)
    return findings
