"""진단 실행 오케스트레이션: 탐지 → 영역별 진단 → 정규화·매핑 → 보고서 → 증적 봉인."""
import os
import re
import subprocess
from typing import Dict, List, Optional

from . import __version__
from . import config as config_mod
from .mapping import SEV_ORDER, Mappings
from .model import SECRET_MOIS, assign_ids, mask_assignments, mask_secrets
from .profiles import Registry, apply_inputs, detect, parse_stack_args
from .sca_group import sca_groups
from .scanners import builtin, iac, opengrep, sca, secrets
from .tools import Tools
from .util import (RULES_DIR, SKILL_DIR, iso, lock_id, now_local, rel, sha256_file, sha256_text,
                   sha256_tree, write_json)


class Context:
    def __init__(self, root: str, cfg: dict, out_root: str):
        self.root = root
        self.cfg = cfg
        self.project_name = cfg["project"].get("name") or os.path.basename(root.rstrip(os.sep)) or "project"
        self.reg = Registry()
        self.maps = Mappings()
        self.ref = self.maps.ref
        self.tools = Tools()
        self.started = now_local()
        self.run_id = self.started.strftime("%Y%m%d-%H%M%S")
        self.out_root = out_root
        self.run_dir = os.path.join(out_root, self.run_id)
        self.raw_dir = os.path.join(self.run_dir, "raw")
        os.makedirs(self.raw_dir, exist_ok=True)
        self.targets: List[dict] = []
        self.ai_on = False
        self.logs: List[str] = []
        self.warnings: List[str] = []
        self.errors: List[str] = []
        self.skipped: Dict[str, List[str]] = {}
        self.domain_status: Dict[str, str] = {}
        self.lockfiles: List[str] = []

    def log(self, m): self.logs.append("%s %s" % (iso(), m))
    def warn(self, m): self.warnings.append(m)
    def error(self, m): self.errors.append(m)
    def skip(self, domain, reason): self.skipped.setdefault(domain, []).append(reason)


def _git_info(root: str) -> dict:
    def g(*args):
        try:
            return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=20).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ""
    if not os.path.isdir(os.path.join(root, ".git")):
        return {"repo": False}
    return {"repo": True, "commit": g("rev-parse", "HEAD"), "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(g("status", "--porcelain"))}


def _resolve_ai(ctx: Context, stack_inputs: List[dict]) -> bool:
    v = ctx.cfg["domains"].get("ai_security", "auto")
    if v in (True, "on", "true"):
        return True
    if v in (False, "off", "false"):
        return False
    return any("ai" in t["profiles"] for t in ctx.targets)


def plan(root: str, cfg: dict, stack_args: List[str], target_paths: Optional[List[str]], reg: Registry):
    detected = detect(root, reg, cfg.get("exclude"))
    stack = parse_stack_args(stack_args, reg)
    targets, warnings = apply_inputs(root, detected, stack, cfg.get("targets") or [], reg)
    if target_paths:
        want = [p.strip("/").rstrip("/") or "." for p in target_paths]
        sel = [t for t in targets if any(t["path"] == w or t["path"].startswith(w + "/") or w == "." for w in want)]
        for w in want:
            if not any(t["path"] == w or t["path"].startswith(w + "/") for t in sel) and w != ".":
                # 지정 폴더에 매니페스트가 없으면 그 폴더 자체를 대상으로 새로 탐지
                sub = detect(os.path.join(root, w), reg, cfg.get("exclude"))
                for s in sub:
                    s["path"] = w if s["path"] == "." else "%s/%s" % (w, s["path"])
                    s["name"] = w if s["name"] == "root" else s["path"]
                    s["children"] = ["%s/%s" % (w, c) for c in s["children"]]
                    sel.append(s)
        targets = sel
    return targets, warnings


def run(root: str, cfg_path: Optional[str] = None, stack_args: Optional[List[str]] = None,
        target_paths: Optional[List[str]] = None, domains: Optional[str] = None,
        output_dir: Optional[str] = None, formats: Optional[List[str]] = None) -> dict:
    root = os.path.abspath(root)
    cfg = config_mod.load(root, cfg_path)
    config_mod.apply_domain_filter(cfg, domains)
    out_root = os.path.abspath(os.path.join(root, output_dir or cfg["reports"].get("output_dir") or ".medsec"))
    ctx = Context(root, cfg, out_root)
    ctx.targets, w = plan(root, cfg, stack_args or [], target_paths, ctx.reg)
    ctx.warnings += w
    ctx.ai_on = _resolve_ai(ctx, stack_args or [])
    dom = cfg["domains"]
    findings: List[dict] = []
    coverage: Dict[str, List[str]] = {}
    packs_used: List[str] = []

    def add_cov(cov: Dict[str, List[str]]):
        for k, v in cov.items():
            coverage.setdefault(k, [])
            coverage[k] += [x for x in v if x not in coverage[k]]

    # ── SAST (+ AI 규칙팩) ──
    if dom.get("sast"):
        if not ctx.tools.path("opengrep"):
            ctx.skip("sast", "opengrep 미설치 — bin/install-tools.sh 실행 필요")
        for t in ctx.targets:
            packs = ctx.reg.packs_for(t["profiles"])
            if not any(p in ctx.reg.languages for p in t["profiles"]):
                ctx.warn("대상 '%s' 에 언어 프로필이 없어 소스코드 진단이 제한적입니다(공통 규칙만 적용)." % t["name"])
                packs = ["common"] + packs
            if ctx.ai_on and "ai" not in packs:
                packs.append("ai")
            t["rule_packs"] = packs
            packs_used += [p for p in packs if p not in packs_used]
            findings += opengrep.run(ctx, t, packs)
            if "python" in t["profiles"]:
                findings += iac.bandit(ctx, t)
        cat = opengrep.rule_catalog(packs_used)
        cov: Dict[str, List[str]] = {}
        for rid, m in cat.items():
            if m["medsec"].get("mois"):
                cov.setdefault(m["medsec"]["mois"], []).append(rid)
        add_cov(cov)
        if ctx.tools.path("bandit") and any("python" in t["profiles"] for t in ctx.targets):
            add_cov({v: ["bandit"] for v in iac.BANDIT_MAP.values()})
        ctx.domain_status["sast"] = "실행" if ctx.tools.path("opengrep") else "미실행"
    else:
        ctx.domain_status["sast"] = "꺼짐"

    # ── 내장 점검(파일 단위 설정) ──
    if dom.get("sast") or dom.get("iac") or dom.get("secrets"):
        bf = builtin.run(ctx)
        keep = {"sast": dom.get("sast"), "ai": dom.get("sast") and ctx.ai_on, "iac": dom.get("iac"), "secrets": dom.get("secrets")}
        findings += [f for f in bf if keep.get(f["domain"])]
        add_cov(builtin.coverage_items(ctx.ai_on, keep))

    # ── 시크릿 ──
    if dom.get("secrets"):
        findings += secrets.run(ctx)
        if ctx.tools.path("gitleaks"):
            add_cov({"MOIS-I2-06": ["gitleaks"]})
        ctx.domain_status["secrets"] = "실행" if ctx.tools.path("gitleaks") else "미실행"
    else:
        ctx.domain_status["secrets"] = "꺼짐"

    # ── SBOM + SCA ──
    sbom_comps, sbom_files, sca_source = [], {}, "꺼짐"
    if dom.get("sca_sbom"):
        f_sca, sbom_comps, sbom_files, sca_source = sca.run(ctx)
        findings += f_sca
        ctx.domain_status["sca_sbom"] = "실행" if sbom_files else "미실행"
    else:
        ctx.domain_status["sca_sbom"] = "꺼짐"

    # ── IaC·컨테이너 ──
    if dom.get("iac"):
        findings += iac.hadolint(ctx)
        findings += iac.checkov(ctx)
        if ctx.tools.path("hadolint"):
            add_cov({"MOIS-I2-03": ["hadolint.DL3002"]})
        ctx.domain_status["iac"] = "실행"
    else:
        ctx.domain_status["iac"] = "꺼짐"
    ctx.domain_status["ai_security"] = ("실행" if ctx.ai_on and dom.get("sast") else
                                        "해당 없음(AI 기능 미감지)" if not ctx.ai_on else "꺼짐")

    # ── 프로젝트 맥락 보정(전역 가드 등) ──
    findings = _context_adjust(ctx, findings)

    # ── 정규화·매핑 ──
    for f in findings:
        ctx.maps.enrich(f)
        # 보고서에 비밀값 원문이 남지 않도록 모든 코드 조각을 한 번 더 가린다
        f["snippet"] = (mask_secrets if f.get("mois") in SECRET_MOIS or f["domain"] == "secrets" else mask_assignments)(f.get("snippet") or "")
    findings = _dedupe(findings)
    assign_ids(findings)
    findings.sort(key=lambda f: (-SEV_ORDER.get(f["severity"], 0), f["domain"], f["file"], f["line"]))

    languages = sorted({p for t in ctx.targets for p in t["profiles"] if p in ctx.reg.languages})
    na_by_lang = {l: ctx.reg.languages[l].get("na_items") or [] for l in languages}
    mois_rows = ctx.maps.mois_table(findings, coverage, languages, na_by_lang)
    mfds_rows = ctx.maps.mfds_table(findings, ctx.domain_status, ctx.ai_on)

    result = {
        "medsec_version": __version__,
        "run_id": ctx.run_id,
        "project": ctx.project_name,
        "root": root,
        "started": iso(ctx.started),
        "finished": iso(),
        "git": _git_info(root),
        "targets": [{k: t.get(k) for k in ("name", "path", "profiles", "unknown", "source", "evidence", "rule_packs", "model_files")}
                    for t in ctx.targets],
        "languages": languages,
        "low_confidence_languages": [l for l in languages if ctx.reg.languages[l].get("confidence") == "low"],
        "ai_on": ctx.ai_on,
        "domains": ctx.domain_status,
        "skipped": ctx.skipped,
        "sca_source": sca_source,
        "osv_db": getattr(ctx, "osv_db", None),
        "lockfiles": ctx.lockfiles,
        "warnings": ctx.warnings,
        "errors": ctx.errors,
        "findings": findings,
        "mois_table": mois_rows,
        "mfds_table": mfds_rows,
        "sbom_components": sbom_comps,
        "sbom_files": {k: rel(v, root) for k, v in sbom_files.items()},
        "sca_groups": _mark_direct(root, sca_groups(findings)),
        "summary": _summary(findings, mois_rows),
    }
    _write_outputs(ctx, result, formats or cfg["reports"].get("formats") or [])
    return result


def _context_adjust(ctx: Context, findings: List[dict]) -> List[dict]:
    """파일 하나만 봐서는 판단할 수 없는 오탐을 프로젝트 전체 맥락으로 보정한다.

    - NestJS 전역 가드(APP_GUARD) 등록 시: '가드 없는 핸들러'를 정보 등급으로 낮추고 확인 안내를 붙인다.
    - 전역 ThrottlerGuard 등록 시: '로그인 시도 제한 없음'을 제외한다.
    """
    rules = {f["rule_id"] for f in findings}
    if not ({"medsec.nestjs.missing-guard", "medsec.nestjs.login-no-throttle"} & rules):
        return findings
    from .util import walk_files
    app_guard = throttle_global = False
    for p in walk_files(ctx.root, ctx.cfg.get("exclude")):
        if not p.endswith((".ts", ".js")):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                txt = fh.read(400_000)
        except OSError:
            continue
        if "APP_GUARD" in txt:
            app_guard = True
            if re.search(r"provide:\s*APP_GUARD\s*,\s*useClass:\s*ThrottlerGuard", txt):
                throttle_global = True
    out = []
    for f in findings:
        if f["rule_id"] == "medsec.nestjs.missing-guard" and app_guard:
            f["severity"], f["confidence"] = "info", "low"
            f["message"] += " (전역 가드 APP_GUARD 가 등록되어 있어 정보 등급으로 낮췄습니다. 전역 가드가 이 경로를 실제로 보호하는지만 확인하세요.)"
        if f["rule_id"] == "medsec.nestjs.login-no-throttle" and throttle_global:
            continue
        out.append(f)
    if app_guard:
        ctx.log("맥락 보정: APP_GUARD 감지 → missing-guard 정보 등급")
    return out


def _dedupe(findings: List[dict]) -> List[dict]:
    """같은 위치·같은 항목을 여러 도구가 잡으면 하나로 합치고 also_detected_by 에 남긴다."""
    keep: Dict[tuple, dict] = {}
    out = []
    for f in findings:
        if f["domain"] == "sca" or not f.get("mois"):
            out.append(f)
            continue
        # 같은 위치·같은 행안부 항목·같은 대표 CWE 면 같은 문제로 본다.
        # (예: JWT 키 하드코딩을 두 규칙이 잡은 경우는 합치고, 업로드 형식 검사(CWE-434)·크기 제한(CWE-400)은 따로 둔다)
        k = (f["file"], f["line"], f["mois"], (f.get("cwe") or [""])[0])
        if k in keep:
            prev = keep[k]
            if SEV_ORDER.get(f["severity"], 0) > SEV_ORDER.get(prev["severity"], 0):
                prev["severity"] = f["severity"]
            other = f["tool"] if f["tool"] != prev["tool"] else f["rule_id"]
            if other not in prev["also_detected_by"] and other != prev["rule_id"]:
                prev["also_detected_by"].append(other)
            continue
        keep.setdefault(k, f)
        out.append(f)
    return out


def _mark_direct(root: str, groups: List[dict]) -> List[dict]:
    """npm 묶음에 직접 의존성 여부를 표시한다(잠금 파일 옆 package.json 기준, 그 외 생태계는 알 수 없음)."""
    import json as _json
    cache: Dict[str, Optional[set]] = {}
    for g in groups:
        g["direct"] = None
        if g["ecosystem"] != "npm":
            continue
        d = os.path.dirname(g["file"])
        if d not in cache:
            try:
                with open(os.path.join(root, d, "package.json"), encoding="utf-8") as fh:
                    pj = _json.load(fh)
                cache[d] = set(pj.get("dependencies") or {}) | set(pj.get("devDependencies") or {}) | set(pj.get("optionalDependencies") or {})
            except (OSError, ValueError):
                cache[d] = None
        if cache[d] is not None:
            g["direct"] = g["package"] in cache[d]
    return groups


def _summary(findings: List[dict], mois_rows: List[dict]) -> dict:
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    by_dom: Dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_dom[f["domain"]] = by_dom.get(f["domain"], 0) + 1
    st: Dict[str, int] = {}
    for r in mois_rows:
        st[r["status"]] = st.get(r["status"], 0) + 1
    pk = {((f.get("extra") or {}).get("package"), (f.get("extra") or {}).get("version"), f["file"]) for f in findings if f["domain"] == "sca"}
    return {"total": len(findings), "by_severity": by_sev, "by_domain": by_dom, "mois_status": st, "sca_packages": len(pk)}


def _write_outputs(ctx: Context, result: dict, formats: List[str]) -> None:
    from .reports import excel, html, sarif
    files = {}
    p = os.path.join(ctx.run_dir, "findings.json")
    write_json(p, {k: v for k, v in result.items() if k != "sbom_components"})
    files["findings.json"] = p
    if "sarif" in formats:
        files["results.sarif"] = sarif.write(ctx, result, os.path.join(ctx.run_dir, "results.sarif"))
    if "xlsx" in formats:
        files["조치관리대장.xlsx"] = excel.write(ctx, result, os.path.join(ctx.run_dir, "조치관리대장.xlsx"))
    if "html" in formats:
        files["진단보고서.html"] = html.write(ctx, result, os.path.join(ctx.run_dir, "진단보고서.html"))
    for k, v in (result.get("sbom_files") or {}).items():
        files[os.path.basename(v)] = os.path.join(ctx.root, v)
    log_p = os.path.join(ctx.run_dir, "logs.txt")
    with open(log_p, "w", encoding="utf-8") as f:
        f.write("\n".join(ctx.logs + ["[경고] " + w for w in ctx.warnings] + ["[오류] " + e for e in ctx.errors]))
    # ── 실행 매니페스트(증적 봉인) ──
    rules_hash = sha256_tree(RULES_DIR, (".yaml",))
    tools = {n: ctx.tools.info(n) for n in ("opengrep", "gitleaks", "syft", "osv-scanner", "hadolint", "checkov", "bandit")}
    cfg_hash = sha256_text(repr(sorted((k, repr(v)) for k, v in ctx.cfg.items() if not k.startswith("_"))))
    manifest = {
        "medsec_version": result["medsec_version"], "run_id": result["run_id"], "project": result["project"],
        "started": result["started"], "finished": result["finished"], "git": result["git"],
        "tools_lock_id": lock_id(),
        "tools": {n: {k: v for k, v in i.items() if k != "path"} for n, i in tools.items()},
        "rule_packs": {"used": [t.get("rule_packs") for t in ctx.targets], "rules_sha256": rules_hash},
        "skill_sha256": sha256_tree(os.path.join(SKILL_DIR, "engine", "medsec"), (".py",)),
        "config": {"path": rel(ctx.cfg["_config_path"], ctx.root) if ctx.cfg.get("_config_path") else None, "sha256": cfg_hash},
        "targets": result["targets"], "ai_on": result["ai_on"], "domains": result["domains"],
        "skipped": result["skipped"], "sca_source": result["sca_source"], "osv_db": result.get("osv_db"),
        "outputs": {name: {"path": rel(path, ctx.root), "sha256": sha256_file(path)} for name, path in files.items() if path and os.path.isfile(path)},
        "summary": result["summary"],
    }
    mp = os.path.join(ctx.run_dir, "run-manifest.json")
    write_json(mp, manifest)
    with open(os.path.join(ctx.out_root, "LATEST"), "w", encoding="utf-8") as f:
        f.write(ctx.run_id + "\n")
    result["outputs"] = {k: rel(v, ctx.root) for k, v in files.items()}
    result["outputs"]["run-manifest.json"] = rel(mp, ctx.root)
    result["run_dir"] = rel(ctx.run_dir, ctx.root)
