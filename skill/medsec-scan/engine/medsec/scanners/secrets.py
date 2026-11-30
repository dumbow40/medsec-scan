"""Gitleaks(시크릿) 어댑터 — 작업 트리와 git 이력을 모두 점검하고 비밀값은 가린다(--redact)."""
import json
import os
from typing import List

from ..model import new_finding
from ..util import rel, run_cmd

CONFIG = """# medsec-scan 이 실행 시 생성하는 Gitleaks 설정 (기본 규칙 + 제외 경로)
[extend]
useDefault = true

[[allowlists]]
description = "medsec-scan 하네스 자신·진단 결과·의존성 폴더 제외"
paths = [
  '''(^|/)\\.claude/skills/medsec-scan/''',
  '''(^|/)\\.medsec/''',
  '''(^|/)node_modules/''',
  '''(^|/)(dist|build|\\.next|coverage)/''',
]
"""


def run(ctx) -> List[dict]:
    exe = ctx.tools.path("gitleaks")
    if not exe:
        ctx.skip("secrets", "gitleaks 미설치")
        return []
    cfg = os.path.join(ctx.raw_dir, "gitleaks.toml")
    with open(cfg, "w", encoding="utf-8") as f:
        f.write(CONFIG)
    reports = []
    out_dir = os.path.join(ctx.raw_dir, "gitleaks-dir.json")
    rc, so, se, dur = run_cmd([exe, "dir", "--config", cfg, "--redact", "--exit-code", "0", "--no-banner",
                               "--report-format", "json", "--report-path", out_dir, ctx.root], timeout=1800)
    ctx.log("gitleaks dir rc=%s %.1fs" % (rc, dur))
    reports.append(("작업 트리", out_dir))
    if os.path.isdir(os.path.join(ctx.root, ".git")) and ctx.cfg.get("secrets_git_history", True):
        out_git = os.path.join(ctx.raw_dir, "gitleaks-git.json")
        rc, so, se, dur = run_cmd([exe, "git", "--config", cfg, "--redact", "--exit-code", "0", "--no-banner",
                                   "--report-format", "json", "--report-path", out_git, ctx.root], timeout=1800)
        ctx.log("gitleaks git rc=%s %.1fs" % (rc, dur))
        reports.append(("git 이력", out_git))
    findings, seen = [], set()
    for scope, path in reports:
        if not os.path.isfile(path):
            ctx.error("gitleaks 결과 없음(%s)" % scope)
            continue
        with open(path, encoding="utf-8") as f:
            try:
                items = json.load(f) or []
            except ValueError:
                items = []
        for it in items:
            fpath = it.get("File", "")
            abs_p = fpath if os.path.isabs(fpath) else os.path.join(ctx.root, fpath)
            relp = rel(abs_p, ctx.root)
            key = (relp, it.get("StartLine"), it.get("RuleID"))
            if key in seen:
                continue
            seen.add(key)
            commit = it.get("Commit") or ""
            msg = "%s 형식의 비밀값이 발견됐습니다. 값을 폐기·교체하고 시크릿 매니저·환경변수로 옮기세요." % (it.get("Description") or it.get("RuleID"))
            if commit:
                msg += " git 이력(커밋 %s)에 남아 있으므로 코드에서 지워도 노출된 것으로 보고 교체해야 합니다." % commit[:10]
            fnd = new_finding(domain="secrets", tool="gitleaks", rule_id="gitleaks." + str(it.get("RuleID")),
                              title="하드코드된 비밀값(%s)" % it.get("RuleID"), message=msg, severity="high",
                              file=relp, line=it.get("StartLine") or 0, end_line=it.get("EndLine"),
                              mois="MOIS-I2-06", confidence="high",
                              extra={"scope": scope, "commit": commit[:12], "rule": it.get("RuleID")},
                              snippet=(it.get("Match") or "").replace(it.get("Secret") or "\0", "REDACTED")[:200])
            fnd["snippet_raw"] = "%s|%s" % (it.get("RuleID"), it.get("Fingerprint") or it.get("StartLine"))
            findings.append(fnd)
    return findings
