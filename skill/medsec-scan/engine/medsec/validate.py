"""도구 유효성 확인(식약처 고시 제14조 대응, 설계서 §8) — 1단계 범위.

validation/<규칙팩>/<규칙파일명>.<확장자> 시험 코드의 주석 표시
  ruleid 표시: 다음 줄에서 탐지돼야 함 / ok 표시: 다음 줄에서 탐지되면 안 됨
를 opengrep test 로 확인하고, 규칙별·행안부 항목별 결과를 기록한다.
시험이 하나도 인식되지 않은 규칙파일은 '통과'로 보지 않는다.
"""
import glob
import json
import os
import shutil
import tempfile

import yaml

from .scanners.opengrep import rule_catalog
from .tools import Tools
from .util import RULES_DIR, VALIDATION_DIR, iso, run_cmd, sha256_tree, write_json


def run_validate(args) -> int:
    tools = Tools()
    exe = tools.path("opengrep")
    if not exe:
        print("opengrep 이 없습니다. bin/install-tools.sh 를 먼저 실행하세요.")
        return 1
    packs = sorted(d for d in os.listdir(RULES_DIR) if os.path.isdir(os.path.join(RULES_DIR, d)))
    files, rules_rows = [], []
    with tempfile.TemporaryDirectory() as tmp:
        for pk in packs:
            for rule in sorted(glob.glob(os.path.join(RULES_DIR, pk, "*.yaml"))):
                base = os.path.splitext(os.path.basename(rule))[0]
                with open(rule, encoding="utf-8") as f:
                    ids = [r["id"] for r in (yaml.safe_load(f) or {}).get("rules") or []]
                tests = [t for t in glob.glob(os.path.join(VALIDATION_DIR, pk, base + ".*")) if not t.endswith(".yaml")]
                if not tests:
                    files.append({"pack": pk, "rule_file": base, "status": "시험 코드 없음", "rules": len(ids)})
                    rules_rows += [{"rule": i, "pack": pk, "status": "미시험"} for i in ids]
                    continue
                d = os.path.join(tmp, pk, base)
                os.makedirs(d, exist_ok=True)
                shutil.copy(rule, os.path.join(d, base + ".yaml"))
                for t in tests:
                    shutil.copy(t, os.path.join(d, os.path.basename(t)))
                rc, so, se, _ = run_cmd([exe, "test", "--json", d], timeout=600)
                checks, errors = _parse(so)
                fails = [c for c in checks.values() if not c["passed"]]
                status = "통과" if checks and not fails and not errors else ("시험 인식 실패" if not checks else "실패")
                files.append({"pack": pk, "rule_file": base, "status": status, "rules": len(ids), "checked": len(checks),
                              "detail": "; ".join([c["detail"] for c in fails] + errors)})
                for i in ids:
                    c = checks.get(i)
                    rules_rows.append({"rule": i, "pack": pk,
                                       "status": "미시험(E2E 샘플로 확인)" if not c else ("통과" if c["passed"] else "실패"),
                                       "expected_lines": c["expected"] if c else 0})
    cat = rule_catalog(packs)
    by_item = {}
    for rid, m in cat.items():
        mid = m["medsec"].get("mois") or m["medsec"].get("ext") or "-"
        by_item.setdefault(mid, []).append(rid)
    ok_files = sum(1 for f in files if f["status"] == "통과")
    tested = [f for f in files if f["status"] != "시험 코드 없음"]
    report = {"checked": iso(), "opengrep": tools.info("opengrep")["version"],
              "rules_sha256": sha256_tree(RULES_DIR, (".yaml",)), "rule_count": len(cat),
              "rule_files": len(files), "rule_files_tested": len(tested), "rule_files_passed": ok_files,
              "rules_passed": sum(1 for r in rules_rows if r["status"] == "통과"),
              "files": files, "rules": rules_rows, "rules_by_item": by_item}
    out_dir = os.path.abspath(args.output or os.path.join(os.getcwd(), ".medsec", "validate"))
    write_json(os.path.join(out_dir, "validate-report.json"), report)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("■ 도구 유효성 확인 (opengrep %s)" % report["opengrep"])
        print("  규칙 %d개 중 시험 통과 %d개 · 규칙파일 %d개 중 통과 %d개"
              % (len(cat), report["rules_passed"], len(files), ok_files))
        for f in files:
            if f["status"] != "통과":
                print("  - [%s] %s/%s %s" % (f["status"], f["pack"], f["rule_file"], (f.get("detail") or "")[:300]))
        untested = [r["rule"] for r in rules_rows if r["status"].startswith("미시험")]
        if untested:
            print("  - 단위 시험 없는 규칙 %d개: %s" % (len(untested), ", ".join(untested)))
        print("  결과: %s" % os.path.join(out_dir, "validate-report.json"))
    return 0 if ok_files == len(tested) and tested else 1


def _parse(stdout: str):
    """opengrep test --json 결과 → ({규칙ID: {passed, expected, detail}}, [오류])"""
    try:
        data = json.loads(stdout or "{}")
    except ValueError:
        return {}, [(stdout or "")[-300:]]
    checks = {}
    for _, r in (data.get("results") or {}).items():
        for rid, chk in (r.get("checks") or {}).items():
            exp_n, details = 0, []
            for _, m in (chk.get("matches") or {}).items():
                exp, rep = set(m.get("expected_lines") or []), set(m.get("reported_lines") or [])
                exp_n += len(exp)
                if exp != rep:
                    details.append("%s 미탐지 줄=%s 오탐 줄=%s" % (rid, sorted(exp - rep), sorted(rep - exp)))
            checks[rid] = {"passed": bool(chk.get("passed")), "expected": exp_n, "detail": "; ".join(details)}
    errors = ["규칙 오류: %s" % str(e)[:200] for e in (data.get("config_with_errors") or [])]
    return checks, errors
