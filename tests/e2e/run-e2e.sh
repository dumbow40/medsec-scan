#!/usr/bin/env bash
# medsec-scan E2E 시험: 샘플 프로젝트에 스킬 폴더를 '복사 설치'한 뒤 진단하고 기대 탐지 목록과 대조한다.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="${1:-$(mktemp -d)}"
APP="$WORK/medapp"
mkdir -p "$APP"
cp -R "$ROOT/tests/fixtures/medapp-sample/." "$APP/"
mkdir -p "$APP/.claude/skills"
cp -R "$ROOT/skill/medsec-scan" "$APP/.claude/skills/"
( cd "$APP" && git init -q && git add -A && git -c user.email=e2e@medsec -c user.name=e2e commit -qm "fixture" ) || true
cd "$APP"
bash .claude/skills/medsec-scan/bin/medsec-scan detect
bash .claude/skills/medsec-scan/bin/medsec-scan run
python3 - "$ROOT/tests/e2e/expected.json" "$APP" <<'PY'
import json, sys, os
exp = json.load(open(sys.argv[1], encoding="utf-8"))
app = sys.argv[2]
run = open(os.path.join(app, ".medsec", "LATEST")).read().strip()
res = json.load(open(os.path.join(app, ".medsec", run, "findings.json"), encoding="utf-8"))
got = {f["rule_id"] for f in res["findings"]}
pk = {f["extra"].get("package") for f in res["findings"] if f["domain"] == "sca"}
miss = [r for r in exp["must_detect"] if r not in got]
miss_pk = [p for p in exp["must_detect_packages"] if p not in pk]
prof = {t["name"]: t["profiles"] for t in res["targets"]}
miss_prof = {k: [p for p in v if p not in prof.get(k, [])] for k, v in exp["must_profiles"].items()}
miss_prof = {k: v for k, v in miss_prof.items() if v}
print("\n■ E2E 대조 결과")
print("  기대 규칙 %d개 중 탐지 %d개" % (len(exp["must_detect"]), len(exp["must_detect"]) - len(miss)))
print("  기대 취약 패키지 %s → 미탐지 %s" % (exp["must_detect_packages"], miss_pk or "없음"))
print("  프로필 누락: %s" % (miss_prof or "없음"))
for m in miss:
    print("  ✗ 미탐지:", m)
print("  추가 탐지(기대 목록 외): %s" % sorted(got - set(exp["must_detect"]))[:40])
sys.exit(1 if (miss or miss_pk or miss_prof) else 0)
PY
