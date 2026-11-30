#!/usr/bin/env bash
# [개발용] 엔진이 쓰는 순수 Python 라이브러리를 skill/medsec-scan/engine/_vendor 에 동봉한다.
#  - tools.lock 의 vendored_python 에 고정된 파일명·SHA-256 과 일치할 때만 동봉한다.
#  - 동봉 이유: 개발자가 pip 설치 없이 시스템 python3(3.9 이상)만으로 엔진을 실행하도록.
#  - 기존 파일은 덮어쓴다(삭제하지 않음).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKILL="$ROOT/skill/medsec-scan"
LOCK="$SKILL/tools.lock"
VENDOR="$SKILL/engine/_vendor"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$VENDOR/LICENSES" "$VENDOR/yaml" "$VENDOR/openpyxl" "$VENDOR/et_xmlfile"

python3 - "$LOCK" "$WORK" <<'PYEOF'
import json, sys, urllib.request, hashlib, os
lock = json.load(open(sys.argv[1], encoding="utf-8"))
work = sys.argv[2]
for name, v in lock["vendored_python"].items():
    meta = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{v['version']}/json"))
    url = next(u["url"] for u in meta["urls"] if u["filename"] == v["file"])
    data = urllib.request.urlopen(url).read()
    got = hashlib.sha256(data).hexdigest()
    if got != v["sha256"]:
        sys.exit(f"SHA-256 불일치: {v['file']} 기대 {v['sha256']} 실제 {got}")
    open(os.path.join(work, v["file"]), "wb").write(data)
    print("SHA-256 확인:", v["file"])
PYEOF

cd "$WORK"
tar -xzf pyyaml-6.0.2.tar.gz
cp -R pyyaml-6.0.2/lib/yaml/. "$VENDOR/yaml/"
cp pyyaml-6.0.2/LICENSE "$VENDOR/LICENSES/PyYAML-LICENSE"

mkdir x_openpyxl x_etxml
python3 -m zipfile -e openpyxl-3.1.5-py2.py3-none-any.whl x_openpyxl
python3 -m zipfile -e et_xmlfile-2.0.0-py3-none-any.whl x_etxml
cp -R x_openpyxl/openpyxl/. "$VENDOR/openpyxl/"
cp -R x_etxml/et_xmlfile/. "$VENDOR/et_xmlfile/"
cp "$(find x_openpyxl -ipath '*dist-info*' \( -iname 'LICEN*' \) -type f | head -1)" "$VENDOR/LICENSES/openpyxl-LICENSE"
cp "$(find x_etxml -ipath '*dist-info*' \( -iname 'LICEN*' \) -type f | head -1)" "$VENDOR/LICENSES/et_xmlfile-LICENSE"

cat > "$VENDOR/README.md" <<'EOF'
# 동봉 Python 라이브러리 (수정 금지)
`scripts/vendor-python.sh` 가 `tools.lock` 의 SHA-256 을 확인한 뒤 원본 그대로 복사한 것이다.

| 라이브러리 | 버전 | 라이선스 |
|---|---|---|
| PyYAML (순수 Python 구현) | 6.0.2 | MIT |
| openpyxl | 3.1.5 | MIT |
| et-xmlfile | 2.0.0 | MIT |
EOF
echo "동봉 완료 → $VENDOR"
