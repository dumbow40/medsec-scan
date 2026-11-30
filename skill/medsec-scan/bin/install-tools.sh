#!/usr/bin/env bash
# medsec-scan 진단 도구 설치 스크립트
#  - tools.lock 에 고정된 버전만 내려받고, SHA-256 이 다르면 즉시 중단한다.
#  - 설치 위치: ${MEDSEC_HOME:-~/.cache/medsec-scan}/<tools.lock 해시 12자리>/bin
#    (진단 대상 프로젝트 폴더에는 아무것도 설치하지 않는다)
#  - macOS 기본 bash(3.2)에서도 동작하도록 작성했다.
set -euo pipefail

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="$SKILL_DIR/tools.lock"
PY="${MEDSEC_PYTHON:-python3}"
WITH_CHECKOV=0
ONLY=""

usage() {
  cat <<'USAGE'
사용법: install-tools.sh [--with-checkov] [--only 도구1,도구2] [--print-dir]
  --with-checkov  Checkov(IaC 점검, Python 3.10 이상 필요)도 설치합니다. 용량이 커서 기본은 설치하지 않습니다.
  --only          지정한 도구만 설치합니다. 예) --only opengrep,gitleaks
  --print-dir     도구 설치 경로만 출력합니다.
환경변수: MEDSEC_HOME(설치 루트), MEDSEC_PYTHON(파이썬 실행 파일)
USAGE
}

PRINT_DIR=0
while [ $# -gt 0 ]; do
  case "$1" in
    --with-checkov) WITH_CHECKOV=1 ;;
    --only) shift; ONLY="${1:-}" ;;
    --print-dir) PRINT_DIR=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "알 수 없는 옵션: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

die() { echo "[medsec-scan] 오류: $*" >&2; exit 1; }
info() { echo "[medsec-scan] $*"; }

command -v "$PY" >/dev/null 2>&1 || die "python3 가 필요합니다 (3.9 이상)."
command -v curl >/dev/null 2>&1 || die "curl 이 필요합니다."
[ -f "$LOCK" ] || die "tools.lock 을 찾을 수 없습니다: $LOCK"

LOCK_ID="$("$PY" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest()[:12])' "$LOCK")"
MEDSEC_HOME="${MEDSEC_HOME:-$HOME/.cache/medsec-scan}"
DEST="$MEDSEC_HOME/$LOCK_ID"
BIN="$DEST/bin"
if [ "$PRINT_DIR" = 1 ]; then echo "$BIN"; exit 0; fi
mkdir -p "$BIN"

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  *) die "지원하지 않는 운영체제입니다: $(uname -s) (Linux·macOS 지원, Windows 는 WSL 또는 Docker 사용)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "지원하지 않는 CPU 아키텍처입니다: $(uname -m)" ;;
esac
PLATFORM="$OS-$ARCH"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

in_only() {
  [ -z "$ONLY" ] && return 0
  case ",$ONLY," in *",$1,"*) return 0 ;; esac
  return 1
}

info "플랫폼: $PLATFORM / 설치 경로: $BIN"

# tools.lock → "이름|종류|실행파일|압축내경로|URL|SHA256" 한 줄씩
TOOL_LINES="$("$PY" - "$LOCK" "$PLATFORM" <<'PYEOF'
import json, sys
lock = json.load(open(sys.argv[1], encoding="utf-8"))
plat = sys.argv[2]
for name, t in lock["tools"].items():
    a = t["assets"].get(plat)
    if not a:
        print(f"{name}|unsupported||||")
        continue
    url = t["url"].replace("{asset}", a["asset"])
    print("|".join([name, t["kind"], t["bin"], t.get("member", ""), url, a["sha256"]]))
PYEOF
)"

FAILED=""
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

while IFS='|' read -r NAME KIND BINNAME MEMBER URL SHA; do
  [ -z "$NAME" ] && continue
  in_only "$NAME" || continue
  if [ "$KIND" = "unsupported" ]; then
    info "건너뜀: $NAME — 이 플랫폼용 배포본이 없습니다."
    continue
  fi
  MARK="$BIN/.$NAME.sha256"
  if [ -x "$BIN/$BINNAME" ] && [ -f "$MARK" ] && [ "$(cat "$MARK")" = "$SHA" ]; then
    info "이미 설치됨: $NAME"
    continue
  fi
  WORK="$TMP_ROOT/$NAME"; mkdir -p "$WORK"
  FILE="$WORK/download"
  info "내려받는 중: $NAME ($URL)"
  if ! curl -fsSL --retry 3 --connect-timeout 20 -o "$FILE" "$URL"; then
    echo "[medsec-scan] 실패: $NAME 내려받기 실패" >&2; FAILED="$FAILED $NAME"; continue
  fi
  GOT="$(sha256_of "$FILE")"
  if [ "$GOT" != "$SHA" ]; then
    echo "[medsec-scan] 중단: $NAME SHA-256 불일치 (기대 $SHA / 실제 $GOT) — 변조 가능성이 있어 설치하지 않습니다." >&2
    FAILED="$FAILED $NAME"; continue
  fi
  if [ "$KIND" = "binary" ]; then
    install -m 0755 "$FILE" "$BIN/$BINNAME"
  elif [ "$KIND" = "tar.gz" ]; then
    tar -xzf "$FILE" -C "$WORK" "$MEMBER"
    install -m 0755 "$WORK/$MEMBER" "$BIN/$BINNAME"
  else
    echo "[medsec-scan] 알 수 없는 배포 형식: $KIND" >&2; FAILED="$FAILED $NAME"; continue
  fi
  echo "$SHA" > "$MARK"
  info "설치 완료: $NAME (SHA-256 확인)"
done <<EOF
$TOOL_LINES
EOF

if [ "$WITH_CHECKOV" = 1 ] && in_only checkov; then
  CK_VER="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["python_tools"]["checkov"]["version"])' "$LOCK")"
  if "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'; then
    info "Checkov $CK_VER 설치 중 (가상환경: $DEST/checkov-venv)"
    # 중간에 끊겨 pip 가 없는 가상환경이 남아 있으면 새로 만든다
    if ! "$DEST/checkov-venv/bin/python" -m pip --version >/dev/null 2>&1; then
      "$PY" -m venv --clear "$DEST/checkov-venv" \
        || { echo "[medsec-scan] 실패: 가상환경 생성 실패 — Ubuntu/Debian 은 python3-venv 패키지가 필요합니다" >&2; }
    fi
    "$DEST/checkov-venv/bin/python" -m pip install --quiet --disable-pip-version-check "checkov==$CK_VER" \
      && ln -sf "$DEST/checkov-venv/bin/checkov" "$BIN/checkov" \
      && info "설치 완료: checkov $CK_VER" \
      || { echo "[medsec-scan] 실패: checkov 설치 실패" >&2; FAILED="$FAILED checkov"; }
  else
    info "건너뜀: checkov — Python 3.10 이상이 필요합니다 (현재 $("$PY" -V 2>&1))."
  fi
fi

"$PY" - "$LOCK" "$DEST" "$PLATFORM" <<'PYEOF'
import json, sys, os, datetime
lock = json.load(open(sys.argv[1], encoding="utf-8"))
dest, plat = sys.argv[2], sys.argv[3]
binp = os.path.join(dest, "bin")
state = {"platform": plat, "installed_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "tools": {}}
for name, t in lock["tools"].items():
    state["tools"][name] = {"version": t["version"], "present": os.path.exists(os.path.join(binp, t["bin"]))}
state["tools"]["checkov"] = {"version": lock["python_tools"]["checkov"]["version"], "present": os.path.exists(os.path.join(binp, "checkov"))}
json.dump(state, open(os.path.join(dest, "installed.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PYEOF

if [ -n "$FAILED" ]; then
  echo "[medsec-scan] 일부 도구 설치에 실패했습니다:$FAILED" >&2
  echo "[medsec-scan] 실패한 도구의 진단 영역은 '미실행'으로 보고서에 표시됩니다." >&2
  exit 1
fi
info "모든 도구 설치 완료 → $BIN"
