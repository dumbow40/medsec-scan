#!/usr/bin/env bash
# 배포본 생성: dist/medsec-scan-<버전>.zip + dist/SHA256SUMS
#  zip 안의 구조:  medsec-scan-<버전>/.claude/skills/medsec-scan/...  (그대로 프로젝트 루트에 복사)
#  --image <ghcr.io/...@sha256:...>  을 주면 image.lock 과 CI 템플릿의 이미지 digest 를 채운다.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKILL="$ROOT/skill/medsec-scan"
IMAGE_REF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE_REF="${2:-}"; shift 2 ;;
    *) echo "알 수 없는 옵션: $1" >&2; exit 2 ;;
  esac
done

VER="$(sed -n 's/^__version__ *= *"\(.*\)"/\1/p' "$SKILL/engine/medsec/__init__.py")"
[ -n "$VER" ] || { echo "버전을 읽지 못했습니다" >&2; exit 1; }
[ -d "$SKILL/engine/_vendor/yaml" ] && [ -d "$SKILL/engine/_vendor/openpyxl" ] \
  || { echo "engine/_vendor 가 없습니다. scripts/vendor-python.sh 를 먼저 실행하세요." >&2; exit 1; }

NAME="medsec-scan-$VER"
OUT="$ROOT/dist"
STAGE="$OUT/$NAME"
rm -rf "$STAGE" "$OUT/$NAME.zip"
mkdir -p "$STAGE/.claude/skills"

# 스킬 폴더 복사 (캐시·결과물·개발용 파일 제외)
tar -C "$ROOT/skill" --exclude='__pycache__' --exclude='*.pyc' --exclude='.medsec' --exclude='.DS_Store' \
    -cf - medsec-scan | tar -C "$STAGE/.claude/skills" -xf -
D="$STAGE/.claude/skills/medsec-scan"
cp "$ROOT/THIRD_PARTY_LICENSES.md" "$ROOT/LICENSE" "$ROOT/NOTICE" "$D/"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$STAGE/"
mkdir -p "$D/licenses" && cp "$ROOT"/licenses/* "$D/licenses/"
cp "$SKILL/README.md" "$STAGE/README.md"
chmod +x "$D"/bin/*

if [ -n "$IMAGE_REF" ]; then
  case "$IMAGE_REF" in *@sha256:*) ;; *) echo "--image 은 digest 형식이어야 합니다(…@sha256:…)" >&2; exit 2 ;; esac
  printf '# 이 배포본과 같은 버전의 진단 이미지 (릴리스 워크플로가 기록)\n%s\n' "$IMAGE_REF" > "$D/image.lock"
  DIGEST="${IMAGE_REF##*@sha256:}"
  sed -i.bak "s/__MEDSEC_IMAGE_DIGEST__/$DIGEST/" "$D/ci/github-actions.yml" && rm -f "$D/ci/github-actions.yml.bak"
fi

# 이미 실행 중인 규칙 시험 결과 등 남은 파일이 없도록 확인
if find "$STAGE" -name '.medsec' -o -name '__pycache__' | grep -q .; then
  echo "배포본에 결과물·캐시가 섞였습니다" >&2; exit 1
fi

(cd "$OUT" && zip -qr -X "$NAME.zip" "$NAME")
(cd "$OUT" && if command -v sha256sum >/dev/null; then sha256sum "$NAME.zip"; else shasum -a 256 "$NAME.zip"; fi > SHA256SUMS)
rm -rf "$STAGE"
echo "배포본: $OUT/$NAME.zip"
cat "$OUT/SHA256SUMS"
