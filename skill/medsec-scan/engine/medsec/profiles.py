"""언어·프레임워크 프로필: 자동 탐지와 사용자 입력(--stack, medsec.yml) 처리.

- 프로필 정의는 languages/*.yml, frameworks/*.yml 에 있다. 파일을 추가하면 새 프로필이 된다.
- 진단 대상(target)은 매니페스트 파일(package.json 등)이 있는 폴더 단위로 나눈다.
- 사용자가 입력한 프로필은 자동 탐지보다 우선한다. 알 수 없는 이름은 오류로 거르지 않고
  'unknown' 으로 남겨 보고서에 '프로필 없음 → 제한적 진단'으로 표시한다.
"""
import fnmatch
import glob
import json
import os
import re
from typing import Dict, List, Optional, Tuple

import yaml

from .util import FW_DIR, LANG_DIR, rel, walk_files

MANIFESTS = [
    "package.json", "pyproject.toml", "requirements.txt", "Pipfile", "setup.py",
    "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "composer.json", "Gemfile",
    "pubspec.yaml", "Package.swift",
]
MANIFEST_GLOBS = ["*.csproj"]
LOCKFILES = [
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "npm-shrinkwrap.json", "bun.lock",
    "requirements.txt", "poetry.lock", "Pipfile.lock", "pdm.lock", "uv.lock",
    "go.mod", "pom.xml", "gradle.lockfile", "Gemfile.lock", "composer.lock", "Cargo.lock",
    "pubspec.lock", "packages.lock.json", "Package.resolved",
]


def _load_dir(d: str) -> Dict[str, dict]:
    out = {}
    for p in sorted(glob.glob(os.path.join(d, "*.yml"))):
        with open(p, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        out[data["id"]] = data
    return out


class Registry:
    def __init__(self):
        self.languages = _load_dir(LANG_DIR)
        self.frameworks = _load_dir(FW_DIR)
        self.alias = {}
        for kind, table in (("language", self.languages), ("framework", self.frameworks)):
            for pid, d in table.items():
                for name in [pid, d.get("name", "")] + list(d.get("aliases") or []):
                    key = _norm(str(name))
                    if key:
                        self.alias.setdefault(key, (kind, pid))

    def resolve(self, name: str) -> Optional[Tuple[str, str]]:
        return self.alias.get(_norm(name))

    def packs_for(self, profiles: List[str]) -> List[str]:
        packs: List[str] = []
        for p in profiles:
            d = self.languages.get(p) or self.frameworks.get(p)
            for pk in (d or {}).get("rule_packs") or []:
                if pk not in packs:
                    packs.append(pk)
        return packs

    def listing(self) -> dict:
        return {
            "languages": [{"id": k, "name": v["name"], "aliases": v.get("aliases") or [],
                           "confidence": v.get("confidence", "normal")} for k, v in self.languages.items()],
            "frameworks": [{"id": k, "name": v["name"], "languages": v.get("languages") or [],
                            "aliases": v.get("aliases") or []} for k, v in self.frameworks.items()],
        }


def _norm(s: str) -> str:
    return re.sub(r"[\s_]+", "", s.strip().lower())


# ───────────────────────── 매니페스트 해석 ─────────────────────────

def _read(path: str, limit: int = 2_000_000) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def _deps_of_dir(d: str) -> Dict[str, set]:
    """폴더 하나의 매니페스트에서 생태계별 의존성 이름을 모은다(소문자)."""
    deps: Dict[str, set] = {k: set() for k in ("npm", "pypi", "jvm", "go", "nuget", "composer", "gem", "pub")}
    pj = os.path.join(d, "package.json")
    if os.path.isfile(pj):
        try:
            data = json.loads(_read(pj))
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps["npm"].update(k.lower() for k in (data.get(key) or {}).keys())
        except ValueError:
            pass
    for fn in ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py"):
        p = os.path.join(d, fn)
        if os.path.isfile(p):
            for m in re.finditer(r"(?im)^[\s\"']*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:[<>=!~\[;\"']|$)", _read(p)):
                deps["pypi"].add(m.group(1).lower().replace("_", "-"))
            # pyproject 의 dependencies = ["django>=4", ...] 형식
            for m in re.finditer(r"[\"']([A-Za-z0-9][A-Za-z0-9._-]*)\s*[<>=!~\[;\"']", _read(p)):
                deps["pypi"].add(m.group(1).lower().replace("_", "-"))
    for fn in ("pom.xml", "build.gradle", "build.gradle.kts"):
        p = os.path.join(d, fn)
        if os.path.isfile(p):
            deps["jvm"].add(_read(p).lower())  # 문자열 포함 여부로 판정
    p = os.path.join(d, "go.mod")
    if os.path.isfile(p):
        for m in re.finditer(r"(?m)^\s*(?:require\s+)?([a-z0-9.\-]+/[^\s]+)\s+v", _read(p)):
            deps["go"].add(m.group(1).lower())
    for p in glob.glob(os.path.join(d, "*.csproj")):
        txt = _read(p)
        deps["nuget"].update(m.lower() for m in re.findall(r'Include="([^"]+)"', txt))
        deps["nuget"].update(m.lower() for m in re.findall(r'Sdk="([^"]+)"', txt))
    p = os.path.join(d, "composer.json")
    if os.path.isfile(p):
        try:
            data = json.loads(_read(p))
            for key in ("require", "require-dev"):
                deps["composer"].update(k.lower() for k in (data.get(key) or {}).keys())
        except ValueError:
            pass
    p = os.path.join(d, "Gemfile")
    if os.path.isfile(p):
        deps["gem"].update(m.lower() for m in re.findall(r"""(?m)^\s*gem\s+['"]([^'"]+)['"]""", _read(p)))
    p = os.path.join(d, "pubspec.yaml")
    if os.path.isfile(p):
        try:
            data = yaml.safe_load(_read(p)) or {}
            for key in ("dependencies", "dev_dependencies"):
                deps["pub"].update(k.lower() for k in (data.get(key) or {}).keys())
        except yaml.YAMLError:
            pass
    return deps


def _has_manifest(d: str) -> bool:
    if any(os.path.isfile(os.path.join(d, m)) for m in MANIFESTS):
        return True
    return any(glob.glob(os.path.join(d, g)) for g in MANIFEST_GLOBS)


# ───────────────────────── 탐지 ─────────────────────────

def discover_targets(root: str, max_depth: int = 3, extra_excludes: Optional[List[str]] = None) -> List[str]:
    """매니페스트가 있는 폴더를 진단 대상으로 찾는다(절대경로). 없으면 [root]."""
    from .util import DEFAULT_EXCLUDES
    ex = set(DEFAULT_EXCLUDES) | set(extra_excludes or [])
    found = []
    root_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, _ in os.walk(root):
        depth = dirpath.count(os.sep) - root_depth
        dirnames[:] = sorted(d for d in dirnames if d not in ex and not d.startswith(".") and depth < max_depth)
        if _has_manifest(dirpath):
            found.append(dirpath)
    if not found:
        return [root]
    # 하위에 다른 대상이 있는 루트 폴더는 '루트 고유 파일'만 진단하도록 그대로 둔다(runner 가 하위 대상 제외)
    if root not in found:
        # 루트에 매니페스트가 없어도 루트 직속 소스가 있을 수 있으므로 포함하지 않는다(하위 대상이 전부 덮음)
        pass
    return found


def _file_signals(target: str, child_targets: List[str], extra_excludes: Optional[List[str]] = None):
    """대상 폴더(하위 대상 제외)의 확장자 개수, 파일명 집합, 모델 파일 목록."""
    ext_count: Dict[str, int] = {}
    names = set()
    model_files = []
    child_set = set(child_targets)
    for p in walk_files(target, extra_excludes):
        if any(p.startswith(c + os.sep) for c in child_set):
            continue
        base = os.path.basename(p)
        names.add(base)
        ext = os.path.splitext(base)[1].lower()
        if ext:
            ext_count[ext] = ext_count.get(ext, 0) + 1
        if ext in (".gguf", ".onnx", ".safetensors", ".pt", ".pth", ".h5", ".tflite", ".ckpt"):
            model_files.append(p)
    return ext_count, names, model_files


def _compose_images(target: str, child_targets: List[str]) -> List[str]:
    imgs = []
    for p in walk_files(target):
        if any(p.startswith(c + os.sep) for c in child_targets):
            continue
        b = os.path.basename(p).lower()
        if fnmatch.fnmatch(b, "*compose*.y*ml"):
            imgs += re.findall(r"(?m)^\s*image:\s*['\"]?([^\s'\"]+)", _read(p))
    return [i.lower() for i in imgs]


def detect(root: str, reg: Registry, extra_excludes: Optional[List[str]] = None) -> List[dict]:
    root = os.path.abspath(root)
    targets = discover_targets(root, extra_excludes=extra_excludes)
    result = []
    for t in targets:
        children = [o for o in targets if o != t and o.startswith(t + os.sep)]
        ext_count, names, model_files = _file_signals(t, children, extra_excludes)
        deps = _deps_of_dir(t)
        images = _compose_images(t, children)
        langs, fws, evidence = [], [], []
        for lid, ld in reg.languages.items():
            n = sum(ext_count.get(e, 0) for e in ld.get("extensions") or [])
            if n:
                langs.append(lid)
                evidence.append("%s: 소스 파일 %d개" % (ld["name"], n))
        for fid, fd in reg.frameworks.items():
            det = fd.get("detect") or {}
            why = None
            for eco in ("npm", "pypi", "go", "nuget", "composer", "gem", "pub"):
                for dep in det.get(eco) or []:
                    if dep.lower() in deps.get(eco, set()):
                        why = "%s 의존성 %s" % (eco, dep)
                        break
                if why:
                    break
            if not why and det.get("jvm"):
                blob = " ".join(deps.get("jvm") or [])
                for key in det["jvm"]:
                    if key.lower() in blob:
                        why = "빌드 파일에 %s" % key
                        break
            if not why:
                for fn in det.get("files") or []:
                    if fn in names:
                        why = "파일 %s" % fn
                        break
            if not why and det.get("extensions"):
                for e in det["extensions"]:
                    if ext_count.get(e):
                        why = "모델 파일(%s) %d개" % (e, ext_count[e])
                        break
            if not why:
                for img in det.get("compose_images") or []:
                    if any(i.startswith(img) for i in images):
                        why = "compose 이미지 %s" % img
                        break
            if why:
                fws.append(fid)
                evidence.append("%s: %s" % (fd["name"], why))
        result.append({
            "name": "root" if t == root else rel(t, root),
            "path": rel(t, root) if t != root else ".",
            "profiles": langs + fws,
            "source": "auto",
            "evidence": evidence,
            "children": [rel(c, root) for c in children],
            "model_files": [rel(m, root) for m in model_files],
            "unknown": [],
        })
    return result


# ───────────────────────── 사용자 입력 ─────────────────────────

def parse_stack_args(stack_args: List[str], reg: Registry) -> List[dict]:
    """--stack 값 해석. 형식: '[대상경로=]프로필1,프로필2'  예) backend=java,spring / vue,vite"""
    parsed = []
    for raw in stack_args or []:
        path, _, spec = raw.partition("=") if "=" in raw else ("", "", raw)
        names = [s for s in re.split(r"[,+/]", spec) if s.strip()]
        profiles, unknown = [], []
        for n in names:
            # "java:spring" 처럼 언어:프레임워크 형식도 허용
            for part in n.split(":"):
                part = part.strip()
                if not part:
                    continue
                r = reg.resolve(part)
                if r:
                    if r[1] not in profiles:
                        profiles.append(r[1])
                else:
                    unknown.append(part)
        parsed.append({"path": path.strip().strip("/") or None, "profiles": profiles, "unknown": unknown})
    return parsed


def apply_inputs(root: str, detected: List[dict], stack: List[dict], cfg_targets: List[dict],
                 reg: Registry) -> Tuple[List[dict], List[str]]:
    """자동 탐지 결과에 medsec.yml targets 와 --stack 입력을 덮어쓴다. (최종 대상, 경고목록)"""
    warnings = []
    by_path = {t["path"]: t for t in detected}

    def ensure(path: str, name: Optional[str] = None) -> dict:
        path = (path or ".").strip("/") or "."
        if path not in by_path:
            if not os.path.isdir(os.path.join(root, path)):
                warnings.append("입력한 진단 폴더가 없습니다: %s" % path)
            by_path[path] = {"name": name or path, "path": path, "profiles": [], "source": "input",
                             "evidence": [], "children": [], "model_files": [], "unknown": []}
        return by_path[path]

    for ct in cfg_targets or []:
        prof = ct.get("profiles", "auto")
        t = ensure(ct.get("path", "."), ct.get("name"))
        if ct.get("name"):
            t["name"] = ct["name"]
        if ct.get("image"):
            t["image"] = ct["image"]
        if prof != "auto":
            parsed = parse_stack_args([",".join(prof) if isinstance(prof, list) else str(prof)], reg)[0]
            t["profiles"], t["unknown"], t["source"] = parsed["profiles"], parsed["unknown"], "config"

    for s in stack or []:
        if s["path"] is None:
            if len(by_path) == 1:
                t = next(iter(by_path.values()))
            else:
                t = ensure(".")
                warnings.append("대상 폴더 없이 입력된 스택은 프로젝트 루트(.)에 적용했습니다: %s"
                                % ",".join(s["profiles"] + s["unknown"]))
        else:
            t = ensure(s["path"])
        t["profiles"], t["unknown"], t["source"] = s["profiles"], s["unknown"], "input"
        for u in s["unknown"]:
            warnings.append("지원 프로필이 없는 이름입니다(제한적 진단): %s" % u)

    # 사용자가 지정한 대상만 진단하도록 요청한 경우는 runner 에서 --target 으로 처리
    return list(by_path.values()), warnings
