"""공통 유틸리티: 경로, 해시, 외부 명령 실행, 시간."""
import datetime
import hashlib
import json
import os
import subprocess
import time
from typing import Dict, List, Optional, Tuple

ENGINE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL_DIR = os.path.dirname(ENGINE_DIR)
RULES_DIR = os.path.join(SKILL_DIR, "rules")
MAPPINGS_DIR = os.path.join(SKILL_DIR, "mappings")
GUIDES_DIR = os.path.join(SKILL_DIR, "guides")
LANG_DIR = os.path.join(SKILL_DIR, "languages")
FW_DIR = os.path.join(SKILL_DIR, "frameworks")
VALIDATION_DIR = os.path.join(SKILL_DIR, "validation")
TOOLS_LOCK = os.path.join(SKILL_DIR, "tools.lock")

# 진단에서 항상 제외하는 경로 (의존성·빌드 산출물·하네스 자신·진단 결과)
DEFAULT_EXCLUDES = [
    "node_modules", ".git", ".medsec", ".claude", "dist", "build", "out", ".next", ".nuxt",
    ".svelte-kit", "coverage", ".turbo", ".cache", "vendor", ".venv", "venv", "env",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "target", ".gradle", "bin", "obj",
    "Pods", ".dart_tool", ".pub-cache", "DerivedData", ".idea", ".vscode",
]


def now_local() -> datetime.datetime:
    return datetime.datetime.now().astimezone()


def iso(dt: Optional[datetime.datetime] = None) -> str:
    return (dt or now_local()).isoformat(timespec="seconds")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_tree(root: str, exts: Tuple[str, ...] = ()) -> str:
    """디렉터리 안 파일들의 내용 해시를 경로 순서대로 합친 해시 (규칙팩 버전 식별용)."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            if exts and not fn.endswith(exts):
                continue
            p = os.path.join(dirpath, fn)
            h.update(os.path.relpath(p, root).encode("utf-8"))
            h.update(sha256_file(p).encode("ascii"))
    return h.hexdigest()


def lock_id() -> str:
    with open(TOOLS_LOCK, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:12]


def read_json(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def run_cmd(cmd: List[str], cwd: Optional[str] = None, timeout: int = 1800,
            env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str, float]:
    """외부 명령 실행. 셸을 거치지 않는다(shell=False). (종료코드, stdout, stderr, 소요초)"""
    start = time.time()
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           env=full_env, errors="replace")
        return p.returncode, p.stdout, p.stderr, time.time() - start
    except subprocess.TimeoutExpired:
        return 124, "", "시간 초과(%ds)" % timeout, time.time() - start
    except FileNotFoundError as e:
        return 127, "", str(e), time.time() - start


def rel(path: str, root: str) -> str:
    """루트 기준 상대 경로. 루트 밖이면(--output 을 밖에 준 경우) 절대 경로를 그대로 쓴다.

    '../../../../private/tmp/...' 처럼 끌려 올라가는 경로는 보고서에서 읽기 어렵다.
    """
    try:
        r = os.path.relpath(path, root)
    except ValueError:
        return path
    if r.startswith(".."):
        return os.path.abspath(path)
    return r.replace(os.sep, "/")


def is_excluded(relpath: str, extra: Optional[List[str]] = None) -> bool:
    parts = relpath.replace("\\", "/").split("/")
    ex = set(DEFAULT_EXCLUDES) | set(extra or [])
    return any(p in ex for p in parts[:-1]) or (parts and parts[0] in ex and len(parts) == 1)


def walk_files(root: str, extra_excludes: Optional[List[str]] = None, max_depth: int = 12):
    """제외 경로를 건너뛰며 파일 경로(절대)를 돌려준다."""
    ex = set(DEFAULT_EXCLUDES) | set(extra_excludes or [])
    root_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.count(os.sep) - root_depth
        dirnames[:] = [d for d in dirnames if d not in ex and not (depth >= max_depth)]
        for fn in filenames:
            yield os.path.join(dirpath, fn)


def read_lines(path: str, start: int, end: int, limit: int = 6) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return ""
    start = max(start, 1)
    end = max(end, start)
    end = min(end, start + limit - 1, len(lines))
    return "".join(lines[start - 1:end]).rstrip("\n")
