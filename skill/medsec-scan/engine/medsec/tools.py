"""외부 진단 도구 위치·버전·고정(pinned) 여부 확인."""
import json
import os
import platform
import shutil
from typing import Dict, Optional

from .util import TOOLS_LOCK, lock_id, run_cmd


def current_platform() -> Optional[str]:
    s = platform.system().lower()
    m = platform.machine().lower()
    os_ = {"linux": "linux", "darwin": "darwin"}.get(s)
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m)
    return "%s-%s" % (os_, arch) if os_ and arch else None


def tools_dir() -> str:
    if os.environ.get("MEDSEC_TOOLS_DIR"):
        return os.environ["MEDSEC_TOOLS_DIR"]
    home = os.environ.get("MEDSEC_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "medsec-scan")
    return os.path.join(home, lock_id(), "bin")


VERSION_ARGS = {
    "opengrep": ["--version"], "gitleaks": ["version"], "syft": ["version"],
    "osv-scanner": ["--version"], "hadolint": ["--version"], "checkov": ["--version"], "bandit": ["--version"],
}


class Tools:
    def __init__(self):
        with open(TOOLS_LOCK, encoding="utf-8") as f:
            self.lock = json.load(f)
        self.dir = tools_dir()
        self.platform = current_platform()
        self._cache: Dict[str, dict] = {}

    def info(self, name: str) -> dict:
        if name in self._cache:
            return self._cache[name]
        spec = self.lock["tools"].get(name)
        bin_name = spec["bin"] if spec else name
        path, pinned, source = None, False, None
        cand = os.path.join(self.dir, bin_name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            path, source = cand, "medsec 고정 설치"
            mark = os.path.join(self.dir, ".%s.sha256" % name)
            expect = (spec or {}).get("assets", {}).get(self.platform or "", {}).get("sha256")
            if spec and expect and os.path.isfile(mark):
                with open(mark) as f:
                    pinned = f.read().strip() == expect
            if name == "checkov":
                pinned = True  # 고정 버전으로 가상환경에 설치됨
        else:
            found = shutil.which(bin_name)
            if found:
                path, source = found, "시스템 PATH (버전 고정 아님)"
        version = None
        if path:
            rc, out, err, _ = run_cmd([path] + VERSION_ARGS.get(name, ["--version"]), timeout=60)
            text = (out or err).strip().splitlines()
            version = text[0].strip() if text else None
            if name == "syft":
                for line in (out or "").splitlines():
                    if line.lower().startswith("version:"):
                        version = line.split(":", 1)[1].strip()
        expected = (spec or {}).get("version") or (self.lock.get("python_tools", {}).get(name, {}) or {}).get("version")
        res = {"name": name, "path": path, "available": bool(path), "pinned": pinned, "source": source,
               "version": version, "expected_version": expected,
               "license": (spec or self.lock.get("python_tools", {}).get(name) or {}).get("license")}
        self._cache[name] = res
        return res

    def path(self, name: str) -> Optional[str]:
        return self.info(name)["path"]
