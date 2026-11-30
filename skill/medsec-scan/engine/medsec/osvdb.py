"""오프라인 취약점 DB(OSV 전체 덤프) — 받기·상태 확인·진단 시 대조(설계서 §5.5).

DB 폴더 구조는 OSV-Scanner 2.x 가 읽는 그대로다: <폴더>/osv-scalibr/<생태계>/all.zip
메타정보 <폴더>/medsec-osv-db.json 에 생태계별 기준 시각(서버 Last-Modified)·받은 시각·크기·SHA-256·MD5·레코드 수를 남긴다.

주의(OSV-Scanner 2.7.1 에서 확인): 필요한 생태계 DB 가 없으면 도구는 오류를 로그에만 남기고 정상 종료하며
그 생태계 구성요소는 결과에서 빠진다. 그래서 진단 전에 잠금 파일의 생태계와 DB 를 대조한다(inspect).
"""
import base64
import datetime
import email.utils
import hashlib
import json
import os
import urllib.error
import urllib.request
import zipfile
from typing import Dict, Iterable, List, Optional

from .util import iso, sha256_file

DEFAULT_URL = "https://osv-vulnerabilities.storage.googleapis.com"
META_FILE = "medsec-osv-db.json"
SUBDIR = "osv-scalibr"

# 잠금 파일 → OSV 생태계 이름(profiles.LOCKFILES 와 같은 목록)
LOCK_ECOSYSTEM = {
    "package-lock.json": "npm", "pnpm-lock.yaml": "npm", "yarn.lock": "npm", "npm-shrinkwrap.json": "npm", "bun.lock": "npm",
    "requirements.txt": "PyPI", "poetry.lock": "PyPI", "Pipfile.lock": "PyPI", "pdm.lock": "PyPI", "uv.lock": "PyPI",
    "go.mod": "Go", "pom.xml": "Maven", "gradle.lockfile": "Maven", "Gemfile.lock": "RubyGems",
    "composer.lock": "Packagist", "Cargo.lock": "crates.io", "pubspec.lock": "Pub", "packages.lock.json": "NuGet",
    "Package.resolved": "SwiftURL",
}
KNOWN = sorted(set(LOCK_ECOSYSTEM.values()))


def base_url() -> str:
    return (os.environ.get("MEDSEC_OSV_DB_URL") or DEFAULT_URL).rstrip("/")


def ecosystem_of(path: str) -> Optional[str]:
    return LOCK_ECOSYSTEM.get(os.path.basename(path))


def zip_path(db_dir: str, eco: str) -> str:
    return os.path.join(db_dir, SUBDIR, eco, "all.zip")


def load_meta(db_dir: str) -> dict:
    p = os.path.join(db_dir, META_FILE)
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_meta(db_dir: str, meta: dict) -> None:
    p = os.path.join(db_dir, META_FILE)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)


def _http_time(value: Optional[str]) -> Optional[str]:
    """'Mon, 30 Nov 2026 11:33:17 GMT' → 현지 시각 ISO."""
    if not value:
        return None
    try:
        return email.utils.parsedate_to_datetime(value).astimezone().isoformat(timespec="seconds")
    except (TypeError, ValueError):
        return None


def _md5_of(headers) -> Optional[str]:
    """GCS 의 x-goog-hash: md5=<base64> → 16진수."""
    for h in headers.get_all("x-goog-hash") or []:
        for part in h.split(","):
            k, _, v = part.strip().partition("=")
            if k == "md5" and v:
                try:
                    return base64.b64decode(v).hex()
                except ValueError:
                    return None
    return None


def _head(url: str) -> dict:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "medsec-scan"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return {"md5": _md5_of(r.headers), "last_modified": _http_time(r.headers.get("Last-Modified")),
                "size": int(r.headers.get("Content-Length") or 0)}


def age_days(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        t = datetime.datetime.fromisoformat(ts)
    except ValueError:
        return None
    now = datetime.datetime.now(t.tzinfo) if t.tzinfo else datetime.datetime.now()
    return round((now - t).total_seconds() / 86400.0, 1)


def ecosystems_in(root: str) -> List[str]:
    from .util import walk_files
    found = set()
    for p in walk_files(root, None):
        eco = ecosystem_of(p)
        if eco:
            found.add(eco)
    return sorted(found)


def update(db_dir: str, ecosystems: Iterable[str], log=print) -> int:
    """생태계별 all.zip 을 받는다. 서버 MD5 가 이전과 같으면 건너뛴다. 실패가 하나라도 있으면 1."""
    os.makedirs(db_dir, exist_ok=True)
    meta = load_meta(db_dir)
    meta.setdefault("format", 1)
    meta["source"] = base_url()
    entries = meta.setdefault("ecosystems", {})
    failed = 0
    for eco in ecosystems:
        url = "%s/%s/all.zip" % (base_url(), eco)
        dest = zip_path(db_dir, eco)
        try:
            head = _head(url)
        except urllib.error.HTTPError as e:
            hint = " (생태계 이름은 대소문자까지 정확히: %s)" % ", ".join(KNOWN) if e.code == 404 else ""
            log("  ✗ %-10s 서버 확인 실패: HTTP %s%s" % (eco, e.code, hint))
            failed += 1
            continue
        except (urllib.error.URLError, OSError) as e:
            log("  ✗ %-10s 서버에 접속하지 못했습니다: %s (프록시는 HTTPS_PROXY, 사내 미러는 MEDSEC_OSV_DB_URL)" % (eco, e))
            failed += 1
            continue
        old = entries.get(eco) or {}
        if old.get("md5") and head["md5"] == old["md5"] and os.path.isfile(dest) and os.path.getsize(dest) == old.get("size"):
            log("  = %-10s 변경 없음 (기준 %s)" % (eco, old.get("last_modified") or "-"))
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        part = dest + ".part"
        md5, sha, got, step = hashlib.md5(), hashlib.sha256(), 0, max(head["size"] // 4, 1)
        mark = step
        log("  ↓ %-10s 받는 중 %.1fMB …" % (eco, head["size"] / 1e6))
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "medsec-scan"})
            with urllib.request.urlopen(req, timeout=120) as r, open(part, "wb") as out:
                for chunk in iter(lambda: r.read(1024 * 1024), b""):
                    out.write(chunk)
                    md5.update(chunk)
                    sha.update(chunk)
                    got += len(chunk)
                    if head["size"] and got >= mark and got < head["size"]:
                        log("      %d%%" % (got * 100 // head["size"]))
                        mark += step
            if head["md5"] and md5.hexdigest() != head["md5"]:
                raise ValueError("MD5 불일치(서버 %s, 받은 파일 %s)" % (head["md5"], md5.hexdigest()))
            if head["size"] and got != head["size"]:
                raise ValueError("크기 불일치(서버 %d, 받은 파일 %d)" % (head["size"], got))
            with zipfile.ZipFile(part) as z:
                records = sum(1 for n in z.namelist() if n.endswith(".json"))
            os.replace(part, dest)
        except Exception as e:  # 받는 중 끊김·검증 실패 — 기존 DB 는 그대로 둔다
            if os.path.exists(part):
                os.remove(part)
            log("  ✗ %-10s 받기 실패: %s (기존 DB 는 유지)" % (eco, e))
            failed += 1
            continue
        entries[eco] = {"last_modified": head["last_modified"], "downloaded_at": iso(), "size": got,
                        "sha256": sha.hexdigest(), "md5": md5.hexdigest(), "records": records, "url": url}
        _save_meta(db_dir, meta)
        log("  ✓ %-10s 완료 — 레코드 %d개, 기준 %s" % (eco, records, head["last_modified"] or "-"))
    meta["updated_at"] = iso()
    _save_meta(db_dir, meta)
    return 1 if failed else 0


def inspect(db_dir: str, needed: Iterable[str], max_age_days: float = 7, verify: bool = True) -> dict:
    """진단 전 대조. available/missing 생태계, 증적용 항목, 경고 문구를 돌려준다."""
    meta = load_meta(db_dir)
    entries = meta.get("ecosystems") or {}
    out = {"dir": db_dir, "available": [], "missing": [], "entries": {}, "warnings": []}
    for eco in sorted(set(needed)):
        p = zip_path(db_dir, eco)
        if not os.path.isfile(p):
            out["missing"].append(eco)
            continue
        out["available"].append(eco)
        m = entries.get(eco) or {}
        sha = sha256_file(p) if verify else m.get("sha256")
        e = {"last_modified": m.get("last_modified"), "downloaded_at": m.get("downloaded_at"),
             "records": m.get("records"), "sha256": sha}
        if not m:
            out["warnings"].append("오프라인 취약점 DB(%s)에 메타정보가 없어 DB 기준 시각을 확인할 수 없습니다. "
                                   "'medsec-scan osv-db update' 로 받은 DB 를 쓰십시오." % eco)
        elif verify and m.get("sha256") and sha != m["sha256"]:
            out["warnings"].append("오프라인 취약점 DB(%s) 파일이 받은 뒤 바뀌었습니다(SHA-256 불일치). 다시 받으십시오." % eco)
        age = age_days(m.get("last_modified"))
        if age is not None and age > max_age_days:
            out["warnings"].append("오프라인 취약점 DB(%s) 기준 시각이 %.0f일 지났습니다(%s). 최근 공개된 취약점이 빠졌을 수 있으니 DB 를 갱신하십시오."
                                   % (eco, age, m.get("last_modified")))
        out["entries"][eco] = e
    return out


def source_label(info: dict) -> str:
    """보고서 출처 문구 — 기준 시각이 드러나게."""
    parts = []
    for eco in info.get("available") or []:
        lm = (info["entries"].get(eco) or {}).get("last_modified")
        parts.append("%s %s 기준" % (eco, lm[:16].replace("T", " ") if lm else "기준 시각 미확인"))
    return "OSV 오프라인 DB — %s" % (", ".join(parts) or "해당 생태계 없음")


def status(db_dir: str, log=print) -> int:
    meta = load_meta(db_dir)
    entries = meta.get("ecosystems") or {}
    on_disk = sorted(d for d in (os.listdir(os.path.join(db_dir, SUBDIR)) if os.path.isdir(os.path.join(db_dir, SUBDIR)) else [])
                     if os.path.isfile(zip_path(db_dir, d)))
    if not on_disk:
        log("  DB 가 없습니다: %s" % db_dir)
        return 1
    log("  폴더 %s (출처 %s, 마지막 갱신 실행 %s)" % (db_dir, meta.get("source") or "-", meta.get("updated_at") or "-"))
    for eco in on_disk:
        m = entries.get(eco) or {}
        age = age_days(m.get("last_modified"))
        log("  %-10s 기준 %-25s %s  레코드 %s  %.1fMB" % (
            eco, m.get("last_modified") or "미확인(메타정보 없음)", ("(%.1f일 경과)" % age) if age is not None else "",
            m.get("records") if m.get("records") is not None else "-", os.path.getsize(zip_path(db_dir, eco)) / 1e6))
    return 0
