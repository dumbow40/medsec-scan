"""SBOM(Syft) + 구성요소 취약점(OSV-Scanner, 대체: npm 레지스트리 취약점 조회) 어댑터.

취약점 출처
  - 오프라인 DB 지정 시(MEDSEC_OSV_DB 또는 설정 sca.osv_db): OSV-Scanner 오프라인 조회만 한다(설계서 §5.5).
    DB 에 없는 생태계는 '미점검'으로 경고하고, DB 기준 시각·SHA-256 을 결과·매니페스트에 남긴다.
  - 지정하지 않으면: 1) OSV-Scanner 온라인(api.osv.dev)
                   2) 실패 시 npm 구성요소에 한해 npm 레지스트리 bulk advisory API (GitHub Advisory DB 기반, npm audit 과 동일 출처)
사용한 출처를 실행 매니페스트·보고서에 기록한다.
"""
import json
import os
import re
import urllib.error
import urllib.request
from typing import Dict, List, Tuple

from ..model import new_finding
from ..profiles import LOCKFILES
from ..semver import satisfies
from ..util import DEFAULT_EXCLUDES, iso, rel, run_cmd, walk_files

SEV_MAP = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low", "info": "info"}
NET_ERR = re.compile(r"(?i)(dial tcp|no such host|connection refused|proxyconnect|context deadline|i/o timeout|"
                     r"tls|forbidden|403|x509|network is unreachable|failed to (query|fetch|download)|allow ?list|"
                     r"max retries|request failed|api\.osv\.dev)")


def find_lockfiles(ctx) -> List[str]:
    out = []
    for p in walk_files(ctx.root, ctx.cfg.get("exclude")):
        if os.path.basename(p) in LOCKFILES:
            out.append(p)
    return sorted(out)


# ───────────────────────── SBOM ─────────────────────────

def sbom(ctx) -> Tuple[List[dict], Dict[str, str]]:
    exe = ctx.tools.path("syft")
    if not exe:
        ctx.skip("sca_sbom", "syft 미설치 — SBOM 미생성")
        return [], {}
    cdx = os.path.join(ctx.run_dir, "sbom.cdx.json")
    spdx = os.path.join(ctx.run_dir, "sbom.spdx.json")
    cmd = [exe, "scan", "dir:" + ctx.root, "-o", "cyclonedx-json=" + cdx, "-o", "spdx-json=" + spdx,
           "--source-name", ctx.project_name, "-q"]
    for ex in DEFAULT_EXCLUDES + list(ctx.cfg.get("exclude") or []):
        cmd += ["--exclude", "./**/%s/**" % ex]
    rc, so, se, dur = run_cmd(cmd, cwd=ctx.root, timeout=1800,
                              env={"SYFT_CHECK_FOR_APP_UPDATE": "false"})
    ctx.log("syft rc=%s %.1fs" % (rc, dur))
    if rc != 0 or not os.path.isfile(cdx):
        ctx.error("SBOM 생성 실패: %s" % (se or so)[-400:])
        return [], {}
    with open(cdx, encoding="utf-8") as f:
        doc = json.load(f)
    comps = []
    for c in doc.get("components") or []:
        if c.get("type") not in ("library", "framework", None, "application"):
            continue
        locs = [p.get("value") for p in c.get("properties") or [] if str(p.get("name", "")).startswith("syft:location:") and str(p.get("name")).endswith(":path")]
        lic = []
        for l in c.get("licenses") or []:
            lic.append((l.get("license") or {}).get("id") or (l.get("license") or {}).get("name") or l.get("expression") or "")
        comps.append({"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl") or "",
                      "type": c.get("type"), "licenses": [x for x in lic if x],
                      "locations": [x.lstrip("/") for x in locs if x]})
    return comps, {"cyclonedx": cdx, "spdx": spdx}


# ───────────────────────── OSV ─────────────────────────

def offline_db_dir(ctx) -> str:
    """오프라인 취약점 DB 폴더(설계서 §5.5). 환경변수 MEDSEC_OSV_DB 가 설정 sca.osv_db 보다 우선."""
    d = os.environ.get("MEDSEC_OSV_DB") or ((ctx.cfg.get("sca") or {}).get("osv_db") or "")
    if d and not os.path.isabs(d):
        d = os.path.join(ctx.root, d)
    return os.path.normpath(d) if d else ""


def _offline_prepare(ctx, lockfiles: List[str], db_dir: str) -> List[str]:
    """DB 에 있는 생태계의 잠금 파일만 넘긴다. 없는 생태계는 도구가 조용히 빼므로 여기서 '미점검'으로 알린다."""
    from .. import osvdb
    needed = {}
    for lf in lockfiles:
        eco = osvdb.ecosystem_of(lf)
        if eco:
            needed.setdefault(eco, []).append(lf)
    max_age = float((ctx.cfg.get("sca") or {}).get("osv_db_max_age_days") or 7)
    if not os.path.isdir(db_dir):
        ctx.warn("오프라인 취약점 DB 폴더가 없습니다: %s — 'medsec-scan osv-db update --dir <폴더>' 로 먼저 받으십시오." % db_dir)
    info = osvdb.inspect(db_dir, needed.keys(), max_age_days=max_age)
    for w in info["warnings"]:
        ctx.warn(w)
    for eco in info["missing"]:
        ctx.warn("오프라인 취약점 DB 에 %s 가 없어 %s 의 구성요소는 취약점 미점검입니다. "
                 "'medsec-scan osv-db update --dir <폴더> --ecosystems %s' 로 받으십시오."
                 % (eco, ", ".join(rel(x, ctx.root) for x in needed[eco]), eco))
    ctx.osv_db = {"dir": rel(db_dir, ctx.root), "ecosystems": info["entries"], "missing": info["missing"]}
    ctx.osv_db_label = osvdb.source_label(info)
    return [lf for eco in info["available"] for lf in needed[eco]]


def _osv(ctx, lockfiles: List[str]) -> Tuple[List[dict], str]:
    exe = ctx.tools.path("osv-scanner")
    if not exe or not lockfiles:
        return [], "osv-scanner 없음" if not exe else "잠금 파일 없음"
    out = os.path.join(ctx.raw_dir, "osv.json")
    cmd = [exe, "scan", "source", "--format", "json", "--output-file", out]
    offline_db = offline_db_dir(ctx)
    if offline_db:
        lockfiles = _offline_prepare(ctx, lockfiles, offline_db)
        if not lockfiles:
            return [], ctx.osv_db_label
        cmd += ["--offline-vulnerabilities"]
    for lf in lockfiles:
        cmd += ["-L", lf]
    env = {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": offline_db} if offline_db else None
    rc, so, se, dur = run_cmd(cmd, cwd=ctx.root, timeout=1800, env=env)
    ctx.log("osv-scanner rc=%s %.1fs" % (rc, dur))
    for eco in sorted(set(re.findall(r"could not load db for (\S+) ecosystem", se or ""))):
        ctx.warn("OSV-Scanner 가 %s 취약점 DB 를 읽지 못했습니다. 해당 구성요소는 취약점 미점검입니다(상세: logs.txt)." % eco)
    if rc not in (0, 1) or not os.path.isfile(out):
        reason = "네트워크 차단" if NET_ERR.search(se or "") else "실행 오류"
        return [], "OSV 실패(%s): %s" % (reason, (se or so).strip().splitlines()[-1:] or "")
    with open(out, encoding="utf-8") as f:
        data = json.load(f)
    findings = []
    for res in data.get("results") or []:
        src = rel((res.get("source") or {}).get("path", ""), ctx.root)
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            groups = {tuple(g.get("ids") or []): g for g in pkg.get("groups") or []}
            for v in pkg.get("vulnerabilities") or []:
                sev = _osv_severity(v, groups)
                fixed = _osv_fixed(v, p)
                findings.append(_sca_finding(ctx, "osv-scanner", v.get("id"), p.get("name"), p.get("version"),
                                             p.get("ecosystem"), v.get("summary") or v.get("details", "")[:200],
                                             sev, src, fixed, v.get("aliases") or [], (v.get("database_specific") or {}).get("cwe_ids") or []))
    return findings, ctx.osv_db_label if offline_db else "OSV(api.osv.dev)"


def _osv_pkg_key(p: dict) -> Tuple[str, str]:
    """생태계('Debian:12' 는 'Debian')와 이름. PyPI 는 이름의 대소문자와 -·_·. 을 구분하지 않는다(PEP 503)."""
    eco, name = str(p.get("ecosystem") or "").split(":")[0], str(p.get("name") or "")
    return eco, (re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name)


def _osv_fixed(v: dict, p: dict) -> List[str]:
    """권고문의 affected 중 이 패키지의 항목에서만 수정 버전을 모은다.

    권고문 하나에는 같은 취약점을 공유하는 다른 패키지도 함께 실리고 수정 버전은 패키지마다 다르다
    (예: GHSA-p8p7-x288-28g6 의 3.0.0 은 @cypress/request 의 수정 버전이고 request 에는 없다).
    이름이 맞는 항목이 하나도 없으면 표기 차이로 보고 전체를 쓴다.
    """
    affected = v.get("affected") or []
    own = [a for a in affected if _osv_pkg_key(a.get("package") or {}) == _osv_pkg_key(p)]
    return sorted({e.get("fixed") for a in (own or affected) for r in a.get("ranges") or []
                   for e in r.get("events") or [] if e.get("fixed")})


def _osv_severity(v, groups) -> str:
    ds = (v.get("database_specific") or {}).get("severity")
    if ds:
        return SEV_MAP.get(str(ds).lower(), "medium")
    for ids, g in groups.items():
        if v.get("id") in ids and g.get("max_severity"):
            try:
                s = float(g["max_severity"])
                return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
            except ValueError:
                pass
    return "medium"


# ───────────────────────── npm 레지스트리 대체 경로 ─────────────────────────

def _npm_bulk(ctx, comps: List[dict]) -> Tuple[List[dict], str]:
    npm = {}
    for c in comps:
        if c["purl"].startswith("pkg:npm/") and c.get("version"):
            npm.setdefault(c["name"], set()).add(c["version"])
    if not npm:
        return [], "npm 구성요소 없음"
    url = os.environ.get("MEDSEC_NPM_ADVISORY_URL", "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk")
    names = sorted(npm)
    advisories: Dict[str, list] = {}
    for i in range(0, len(names), 400):
        body = json.dumps({n: sorted(npm[n]) for n in names[i:i + 400]}).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST",
                                     headers={"content-type": "application/json", "user-agent": "medsec-scan"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                advisories.update(json.loads(r.read().decode("utf-8")))
        except (urllib.error.URLError, OSError, ValueError) as e:
            return [], "npm 취약점 조회 실패: %s" % e
    with open(os.path.join(ctx.raw_dir, "npm-advisories.json"), "w", encoding="utf-8") as f:
        json.dump(advisories, f, ensure_ascii=False, indent=1)
    loc_of = {}
    for c in comps:
        if c["purl"].startswith("pkg:npm/"):
            loc_of.setdefault((c["name"], c["version"]), (c.get("locations") or [""])[0])
    findings = []
    for name, advs in advisories.items():
        for ver in sorted(npm.get(name, [])):
            for a in advs:
                ok = satisfies(ver, a.get("vulnerable_versions", ""))
                if ok is False:
                    continue
                ghsa = (a.get("url") or "").rstrip("/").split("/")[-1] or str(a.get("id"))
                f = _sca_finding(ctx, "npm-advisory", ghsa, name, ver, "npm", a.get("title", ""),
                                 SEV_MAP.get(str(a.get("severity", "")).lower(), "medium"),
                                 loc_of.get((name, ver), ""), [], [], a.get("cwe") or [],
                                 vuln_range=a.get("vulnerable_versions"), url=a.get("url"),
                                 cvss=(a.get("cvss") or {}).get("score"), uncertain=ok is None)
                findings.append(f)
    return findings, "npm 레지스트리 취약점 조회(GitHub Advisory DB, %s)" % iso()


def _sca_finding(ctx, tool, vid, name, version, eco, summary, sev, src, fixed, aliases, cwes,
                 vuln_range=None, url=None, cvss=None, uncertain=False):
    fix_txt = ("수정 버전: " + ", ".join(fixed)) if fixed else ("취약 범위 %s 밖의 버전으로 업데이트" % vuln_range if vuln_range else "공급자 권고 확인")
    msg = "%s@%s — %s. %s." % (name, version, summary or vid, fix_txt)
    if uncertain:
        msg += " (버전 범위 자동 판정 불가 — 수동 확인)"
    f = new_finding(domain="sca", tool=tool, rule_id=str(vid), title="취약한 구성요소: %s@%s" % (name, version),
                    message=msg, severity=sev, file=src or "(SBOM)", line=0, ext="EXT-SCA",
                    cwe=[c if str(c).startswith("CWE-") else "CWE-%s" % c for c in cwes][:3],
                    confidence="high" if not uncertain else "low",
                    extra={"package": name, "version": version, "ecosystem": eco, "advisory": vid,
                           "aliases": aliases, "fixed": fixed, "vulnerable_range": vuln_range, "url": url, "cvss": cvss})
    return f


def run(ctx) -> Tuple[List[dict], List[dict], Dict[str, str], str]:
    comps, sbom_files = sbom(ctx)
    lockfiles = find_lockfiles(ctx)
    ctx.lockfiles = [rel(l, ctx.root) for l in lockfiles]
    if not lockfiles:
        ctx.warn("잠금 파일(package-lock.json·pnpm-lock.yaml 등)이 없어 정확한 버전을 알 수 없습니다. SCA 결과 신뢰도가 낮습니다.")
    findings, source = [], "미점검"
    if os.environ.get("MEDSEC_SCA_SOURCE", "auto") in ("auto", "osv"):
        findings, source = _osv(ctx, lockfiles)
    if offline_db_dir(ctx):
        # 오프라인 DB 를 지정했으면 온라인 대체 조회를 하지 않는다(설계서 §5.5). 빠진 생태계는 위에서 '미점검'으로 경고함
        return findings, comps, sbom_files, source
    if not source.startswith("OSV(") and os.environ.get("MEDSEC_SCA_SOURCE", "auto") in ("auto", "npm"):
        if lockfiles:
            ctx.log("OSV 상세: %s" % source)
            ctx.warn("OSV 취약점 DB(api.osv.dev)를 쓰지 못했습니다(%s). npm 구성요소는 npm 레지스트리 취약점 조회로 대체합니다. 상세 원인은 logs.txt 참고."
                     % source.split(":")[0])
        f2, s2 = _npm_bulk(ctx, comps)
        if f2 or s2.startswith("npm 레지스트리"):
            findings, source = f2, s2
            non_npm = [c for c in comps if c["purl"] and not c["purl"].startswith("pkg:npm/")]
            if non_npm:
                ctx.warn("npm 외 구성요소 %d개는 취약점 DB 접근 불가로 미점검입니다(OSV 접속 가능한 환경에서 재실행 필요)." % len(non_npm))
        else:
            source = "%s / %s" % (source, s2)
    return findings, comps, sbom_files, source
