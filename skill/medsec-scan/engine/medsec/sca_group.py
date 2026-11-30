"""오픈소스 구성요소 취약점을 '패키지@버전·위치' 단위 조치 묶음으로 정리한다.

증적(findings.json·SARIF)은 취약점(권고) 단위로 그대로 두고, 개발자가 조치하는 단위인
'구성요소 업그레이드' 기준으로 묶어 보고서·조치관리대장에 쓴다.
참고 최소 버전은 이번에 확인된 취약 범위만으로 계산한 값이므로, 업그레이드 후 재진단으로 확인해야 한다.
"""
import hashlib
from typing import Dict, List, Optional, Tuple

from .mapping import SEV_ORDER
from .semver import Version, satisfies, upper_bound, vstr


def _bkey(b: Tuple[str, str]):
    v = Version.parse(b[0])
    return (v._key() if v else (-1,), 1 if b[1] == "<=" else 0)


def _probe(b: Tuple[str, str]) -> str:
    """상한 하나를 넘는 가장 작은 시험 버전('<X' → X, '<=X' → X 다음 패치)."""
    v = Version.parse(b[0])
    if b[1] == "<":
        return b[0]
    return vstr(Version(v.t[0], v.t[1], v.t[2] + 1)) if not v.pre else vstr(Version(*v.t))


def _fixed_pick(version: str, fixed: List[str]) -> str:
    """권고문의 수정 버전 중 '설치 버전 이상의 가장 낮은 정식 릴리스'를 고른다.

    OSV 는 영향 받는 분기마다 수정 버전을 하나씩 적는다(예: vite → 0.1.24·2.9.17·…·8.3.3).
    가장 큰 값을 고르면 쓰지 않는 분기를 기준으로 메이저 업그레이드를 권하게 되고,
    프리릴리스(3.0.0-alpha.2 등)가 섞이면 정식 아닌 버전을 권하게 된다.
    """
    cur = Version.parse(version)
    rel = [x for x in fixed if not Version.parse(x).pre] or fixed
    ge = [x for x in rel if cur is None or Version.parse(x) >= cur]
    return min(ge or rel, key=lambda x: Version.parse(x)._key())


def _candidate(version: str, advs: List[dict]) -> Tuple[Optional[str], str]:
    """확인된 취약 범위를 모두 벗어나는 최소 업그레이드 기준(참고값)과 설명을 돌려준다."""
    bounds, no_fix, unknown = [], 0, 0
    for a in advs:
        fx = [x for x in (a.get("fixed") or []) if Version.parse(x)]
        if fx:
            bounds.append((_fixed_pick(version, fx), "<"))
            continue
        ok, b, op = upper_bound(version, a.get("range") or "")
        if not ok:
            unknown += 1
        elif b is None:
            no_fix += 1
        else:
            bounds.append((b, op))
    if not bounds:
        return None, ("수정 버전 미공개 — 대체 구성요소·완화책 검토" if no_fix else "취약 범위 해석 불가 — 권고문 확인")
    best = max(bounds, key=_bkey)
    ranges = [a["range"] for a in advs if a.get("range")]
    for _ in range(10):  # 후보가 다른 취약 범위에 다시 걸리면 그 범위의 상한으로 올린다
        hit = [r for r in ranges if satisfies(_probe(best), r)]
        if not hit:
            break
        nxt = [(b, op) for ok, b, op in (upper_bound(_probe(best), r) for r in hit) if ok and b]
        if len(nxt) < len(hit):
            return None, "수정 버전 미공개 — 대체 구성요소·완화책 검토"
        best = max(nxt + [best], key=_bkey)
    text = ("%s 이상" if best[1] == "<" else "%s 초과") % best[0]
    notes = ["확인된 취약 범위 기준 참고값"]
    if no_fix:
        notes.append("수정 버전 미공개 취약점 %d건 별도 검토" % no_fix)
    if unknown:
        notes.append("범위 해석 불가 %d건" % unknown)
    return text, " · ".join(notes)


def sca_groups(findings: List[dict]) -> List[dict]:
    groups: Dict[tuple, dict] = {}
    for f in findings:
        if f.get("domain") != "sca":
            continue
        x = f.get("extra") or {}
        k = (x.get("ecosystem") or "", x.get("package") or f["title"], x.get("version") or "", f["file"])
        g = groups.get(k)
        if g is None:
            gid = "MS-" + hashlib.sha256(("sca-group|%s|%s|%s|%s" % k).encode("utf-8")).hexdigest()[:8]
            g = groups[k] = {"id": gid, "ecosystem": k[0], "package": k[1], "version": k[2], "file": k[3],
                             "severity": f["severity"], "by_severity": {}, "advisories": [], "cwe": [], "mfds": [],
                             "tool": f["tool"], "guide": f.get("guide"), "status": f.get("status")}
        if SEV_ORDER.get(f["severity"], 0) > SEV_ORDER.get(g["severity"], 0):
            g["severity"] = f["severity"]
        g["by_severity"][f["severity"]] = g["by_severity"].get(f["severity"], 0) + 1
        for c in f.get("cwe") or []:
            if c not in g["cwe"]:
                g["cwe"].append(c)
        for m in f.get("mfds") or []:
            if m not in g["mfds"]:
                g["mfds"].append(m)
        msg = f.get("message") or ""
        summ = msg.split(" — ", 1)[1] if " — " in msg else msg
        summ = summ.split(". 취약 범위")[0].split(". 수정 버전")[0].split(". 공급자 권고")[0]
        g["advisories"].append({"finding_id": f["id"], "id": x.get("advisory") or f["rule_id"],
                                "aliases": x.get("aliases") or [], "severity": f["severity"], "cvss": x.get("cvss"),
                                "range": x.get("vulnerable_range"), "fixed": x.get("fixed") or [], "url": x.get("url"),
                                "summary": summ, "uncertain": f.get("confidence") == "low"})
    out = []
    for g in groups.values():
        g["advisories"].sort(key=lambda a: (-SEV_ORDER.get(a["severity"], 0), -(a["cvss"] or 0), a["id"]))
        g["count"] = len(g["advisories"])
        g["min_safe"], g["min_safe_note"] = _candidate(g["version"], g["advisories"])
        out.append(g)
    out.sort(key=lambda g: (-SEV_ORDER.get(g["severity"], 0), -g["count"], g["package"]))
    return out
