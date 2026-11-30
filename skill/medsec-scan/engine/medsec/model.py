"""발견 사항(Finding) 공통 구조와 지문(fingerprint)."""
import hashlib
import re
from typing import Dict, List, Optional

SECRET_MOIS = {"MOIS-I2-06", "MOIS-I2-13"}


def new_finding(domain: str, tool: str, rule_id: str, title: str, message: str, severity: str,
                file: str, line: int = 0, end_line: Optional[int] = None, mois: Optional[str] = None,
                ext: Optional[str] = None, cwe: Optional[List[str]] = None, confidence: str = "medium",
                detection: str = "auto", target: Optional[str] = None, extra: Optional[dict] = None,
                mfds_extra: Optional[List[str]] = None, guide: Optional[str] = None,
                snippet: str = "") -> Dict:
    return {
        "id": None, "fingerprint": None, "domain": domain, "tool": tool, "rule_id": rule_id,
        "title": title, "message": message, "severity": (severity or "medium").lower(),
        "confidence": confidence, "detection": detection, "target": target, "file": file,
        "line": int(line or 0), "end_line": int(end_line or line or 0), "snippet": snippet,
        "mois": mois, "ext": ext, "cwe": list(cwe or []), "owasp2025": [], "mfds_extra": list(mfds_extra or []),
        "mfds": [], "guide": guide, "extra": extra or {}, "status": "신규", "also_detected_by": [],
    }


_QUOTED = re.compile(r"""(['"`])([^'"`\n]{4,})\1""")
_ASSIGN = re.compile(r"""(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)\w*\s*[:=]\s*)([^\s'"`,;]{4,})""")


def mask_assignments(text: str) -> str:
    """모든 도구의 코드 조각에 적용: 비밀값 이름(password·token·api_key 등)=값 형태의 값을 가린다."""
    return _ASSIGN.sub(lambda m: m.group(1) + m.group(2)[:2] + "********", text or "")


def mask_secrets(text: str) -> str:
    """비밀값 항목(하드코드된 중요정보 등)에 적용: 따옴표 안 문자열까지 모두 가린다."""
    def q(m):
        v = m.group(2)
        return m.group(1) + v[:2] + "*" * min(len(v) - 2, 8) + m.group(1)
    text = _QUOTED.sub(q, text or "")
    return mask_assignments(text)


def _norm_code(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def assign_ids(findings: List[Dict]) -> None:
    """지문 = 규칙ID + 파일 + 정규화한 코드 조각(또는 패키지·권고ID). 줄 번호가 바뀌어도 유지된다."""
    seen: Dict[str, int] = {}
    for f in findings:
        if f["domain"] == "sca":
            basis = "|".join([f["rule_id"], f["extra"].get("package", ""), f["extra"].get("version", ""), f["file"]])
        else:
            basis = "|".join([f["rule_id"], f["file"], _norm_code(f.get("snippet_raw") or f.get("snippet") or str(f["line"]))])
        fp = hashlib.sha256(basis.encode("utf-8")).hexdigest()
        n = seen.get(fp, 0) + 1
        seen[fp] = n
        f["fingerprint"] = fp if n == 1 else "%s-%d" % (fp, n)
        f["id"] = "MS-" + fp[:8] + ("" if n == 1 else "-%d" % n)
        f.pop("snippet_raw", None)
