"""npm 방식 semver 범위 판정 (취약 버전 범위 확인용 최소 구현).

지원: <, <=, >, >=, =, 정확한 버전, ~, ^, x/* 범위, 하이픈 범위(a - b), || 조합, 공백·쉼표로 연결된 AND.
"""
import re
from typing import List, Optional, Tuple

_V = re.compile(r"^\s*v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$")


class Version:
    def __init__(self, major: int, minor: int, patch: int, pre: Tuple = ()):
        self.t = (major, minor, patch)
        self.pre = pre

    @classmethod
    def parse(cls, s: str) -> Optional["Version"]:
        m = _V.match(s or "")
        if not m or any(g in ("x", "X", "*") for g in m.groups()[:3] if g):
            return None
        pre = tuple(int(p) if p.isdigit() else p for p in m.group(4).split(".")) if m.group(4) else ()
        return cls(int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), pre)

    def _key(self):
        # 정식 릴리스 > 프리릴리스
        if not self.pre:
            return self.t + ((1,),)
        return self.t + ((0,) + tuple((0, p) if isinstance(p, int) else (1, p) for p in self.pre),)

    def __lt__(self, o): return self._key() < o._key()
    def __le__(self, o): return self._key() <= o._key()
    def __gt__(self, o): return self._key() > o._key()
    def __ge__(self, o): return self._key() >= o._key()
    def __eq__(self, o): return self._key() == o._key()


def _partial(s: str):
    m = _V.match(s)
    if not m:
        return None
    parts = []
    for g in m.groups()[:3]:
        if g is None or g in ("x", "X", "*"):
            break
        parts.append(int(g))
    pre = m.group(4)
    return parts, pre


def _expand(tok: str) -> List[Tuple[str, Version]]:
    """비교자 하나를 (연산자, 버전) 목록으로 펼친다."""
    tok = tok.strip()
    if tok in ("", "*", "x", "X", "latest"):
        return [(">=", Version(0, 0, 0))]
    m = re.match(r"^(<=|>=|<|>|=|~>|~|\^)?\s*(.+)$", tok)
    op, rest = m.group(1) or "", m.group(2)
    p = _partial(rest)
    if p is None:
        raise ValueError("해석할 수 없는 버전: %s" % tok)
    parts, pre = p
    pre_t = tuple(int(x) if x.isdigit() else x for x in pre.split(".")) if pre else ()
    full = Version(*(parts + [0] * (3 - len(parts))), pre_t) if parts else Version(0, 0, 0)
    n = len(parts)
    if op in ("~", "~>"):
        if n <= 1:
            hi = Version((parts[0] if n else 0) + 1, 0, 0)
        else:
            hi = Version(parts[0], parts[1] + 1, 0)
        return [(">=", full), ("<", hi)]
    if op == "^":
        a = parts + [0] * (3 - n)
        if a[0] != 0 or n == 1:
            hi = Version(a[0] + 1, 0, 0)
        elif a[1] != 0 or n == 2:
            hi = Version(0, a[1] + 1, 0)
        else:
            hi = Version(0, 0, a[2] + 1)
        return [(">=", full), ("<", hi)]
    if op in ("", "="):
        if n == 3:
            return [("=", full)]
        if n == 0:
            return [(">=", Version(0, 0, 0))]
        hi = Version(parts[0] + 1, 0, 0) if n == 1 else Version(parts[0], parts[1] + 1, 0)
        return [(">=", full), ("<", hi)]
    if op == ">" and n < 3:
        nxt = Version(parts[0] + 1, 0, 0) if n == 1 else Version(parts[0], parts[1] + 1, 0)
        return [(">=", nxt)]
    if op == "<=" and n < 3:
        nxt = Version(parts[0] + 1, 0, 0) if n == 1 else Version(parts[0], parts[1] + 1, 0)
        return [("<", nxt)]
    return [(op, full)]


def _cmp(v: Version, op: str, t: Version) -> bool:
    return {"<": v < t, "<=": v <= t, ">": v > t, ">=": v >= t, "=": v == t}[op]


def satisfies(version: str, rng: str) -> Optional[bool]:
    """version 이 범위 rng 에 들어가면 True. 해석할 수 없으면 None."""
    v = Version.parse(version)
    if v is None:
        return None
    try:
        for alt in (rng or "").split("||"):
            alt = alt.strip()
            hm = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
            if hm:
                lo = _expand(hm.group(1))[0][1]
                up = _expand(hm.group(2))
                # 상한이 정확한 버전이면 '<=', 부분 버전(1.6)이면 다음 단위 미만('<1.7.0')
                hi = [("<=", up[0][1])] if up[0][0] == "=" else [c for c in up if c[0] == "<"]
                comps = [(">=", lo)] + hi
            else:
                alt = re.sub(r"(<=|>=|<|>|=|\^|~)\s+", r"\1", alt.replace(",", " "))
                comps = []
                for tok in alt.split():
                    comps += _expand(tok)
            if all(_cmp(v, op, t) for op, t in comps):
                return True
        return False
    except (ValueError, TypeError):
        return None



def upper_bound(version: str, rng: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """version 이 속한 범위 묶음의 상한을 (해석 성공 여부, 상한 버전, 연산자) 로 돌려준다.

    연산자 '<' 이면 상한 버전이 첫 수정 버전, '<=' 이면 상한 버전이 마지막 취약 버전이다
    (GitHub Advisory DB 는 수정 버전이 다른 계열에 있을 때 '<=' 로 적는다).
    상한이 아예 없으면 (True, None, None) — 수정 버전 미공개로 본다.
    """
    v = Version.parse(version)
    if v is None:
        return False, None, None
    try:
        for alt in (rng or "").split("||"):
            alt = alt.strip()
            hm = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
            if hm:
                lo = _expand(hm.group(1))[0][1]
                up = _expand(hm.group(2))
                hi = [("<=", up[0][1])] if up[0][0] == "=" else [c for c in up if c[0] == "<"]
                comps = [(">=", lo)] + hi
            else:
                alt = re.sub(r"(<=|>=|<|>|=|\^|~)\s+", r"\1", alt.replace(",", " "))
                comps = []
                for tok in alt.split():
                    comps += _expand(tok)
            if all(_cmp(v, op, t) for op, t in comps):
                ups = [(t, op) for op, t in comps if op in ("<", "<=")]
                if not ups:
                    return True, None, None
                # 가장 좁은 상한(같은 버전이면 '<' 가 더 좁다)
                t, op = min(ups, key=lambda x: (x[0]._key(), 0 if x[1] == "<" else 1))
                return True, vstr(t), op
        return False, None, None
    except (ValueError, TypeError):
        return False, None, None


def vstr(t: "Version") -> str:
    return "%d.%d.%d" % t.t + ("-" + ".".join(str(p) for p in t.pre) if t.pre else "")
