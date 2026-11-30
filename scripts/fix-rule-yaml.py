#!/usr/bin/env python3
"""[개발용] 규칙 YAML 의 한 줄 패턴 값에 ': ' 가 들어 있으면 블록 문자열(|)로 바꾼다.

예)  - pattern: $F($X, {..., shell: true, ...})
 →  - pattern: |
        $F($X, {..., shell: true, ...})
사용: python3 scripts/fix-rule-yaml.py skill/medsec-scan/rules
"""
import os
import re
import sys

KEYS = ("pattern", "pattern-not", "pattern-inside", "pattern-not-inside", "pattern-regex", "pattern-not-regex", "message")
LINE = re.compile(r"^(?P<ind>\s*)(?P<dash>-\s+)?(?P<key>%s):\s+(?P<val>[^|>\s].*)$" % "|".join(re.escape(k) for k in KEYS))


def fix(path: str) -> int:
    out, changed = [], 0
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    for ln in lines:
        m = LINE.match(ln)
        if m and (": " in m.group("val") or m.group("val").rstrip().endswith(":") or " #" in m.group("val")):
            ind = m.group("ind")
            dash = m.group("dash") or ""
            base = len(ind) + len(dash)
            out.append("%s%s%s: |" % (ind, dash, m.group("key")))
            out.append(" " * (base + 2) + m.group("val"))
            changed += 1
        else:
            out.append(ln)
    if changed:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out))
    return changed


if __name__ == "__main__":
    total = 0
    for root, _, files in os.walk(sys.argv[1]):
        for fn in files:
            if fn.endswith(".yaml"):
                n = fix(os.path.join(root, fn))
                if n:
                    print("수정 %d줄: %s" % (n, os.path.join(root, fn)))
                total += n
    print("합계", total)
