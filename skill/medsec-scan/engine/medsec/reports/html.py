"""HTML 진단보고서 — 파일 하나로 열리는 자체완결 보고서(외부 리소스 없음).

증적용 보고서이므로 개발 변경 이력은 넣지 않는다. AI 검토 의견은 별도 파일(비증적)로 분리한다.
"""
import html
import os
import re

from ..mapping import DOMAIN_KO, SEV_KO, guide_text
from . import policy

CSS = """
*{box-sizing:border-box}body{font-family:-apple-system,'Apple SD Gothic Neo','Malgun Gothic','Noto Sans KR',sans-serif;
margin:0;color:#1d2433;background:#f5f7fa;line-height:1.55;font-size:14px;
font-variant-ligatures:none;font-feature-settings:'calt' 0,'liga' 0}
header{background:#1F3A5F;color:#fff;padding:28px 40px}header h1{margin:0 0 6px;font-size:24px}header p{margin:0;opacity:.85}
main{max-width:1240px;margin:0 auto;padding:24px 40px 60px}section{background:#fff;border-radius:10px;padding:22px 26px;margin:18px 0;
box-shadow:0 1px 3px rgba(0,0,0,.06)}h2{font-size:18px;margin:0 0 14px;border-left:4px solid #1F3A5F;padding-left:10px}
h3{font-size:15px;margin:18px 0 8px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #e3e7ee;
padding:6px 8px;text-align:left;vertical-align:top}th{background:#eef2f7;font-weight:600}tr:nth-child(even) td{background:#fafbfd}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{flex:1;min-width:120px;border-radius:8px;padding:14px;color:#fff}
.card b{display:block;font-size:26px}.sev-critical{background:#B00000}.sev-high{background:#B4530A}.sev-medium{background:#7A6100}
.sev-low{background:#3C6098}.sev-info{background:#5E5E5E}.badge{display:inline-block;border-radius:10px;padding:1px 8px;font-size:12px;
color:#fff;white-space:nowrap}.st-탐지{background:#B00000}.st-미탐지{background:#2E7D32}.st-해당{background:#5E5E5E}
.st-수동{background:#8A6200}.st-설계{background:#4A5970}details{border:1px solid #e3e7ee;border-radius:8px;margin:8px 0;background:#fff}
summary{cursor:pointer;padding:9px 12px;font-weight:600}details[open] summary{border-bottom:1px solid #e3e7ee}
.body{padding:10px 14px}pre{background:#0f1724;color:#e6edf3;padding:10px 12px;border-radius:6px;overflow:auto;font-size:12.5px}
code{background:#eef2f7;padding:1px 4px;border-radius:4px}pre code{background:none;padding:0}.meta td:first-child{width:130px;color:#555}
.warn{background:#fff8e1;border-left:4px solid #f2b300;padding:8px 12px;margin:6px 0}.muted{color:#667085;font-size:12.5px}
.guide{border-top:1px dashed #ccd3de;margin-top:10px;padding-top:6px}
.policy{background:#f3f6fb;border:1px solid #d8e0ec;border-radius:8px;padding:12px 16px;margin:10px 0}
.policy ul{margin:6px 0 0 18px;padding:0}.policy li{margin:3px 0}
nav.toc{background:#fff;border-radius:10px;padding:14px 20px;margin:18px 0;box-shadow:0 1px 3px rgba(0,0,0,.06)}
nav.toc a{color:#1F3A5F;text-decoration:none;margin-right:16px;white-space:nowrap;display:inline-block;padding:2px 0}
nav.toc a:hover{text-decoration:underline}
th,td.nw{white-space:nowrap}summary .muted{font-weight:400}
"""


def e(s) -> str:
    return html.escape("" if s is None else str(s))


def md(text: str) -> str:
    """조치가이드용 최소 마크다운 → HTML 변환(제목·목록·표·코드블록·강조)."""
    out, lines, i = [], text.splitlines(), 0

    def inline(s):
        s = e(s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
        s = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2" target="_blank" rel="noopener">\1</a>', s)
        return s
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            out.append("<pre><code>%s</code></pre>" % e("\n".join(buf)))
        elif re.match(r"^#{1,4}\s", ln):
            lvl = min(len(ln) - len(ln.lstrip("#")) + 2, 5)
            out.append("<h%d>%s</h%d>" % (lvl, inline(ln.lstrip("#").strip()), lvl))
        elif ln.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not re.match(r"^\|[\s:|-]+\|?$", lines[i]):
                    rows.append([c.strip() for c in lines[i].strip("|").split("|")])
                i += 1
            i -= 1
            if rows:
                out.append("<table><tr>%s</tr>%s</table>" % ("".join("<th>%s</th>" % inline(c) for c in rows[0]),
                           "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c) for c in r) for r in rows[1:])))
        elif re.match(r"^\s*([-*]|\d+\.)\s", ln):
            tag = "ol" if re.match(r"^\s*\d+\.", ln) else "ul"
            items = []
            while i < len(lines) and re.match(r"^\s*([-*]|\d+\.)\s", lines[i]):
                items.append("<li>%s</li>" % inline(re.sub(r"^\s*([-*]|\d+\.)\s", "", lines[i])))
                i += 1
            i -= 1
            out.append("<%s>%s</%s>" % (tag, "".join(items), tag))
        elif ln.strip():
            out.append("<p>%s</p>" % inline(ln))
        i += 1
    return "\n".join(out)


def _dt(s: str) -> str:
    """ISO 시각 → '2026-11-30 19:08:28 (UTC+09:00)'"""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})([+-]\d{2}:\d{2}|Z)?", s or "")
    if not m:
        return s or ""
    tz = m.group(3) or ""
    return "%s %s%s" % (m.group(1), m.group(2), (" (UTC%s)" % ("+00:00" if tz == "Z" else tz)) if tz else "")


def _status_badge(s: str) -> str:
    key = s.split()[0] if s else ""
    return '<span class="badge st-%s">%s</span>' % (e(key), e(s))



def _policy_block(result: dict) -> str:
    """조치 우선순위·위험 수용 기준(설계서 §14.1). 하네스 고정 권고 기준이며 AI 의견이 아니다."""
    out = ["<h3>조치 우선순위와 위험 수용 기준</h3><div class='policy'>"]
    out.append("<p>" + "<br>".join(e(x) for x in policy.PRINCIPLE) + "</p>")
    out.append("<table><tr><th class='nw'>심각도</th><th>처리 기준</th></tr>")
    for lv, how in policy.LEVELS:
        out.append("<tr><td class='nw'>%s</td><td>%s</td></tr>" % (e(lv), e(how)))
    out.append("</table>")
    out.append("<p class='muted' style='margin-top:10px'>" + "<br>".join(e(x) for x in policy.CAUTION) + "</p>")
    lines = policy.summary_lines(result)
    if lines:
        out.append("<p><b>이번 회차 기준</b></p><ul>" + "".join("<li>%s</li>" % e(x) for x in lines) + "</ul>")
    out.append("</div>")
    return "".join(out)


def _toc(items) -> str:
    """절 이동 목차(설계서 §14, F6)."""
    return "<nav class='toc'><b>목차</b> &nbsp;" + "".join(
        "<a href='#%s'>%s</a>" % (e(i), e(t)) for i, t in items) + "</nav>"

def write(ctx, result: dict, path: str) -> str:
    s = result["summary"]
    git = result["git"]
    P = []
    P.append("<!DOCTYPE html><html lang='ko'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             "<title>소스코드 보안 진단보고서 — %s</title><style>%s</style></head><body>" % (e(result["project"]), CSS))
    P.append("<header><h1>소스코드 보안 진단보고서</h1><p>%s · 실행 %s · medsec-scan %s</p></header><main>"
             % (e(result["project"]), e(result["run_id"]), e(result["medsec_version"])))

    # 1. 개요
    tgt = "".join("<tr><td>%s</td><td>%s</td><td>%s%s</td><td>%s</td></tr>" % (
        e(t["name"]), e(t["path"]), e(", ".join(t["profiles"]) or "-"),
        (" <span class='muted'>(프로필 없음: %s → 제한적 진단)</span>" % e(", ".join(t["unknown"]))) if t.get("unknown") else "",
        {"auto": "자동 탐지", "input": "사용자 입력", "config": "설정 파일"}.get(t["source"], t["source"])) for t in result["targets"])
    P.append(_toc([('s1','1. 개요'), ('s2','2. 요약·조치 기준'), ('s3','3. 행안부 판정표'), ('s4','4. 식약처 근거'),
                   ('s5','5. 상세 발견'), ('s6','6. SBOM'), ('s9','8. 조치가이드'), ('s7','7. AI 검토'), ('s8','부록')]))
    P.append("<section id='s1'><h2>1. 진단 개요</h2><table class='meta'>")
    for k, v in [("진단 일시", "%s ~ %s" % (_dt(result["started"]), _dt(result["finished"])[11:])),
                 ("소스 버전", ("커밋 %s (브랜치 %s)%s" % (git.get("commit", "")[:12], git.get("branch"), " · 커밋되지 않은 변경 있음" if git.get("dirty") else "")) if git.get("repo") else "git 저장소 아님"),
                 ("진단 영역", " · ".join("%s: %s" % (k2, v2) for k2, v2 in result["domains"].items())),
                 ("AI 보안 규칙(식약처 제12조)", "적용" if result["ai_on"] else "미적용 (AI 기능 미감지)"),
                 ("구성요소 취약점 출처", result["sca_source"]),
                 ("취약점 DB 기준 시각", " · ".join("%s %s" % (k, _dt(v.get("last_modified")) or "기준 시각 미확인")
                                              for k, v in sorted(((result.get("osv_db") or {}).get("ecosystems") or {}).items()))
                  or "온라인 조회(진단 시점의 최신 DB)"),
                 ("진단 기준", "행안부 소프트웨어 보안약점 기준(설계 20·구현 49) · 식약처 고시 제2025-30호 · CWE · OWASP Top 10:2025 · OWASP LLM/ML Top 10")]:
        P.append("<tr><td>%s</td><td>%s</td></tr>" % (e(k), e(v)))
    P.append("</table><h3>진단 대상</h3><table><tr><th>대상</th><th>경로</th><th>언어·프레임워크</th><th>결정 방식</th></tr>%s</table>" % tgt)
    for w in result["warnings"]:
        P.append("<div class='warn'>⚠ %s</div>" % e(w))
    if result.get("low_confidence_languages"):
        P.append("<div class='warn'>⚠ 진단 신뢰도 낮음: %s — 분석 엔진의 언어 지원 수준이 낮아 미탐지가 있을 수 있습니다. 코드 검토를 병행하세요.</div>"
                 % e(", ".join(result["low_confidence_languages"])))
    for k, v in result["skipped"].items():
        P.append("<div class='warn'>미실행(%s): %s</div>" % (e(k), e(", ".join(v))))
    P.append("</section>")

    # 2. 요약
    P.append("<section id='s2'><h2>2. 결과 요약</h2><div class='cards'>")
    for sev in ("critical", "high", "medium", "low", "info"):
        P.append("<div class='card sev-%s'>%s<b>%d</b></div>" % (sev, SEV_KO[sev], s["by_severity"].get(sev, 0)))
    P.append("</div><h3>영역별</h3><table><tr>%s</tr><tr>%s</tr></table>" % (
        "".join("<th>%s</th>" % e(DOMAIN_KO.get(k, k)) for k in s["by_domain"]) or "<th>-</th>",
        "".join(("<td>%d <span class='muted'>(구성요소 %d개)</span></td>" % (v, s.get("sca_packages", 0))) if k == "sca" else "<td>%d</td>" % v
                for k, v in s["by_domain"].items()) or "<td>발견 없음</td>"))
    P.append("<h3>행안부 69개 항목 판정 분포</h3><p>%s</p>" % " ".join(
        "%s %d" % (_status_badge(k), v) for k, v in s["mois_status"].items()))
    P.append(_policy_block(result))
    P.append("</section>")

    # 3. 행안부 판정표
    P.append("<section id='s3'><h2>3. 행정안전부 소프트웨어 보안약점 기준 판정표 (69개)</h2>"
             "<p class='muted'>판정: 탐지(발견 있음) · 미탐지(규칙 실행, 발견 없음) · 해당 없음(대상 언어 비해당) · 수동 확인 필요(자동 규칙 없음) · 설계 점검표(설계단계 항목). "
             "CWE·식약처 연결은 medsec-scan 초안 매핑입니다.</p>"
             "<table><tr><th>번호</th><th>유형</th><th>항목</th><th>CWE</th><th>판정</th><th>발견</th><th>비고</th></tr>")
    for r in result["mois_table"]:
        P.append("<tr><td class='nw'>%s</td><td>%s</td><td>%s</td><td>%s</td><td class='nw'>%s</td><td class='nw'>%s</td><td class='muted'>%s</td></tr>" % (
            e(r["no"]), e(("설계·" if r["phase"] == "design" else "") + r["category"]), e(r["name"]), e(r["cwe"]),
            _status_badge(r["status"]), r["findings"] or "", e(r["note"])))
    P.append("</table></section>")

    # 4. 식약처
    P.append("<section id='s4'><h2>4. 식약처 고시 제2025-30호 「디지털의료기기 전자적 침해행위 보안지침」 조항별 근거</h2>"
             "<p class='muted'>하네스는 근거 자료를 제공할 뿐 인허가 적합 여부를 판정하지 않습니다. 조항 요지는 요약입니다.</p>"
             "<table><tr><th>조항</th><th>제목</th><th>커버</th><th>근거</th><th>관련 발견</th><th>높음 이상</th></tr>")
    for r in result["mfds_table"]:
        P.append("<tr><td class='nw'>%s</td><td>%s</td><td class='nw'>%s</td><td>%s</td><td class='nw'>%s</td><td class='nw'>%s</td></tr>" % (
            e(r["no"]), e(r["title"]), e(r["coverage"]), e(r["evidence"]), r["findings"] or "", r["open_high"] or ""))
    P.append("</table></section>")

    # 5. 상세 — 5-1 소스코드·설정(발견 단위), 5-2 오픈소스 구성요소(패키지 단위 조치 묶음)
    code = [f for f in result["findings"] if f["domain"] != "sca"]
    groups = result.get("sca_groups") or []
    n_sca = s["total"] - len(code)
    P.append("<section id='s5'><h2>5. 상세 발견 사항 (%d건)</h2>" % s["total"])
    P.append("<h3>5-1. 소스코드·설정·시크릿·AI (%d건)</h3>" % len(code))
    if not code:
        P.append("<p>발견 사항이 없습니다.</p>")
    for f in code:
        item = ("%s %s" % (f.get("mois_no"), f.get("mois_name"))) if f.get("mois_name") else "(행안부 외) %s" % (f.get("ext_name") or "-")
        P.append("<details><summary><span class='badge sev-%s'>%s</span> %s · %s <span class='muted'>%s:%s</span></summary><div class='body'>"
                 % (f["severity"], SEV_KO.get(f["severity"]), e(f["id"]), e(f["title"]), e(f["file"]), f["line"] or "-"))
        P.append("<table class='meta'>")
        for k, v in [("행안부 항목", item), ("CWE / OWASP", "%s / %s" % (", ".join(f.get("cwe") or []) or "-", ", ".join(f.get("owasp2025") or []) or "-")),
                     ("식약처 조항", ", ".join(f.get("mfds") or [])), ("영역·도구", "%s · %s%s" % (DOMAIN_KO.get(f["domain"], f["domain"]), f["tool"],
                     (" (+%s)" % ", ".join(f["also_detected_by"])) if f.get("also_detected_by") else "")),
                     ("판정 방식", "자동" if f["detection"] == "auto" else "보조 — 사람의 검토가 필요한 후보"),
                     ("규칙", f["rule_id"]), ("대상", f.get("target") or "-")]:
            P.append("<tr><td>%s</td><td>%s</td></tr>" % (e(k), e(v)))
        P.append("</table><p>%s</p>" % e(f["message"]))
        if f.get("snippet"):
            P.append("<pre><code>%s</code></pre>" % e(f["snippet"]))
        if f.get("guide"):
            P.append("<p class='guide'>조치 방법: <a href='#guide-%s'>%s 조치가이드</a> (8절)</p>" % (e(f["guide"]), e(item)))
        P.append("</div></details>")
    P.append("<h3>5-2. 오픈소스 구성요소 취약점 (구성요소 %d개 · 취약점 %d건)</h3>" % (len(groups), n_sca))
    if not groups:
        P.append("<p>발견 사항이 없습니다.</p>")
    else:
        P.append("<p class='muted'>조치는 구성요소 단위로 합니다. '참고 업그레이드 기준'은 이번에 확인된 취약 범위만으로 계산한 값이므로 업그레이드 후 반드시 재진단으로 확인하세요. "
                 "간접 의존성은 이를 끌어오는 상위 패키지를 올리거나, 불가하면 package.json 의 <code>overrides</code>(npm) · <code>pnpm.overrides</code>(pnpm) 로 버전을 고정합니다.</p>")
        for g in groups:
            sev_mix = " · ".join("%s %d" % (SEV_KO[k], g["by_severity"][k]) for k in ("critical", "high", "medium", "low", "info") if g["by_severity"].get(k))
            dep = {True: "직접", False: "간접"}.get(g.get("direct"), "-")
            P.append("<details><summary><span class='badge sev-%s'>%s</span> %s · <b>%s@%s</b> <span class='muted'>%s · %s 의존성 · 취약점 %d건(%s) · 업그레이드 기준: %s</span></summary><div class='body'>"
                     % (g["severity"], SEV_KO.get(g["severity"]), e(g["id"]), e(g["package"]), e(g["version"]), e(g["file"]), dep,
                        g["count"], e(sev_mix), e(g["min_safe"] or g["min_safe_note"])))
            P.append("<p class='muted'>%s · CWE: %s · 식약처: %s</p>" % (e(g["min_safe_note"]), e(", ".join(g["cwe"][:6]) or "-"), e(", ".join(g["mfds"]))))
            P.append("<table><tr><th>취약점 ID</th><th>심각도</th><th>CVSS</th><th>취약 범위</th><th>요약</th><th>발견ID</th></tr>")
            for a in g["advisories"]:
                link = ("<a href='%s' target='_blank' rel='noopener'>%s</a>" % (e(a["url"]), e(a["id"]))) if a.get("url") else e(a["id"])
                P.append("<tr><td class='nw'>%s</td><td class='nw'>%s</td><td class='nw'>%s</td><td class='nw'>%s</td><td>%s%s</td><td class='nw muted'>%s</td></tr>" % (
                    link, SEV_KO.get(a["severity"]), a["cvss"] if a.get("cvss") else "-", e(a.get("range") or ", ".join(a.get("fixed") or []) or "-"),
                    e(a["summary"]), " <span class='muted'>(범위 자동 판정 불가)</span>" if a.get("uncertain") else "", e(a["finding_id"])))
            P.append("</table></div></details>")
        if groups[0].get("guide"):
            P.append("<p class='guide'>조치 방법: <a href='#guide-%s'>취약한 오픈소스 구성요소 조치가이드</a> (8절)</p>" % e(groups[0]["guide"]))
    P.append("</section>")

    # 6. SBOM
    comps = result.get("sbom_components") or []
    P.append("<section id='s6'><h2>6. 소프트웨어 구성요소 명세서(SBOM)</h2><p>구성요소 %d개 · 파일: %s</p>" % (
        len(comps), e(", ".join(os.path.basename(v) for v in (result.get("sbom_files") or {}).values()) or "미생성")))
    if comps:
        P.append("<details><summary>구성요소 목록 펼치기</summary><div class='body'><table><tr><th>이름</th><th>버전</th><th>라이선스</th></tr>%s</table></div></details>"
                 % "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(c["name"]), e(c["version"]), e(", ".join(c["licenses"]))) for c in comps[:3000]))
    P.append("</section>")

    # 8. 조치가이드 모음 — 같은 가이드를 발견마다 반복하지 않고 한 번만 싣는다(설계서 §14)
    used = []
    for f in result["findings"]:
        gid = f.get("guide")
        if gid and gid not in used:
            used.append(gid)
    for g in result.get("sca_groups") or []:
        if g.get("guide") and g["guide"] not in used:
            used.append(g["guide"])
    if used:
        P.append("<section id='s9'><h2>8. 조치가이드 (%d종)</h2>"
                 "<p class='muted'>같은 유형의 발견은 같은 가이드를 참조합니다. 5절의 '조치 방법' 링크가 이곳을 가리킵니다.</p>" % len(used))
        for gid in used:
            txt = guide_text(gid)
            if not txt:
                continue
            title = txt.lstrip().splitlines()[0].lstrip("# ").strip()
            P.append("<details id='guide-%s'><summary>%s</summary><div class='body guide'>%s</div></details>"
                     % (e(gid), e(title), md(txt)))
        P.append("</section>")

    # 7. AI 검토 의견 / 부록
    P.append("<section id='s7'><h2>7. AI 검토 의견 (비증적)</h2><p class='muted'>Claude Code 보조 검토(오탐 의견·조치 설명)는 이 보고서에 포함하지 않고 "
             "같은 폴더의 <code>ai-review.md</code> 에 별도로 기록합니다. 인허가 증적은 위 1~6절의 도구 결과입니다.</p></section>")
    P.append("<section id='s8'><h2>부록. 재현 정보</h2><p class='muted'>도구 버전·규칙 해시·설정 해시·산출물 SHA-256 은 같은 폴더의 "
             "<code>run-manifest.json</code> 에 기록되어 있습니다. 같은 커밋·같은 도구 잠금(tools.lock)으로 다시 실행하면 같은 결과를 재현할 수 있습니다.</p></section>")
    P.append("</main></body></html>")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(P))
    return path
