"""Excel 보고서 — 진단결과와 조치관리대장을 한 통합문서에 담은 공식 제출본(설계서 §14.5).

시트 순서: 표지 · 대시보드 · 1.진단개요 · 2.행안부69 판정 · 3.식약처 근거 · 4.발견 상세 · 5.구성요소 조치묶음
          · 6.구성요소 취약점 · 7.SBOM · 8.조치가이드 · 9.조치기준 · 10.조치관리대장 · 11.유형별 일괄조치
          · 부록.재현정보 (+ 숨김 시트 _차트데이터)

노란 칸만 개발책임자가 기입한다. 나머지는 진단 결과(증적)이므로 시트 보호로 잠근다
(암호 없음 — 실수로 고치는 것을 막는 용도. 무결성 근거는 run-manifest.json 의 SHA-256).
"""
import math
import re

from openpyxl import Workbook
from openpyxl.cell.rich_text import CellRichText, TextBlock
from openpyxl.cell.text import InlineFont
from openpyxl.chart import BarChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.marker import DataPoint
from openpyxl.formatting.rule import FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Protection, Side
from openpyxl.utils import get_column_letter, quote_sheetname
from openpyxl.utils.indexed_list import IndexedList
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.worksheet.hyperlink import Hyperlink
from openpyxl.worksheet.page import PageMargins
from openpyxl.worksheet.pagebreak import Break
from openpyxl.worksheet.properties import PageSetupProperties

from ..mapping import DOMAIN_KO, SEV_KO, guide_text
from . import policy

DOC_TITLE = "소스코드 보안 진단 결과보고서"

# ── 색상 배치(설계서 §14.5). HTML 보고서와 같은 값, 흰 글자 기준 명암비 4.5:1 이상 ──
FONT, MONO = "맑은 고딕", "Consolas"
NAVY, PALE, LINE, ZEBRA, INK, MUTED, LINK = "1F3A5F", "EEF2F7", "D0D7E2", "F7F9FC", "1D2433", "5B6475", "1F5FAD"
SEV_ORDER = ("critical", "high", "medium", "low", "info")
SEV_RANK = {k: i for i, k in enumerate(SEV_ORDER)}
SEV_COLOR = {"critical": "B00000", "high": "B4530A", "medium": "7A6100", "low": "3C6098", "info": "5E5E5E"}
STATUS_COLOR = {"탐지": "B00000", "미탐지": "2E7D32", "수동 확인 필요": "8A6200", "해당 없음": "5E5E5E", "설계 점검표": "4A5970"}
BADGE = dict(STATUS_COLOR, **{SEV_KO[k]: SEV_COLOR[k] for k in SEV_ORDER})
INPUT_HEAD, INPUT_FILL = "8A6200", "FFF6D5"
VERIFY_HEAD, VERIFY_FILL = "5E5E5E", "F2F2F2"
WARN_FILL, WARN_INK = "F8D7DA", "B00000"
CODE_FILL = "F3F5F8"
TAB_RESULT, TAB_ACTION, TAB_APPX = "4A5970", INPUT_HEAD, "8C96A3"

RUN_KO = {"sast": "소스코드(SAST)", "secrets": "시크릿", "sca_sbom": "오픈소스 구성요소·SBOM",
          "iac": "IaC·컨테이너", "ai_security": "AI 보안"}
RUN_TO_DOMAIN = {"sast": "sast", "secrets": "secrets", "sca_sbom": "sca", "iac": "iac", "ai_security": "ai"}
TOOL_ORDER = ("opengrep", "gitleaks", "syft", "osv-scanner", "hadolint", "checkov", "bandit")
TOOL_USE = {"opengrep": "소스코드 정적 분석(SAST)·AI 보안 규칙", "gitleaks": "시크릿 탐지", "syft": "SBOM 생성",
            "osv-scanner": "오픈소스 구성요소 취약점 조회", "hadolint": "Dockerfile 점검",
            "checkov": "IaC·컨테이너 설정 점검(선택)", "bandit": "Python 보조 분석"}
CRITERIA = "행정안전부 소프트웨어 보안약점 진단기준(설계 20·구현 49) · 식약처 고시 제2025-30호 · CWE · OWASP Top 10:2025 · OWASP LLM/ML Top 10"

S_COVER, S_DASH, S_OVER = "표지", "대시보드", "1.진단개요"
S_MOIS, S_MFDS, S_FIND = "2.행안부69 판정", "3.식약처 근거", "4.발견 상세"
S_GROUP, S_ADV, S_SBOM, S_GUIDE = "5.구성요소 조치묶음", "6.구성요소 취약점", "7.SBOM", "8.조치가이드"
S_POLICY, S_LEDGER, S_BULK, S_REPRO, S_DATA = "9.조치기준", "10.조치관리대장", "11.유형별 일괄조치", "부록.재현정보", "_차트데이터"
ORDER = [S_COVER, S_DASH, S_OVER, S_MOIS, S_MFDS, S_FIND, S_GROUP, S_ADV, S_SBOM, S_GUIDE,
         S_POLICY, S_LEDGER, S_BULK, S_REPRO, S_DATA]
TOC = [
    (S_DASH, "핵심 수치·분포·조치 진행 현황"),
    (S_OVER, "진단 목적·정보·대상·도구·한계"),
    (S_MOIS, "행안부 보안약점 69개 항목별 판정"),
    (S_MFDS, "식약처 고시 제2025-30호 조항별 근거"),
    (S_FIND, "소스코드·설정·시크릿·AI 발견 상세(코드 위치·내용)"),
    (S_GROUP, "오픈소스 구성요소 취약점 — 패키지 단위 조치 묶음"),
    (S_ADV, "오픈소스 구성요소 취약점 — 취약점 단위 상세"),
    (S_SBOM, "소프트웨어 구성요소 명세(SBOM)"),
    (S_GUIDE, "이번 회차에 쓰인 조치가이드"),
    (S_POLICY, "조치 우선순위와 위험 수용 기준"),
    (S_LEDGER, "발견별 조치 기입(개발책임자)"),
    (S_BULK, "유형 단위 일괄 조치·수용 기입"),
    (S_REPRO, "재현 정보(실행 ID·커밋·도구)"),
]


# ───────────────────────────── 서식 도우미 ─────────────────────────────

def _font(size=10, bold=False, color=INK, name=FONT, underline=None):
    return Font(name=name, size=size, bold=bold, color=color, underline=underline)


def _fill(color):
    return PatternFill("solid", fgColor=color)


_SIDE = Side(style="thin", color=LINE)
BOX = Border(left=_SIDE, right=_SIDE, top=_SIDE, bottom=_SIDE)
CARD_EDGE = Side(style="medium", color="FFFFFF")
TOP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center", wrap_text=True)
MID = Alignment(horizontal="left", vertical="center", wrap_text=True)
UNLOCK = Protection(locked=False)


def _dt(s, sec=False):
    """ISO 시각 → '2026-11-30 19:08 (UTC+09:00)'"""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(:\d{2})?(?:\.\d+)?([+-]\d{2}:\d{2}|Z)?", s or "")
    if not m:
        return s or ""
    tz = m.group(4) or ""
    tz = (" (UTC%s)" % ("+00:00" if tz == "Z" else tz)) if tz else ""
    return "%s %s%s%s" % (m.group(1), m.group(2), (m.group(3) or "") if sec else "", tz)


def _tw(s):
    """표시 폭(열 너비 단위 근사) — 한글·한자·전각은 1.8, 그 밖은 1.0."""
    w = 0.0
    for ch in s:
        o = ord(ch)
        w += 1.8 if (0x1100 <= o <= 0x11FF or 0x2E80 <= o <= 0xA4CF or 0xAC00 <= o <= 0xD7A3
                     or 0xF900 <= o <= 0xFAFF or 0xFF00 <= o <= 0xFF60) else 1.0
    return w


def _lines(text, width, size=10):
    """열 너비 width 에서 text 가 차지하는 줄 수(줄바꿈 포함)."""
    if text is None or text == "":
        return 1
    cap = max(1.0, (width - 1.4) * 10.0 / size)
    return sum(max(1, math.ceil(_tw(ln) / cap)) for ln in str(text).split("\n"))


def _h(n_lines, size=10, pad=5):
    return min(409, round(n_lines * size * 1.5 + pad, 1))


def _widths(ws, widths):
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w


def _width_of(ws, c1, c2):
    return sum((ws.column_dimensions[get_column_letter(c)].width or 8.43) for c in range(c1, c2 + 1))


def _put(ws, r, c1, c2, value, font=None, fill=None, align=TOP, border=BOX, r2=None, unlock=False):
    """셀(또는 병합 범위)에 값과 서식. 병합 범위는 모든 칸에 테두리·채움을 칠한다."""
    r2 = r2 or r
    if c2 > c1 or r2 > r:
        ws.merge_cells(start_row=r, start_column=c1, end_row=r2, end_column=c2)
    for rr in range(r, r2 + 1):
        for cc in range(c1, c2 + 1):
            cell = ws.cell(rr, cc)
            if border is not None:
                cell.border = border
            if fill:
                cell.fill = _fill(fill)
            if unlock:
                cell.protection = UNLOCK
    cell = ws.cell(r, c1, value)
    cell.font = font or _font()
    cell.alignment = align
    return cell


def _fit(ws, r, parts, minimum=18):
    """parts = [(text, width, size)] 중 가장 많은 줄 수로 행 높이를 정한다."""
    n = max([_lines(t, w, s) * s * 1.5 for t, w, s in parts] + [minimum - 5])
    ws.row_dimensions[r].height = min(409, round(n + 5, 1))


def _sheet_title(ws, title, note, last_col):
    ws.cell(1, 1, title).font = _font(16, True, NAVY)
    ws.cell(1, 1).alignment = Alignment(vertical="center")
    ws.row_dimensions[1].height = 30
    if note:
        _put(ws, 2, 1, last_col, note, _font(9, color=MUTED), border=None)
        _fit(ws, 2, [(note, _width_of(ws, 1, last_col), 9)])
    ws.row_dimensions[3].height = 8


def _section(ws, r, c1, c2, text, size=11):
    side = Side(style="medium", color=NAVY)
    cell = _put(ws, r, c1, c2, text, _font(size, True, NAVY), align=Alignment(vertical="bottom"),
                border=Border(bottom=side))
    ws.row_dimensions[r].height = 24
    return cell


def _head(ws, r, c, text, kind="tool", c2=None):
    color = {"tool": NAVY, "input": INPUT_HEAD, "verify": VERIFY_HEAD}[kind]
    return _put(ws, r, c, c2 or c, text, _font(10, True, "FFFFFF"), color, CENTER)


def _badge(cell, text):
    color = BADGE.get(text)
    if color:
        cell.fill = _fill(color)
        cell.font = _font(10, True, "FFFFFF")
        cell.alignment = CENTER


def _link(cell, sheet, ref, text_color=LINK):
    cell.hyperlink = Hyperlink(ref=cell.coordinate, location="%s!%s" % (quote_sheetname(sheet), ref))
    cell.font = _font(cell.font.sz or 10, bool(cell.font.b), text_color, underline="single")


def _print(ws, landscape=True, paper="A4", title_row=None, fit_height=False):
    ps = ws.page_setup
    ps.orientation = "landscape" if landscape else "portrait"
    ps.paperSize = ws.PAPERSIZE_A3 if paper == "A3" else ws.PAPERSIZE_A4
    ws.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
    ps.fitToWidth = 1
    ps.fitToHeight = 1 if fit_height else 0
    ws.print_options.horizontalCentered = True
    ws.page_margins = PageMargins(left=0.4, right=0.4, top=0.7, bottom=0.6, header=0.3, footer=0.3)
    if title_row:
        ws.print_title_rows = "%d:%d" % (title_row, title_row)
    ws.sheet_view.showGridLines = False


def _header_footer(ws, result):
    esc = lambda s: str(s).replace("&", "&&")
    for part, text in ((ws.oddHeader.left, DOC_TITLE),
                       (ws.oddHeader.right, "%s · 회차 %s" % (esc(result["project"]), esc(result["run_id"]))),
                       (ws.oddFooter.left, "&A"), (ws.oddFooter.center, "&P / &N"),
                       (ws.oddFooter.right, "medsec-scan %s" % esc(result["medsec_version"]))):
        part.text = text
        part.size = 8
        part.color = MUTED


def _protect(ws):
    """도구 결과 잠금(암호 없음). 필터·열 너비·행 높이 조정은 허용."""
    p = ws.protection
    p.sheet = True
    p.autoFilter = False
    p.formatColumns = False
    p.formatRows = False
    p.selectLockedCells = False
    p.selectUnlockedCells = False


class Col:
    """표 열 정의. kind: tool(진단 결과) · input(기입) · verify(이행점검 때 도구가 채움)."""

    def __init__(self, name, width, kind="tool", badge=False, center=False, mono=False, date=False, fill=None):
        self.name, self.width, self.kind = name, width, kind
        self.badge, self.center, self.mono, self.date, self.fill = badge, center, mono, date, fill


def _table(ws, cols, rows, top=4, empty="발견 사항이 없습니다.", links=None, input_rows=None, row_extra=None):
    """머리글 top 행, 자료 top+1 행부터. 줄무늬(필터 후에도 유지)·고정·필터·인쇄 제목을 함께 건다.

    links: {(행 index, 열 index): (시트, 셀)} 내부 링크, 또는 (None, URL) 외부 링크
    input_rows: 기입 열을 열어 둘 행 index 집합(None 이면 전부)
    row_extra: {행 index: 추가 높이 계산용 [(text, width, size)]}
    """
    _widths(ws, [c.width for c in cols])
    for c, col in enumerate(cols, 1):
        _head(ws, top, c, col.name, col.kind)
    ws.row_dimensions[top].height = max(30, _h(max(_lines(c.name, c.width) for c in cols)))
    first = top + 1
    if not rows:
        _put(ws, first, 1, len(cols), empty, _font(10, color=MUTED), align=MID)
        ws.row_dimensions[first].height = 24
        return first, first
    for i, row in enumerate(rows):
        r = first + i
        parts = []
        for c, (col, val) in enumerate(zip(cols, row), 1):
            cell = ws.cell(r, c, val)
            cell.border = BOX
            cell.font = _font(9, name=MONO) if col.mono else _font()
            cell.alignment = CENTER if (col.center or col.badge) else TOP
            if col.kind == "input":
                if input_rows is None or i in input_rows:
                    cell.fill = _fill(INPUT_FILL)
                    cell.protection = UNLOCK
                else:
                    cell.fill = _fill(VERIFY_FILL)
                    if val is None:
                        cell.value = "—"
                        cell.font = _font(color=MUTED)
                        cell.alignment = CENTER
            elif col.kind == "verify":
                cell.fill = _fill(VERIFY_FILL)
            elif col.fill:
                cell.fill = _fill(col.fill)
                if col.mono:
                    cell.font = _font(9, color="2B3A55", name=MONO)
            if col.date:
                cell.number_format = "yyyy-mm-dd"
            if col.badge and val:
                _badge(cell, str(val))
            parts.append((str(val) if val is not None else "", col.width, 9 if col.mono else 10))
            if links and (i, c - 1) in links:
                sheet, ref = links[(i, c - 1)]
                if sheet:
                    _link(cell, sheet, ref)
                else:
                    cell.hyperlink = ref
                    cell.font = _font(10, color=LINK, underline="single")
        if row_extra and i in row_extra:
            parts.extend(row_extra[i])
        _fit(ws, r, parts)
    last = first + len(rows) - 1
    L = get_column_letter(len(cols))
    ws.freeze_panes = "B%d" % first
    ws.auto_filter.ref = "A%d:%s%d" % (top, L, last)
    plain = [get_column_letter(c) for c, col in enumerate(cols, 1) if col.kind == "tool" and not col.badge and not col.fill]
    if plain:
        rng = " ".join("%s%d:%s%d" % (x, first, x, last) for x in plain)
        ws.conditional_formatting.add(rng, FormulaRule(
            formula=["MOD(SUBTOTAL(3,$A$%d:$A%d),2)=0" % (first, first)], fill=_fill(ZEBRA)))
    return first, last


def _col_letter(cols, name):
    return get_column_letter([c.name for c in cols].index(name) + 1)


def _advisory_url(a: dict) -> str:
    """권고문 링크 — 도구가 주지 않으면 ID 로 공개 DB 주소를 만든다(빈 칸 방지)."""
    ids = [a.get("id") or ""] + list(a.get("aliases") or [])
    for i in ids:
        if i.startswith("GHSA-"):
            return "https://github.com/advisories/%s" % i
    for i in ids:
        if i.startswith("CVE-"):
            return "https://nvd.nist.gov/vuln/detail/%s" % i
    for i in ids:
        if i.startswith("PYSEC-") or i.startswith("GO-") or i.startswith("RUSTSEC-"):
            return "https://osv.dev/vulnerability/%s" % i
    return ""


def _drop_empty(cols, rows, keep=()):
    """값이 하나도 없는 열은 뺀다. 빈 열은 기입 누락으로 오해된다."""
    if not rows:
        return cols, rows
    use = [i for i, c in enumerate(cols) if c.name in keep or any(r[i] not in (None, "") for r in rows)]
    return [cols[i] for i in use], [[r[i] for i in use] for r in rows]


# ───────────────────────────── 데이터 정리 ─────────────────────────────

def _item(f):
    if f.get("mois_name"):
        return "행안부 %s %s" % (f.get("mois_no"), f.get("mois_name"))
    return "(행안부 외) %s" % (f.get("ext_name") or "-")


DOMAIN_SHORT = {"sast": "소스코드", "secrets": "시크릿", "sca": "구성요소", "iac": "IaC·컨테이너", "ai": "AI 보안"}
SCA_KEY = "외-SCA"


def _gkey(f):
    """일괄 그룹 키 — 행안부 번호(예: 2-6), 행안부 외는 짧은 ID(예: 외-CORS)."""
    if f.get("mois_no"):
        return str(f["mois_no"])
    ext = f.get("ext") or ""
    return "외-" + (ext[4:] if ext.startswith("EXT-") else (ext or "기타"))


def _ver(t):
    """도구가 돌려준 버전 문자열에서 버전 번호만(예: 'osv-scanner version: 2.7.1' → 2.7.1)."""
    for s in (t.get("version"), t.get("expected_version")):
        m = re.search(r"\d+(?:\.\d+)+", s or "")
        if m:
            return m.group(0)
    return t.get("version") or "-"


def _wrap_code(code, width, size=9):
    """코드 조각의 긴 줄을 칸 너비에 맞춰 나눈다(공백이 있으면 공백에서, 없으면 글자 단위)."""
    cap = max(8, int((width - 2) * 10.0 / size * 0.95))
    out = []
    for ln in (code or "").split("\n"):
        while len(ln) > cap:
            cut = ln.rfind(" ", cap // 2, cap)
            cut = cut + 1 if cut > 0 else cap
            out.append(ln[:cut].rstrip())
            ln = "  " + ln[cut:].lstrip()
        out.append(ln)
    return "\n".join(out)


def _path(p, width):
    """공백 없는 긴 경로가 칸에서 잘리지 않도록 '/' 단위로 줄을 나눈다."""
    cap = max(4.0, width - 1.6)
    out, line = [], ""
    for tok in re.split(r"(?<=/)", p or ""):
        while _tw(tok) > cap:
            if line:
                out.append(line)
                line = ""
            cut = max(1, int(cap))
            out.append(tok[:cut])
            tok = tok[cut:]
        if line and _tw(line + tok) > cap:
            out.append(line)
            line = tok
        else:
            line += tok
    if line:
        out.append(line)
    return "\n".join(out)


def _osv_db_lines(result, full=False):
    """오프라인 취약점 DB 기준 시각(·해시) 문구. 온라인 조회면 빈 목록(설계서 §5.5)."""
    db = result.get("osv_db") or {}
    out = []
    for eco, e in sorted((db.get("ecosystems") or {}).items()):
        lm = e.get("last_modified")
        line = "%s: %s 기준" % (eco, _dt(lm) if lm else "기준 시각 미확인")
        if full:
            line += " · 레코드 %s · SHA-256 %s" % (e.get("records") if e.get("records") is not None else "-", (e.get("sha256") or "-")[:16] + "…")
        out.append(line)
    for eco in db.get("missing") or []:
        out.append("%s: DB 없음 — 해당 구성요소 취약점 미점검" % eco)
    return out


def _tools(ctx):
    t = getattr(ctx, "tools", None)
    if t is None or not hasattr(t, "info"):
        return []
    out = []
    for n in TOOL_ORDER:
        try:
            out.append(t.info(n))
        except Exception:  # 도구 정보 조회 실패는 보고서 생성을 막지 않는다
            continue
    return out


def _prepare(result):
    """시트 사이에서 함께 쓰는 정렬·묶음."""
    code = [f for f in result["findings"] if f["domain"] != "sca"]
    code = sorted(code, key=lambda f: (SEV_RANK.get(f["severity"], 9), f.get("mois_no") or "zz", f["file"], f["line"] or 0))
    groups = sorted(result.get("sca_groups") or [], key=lambda g: (SEV_RANK.get(g["severity"], 9), -g["count"], g["package"]))
    return code, groups


# ───────────────────────────── 시트 ─────────────────────────────

def _cover(ws, result, tools):
    _widths(ws, [2.5, 13] + [11.5] * 6 + [2.5])
    git = result["git"]
    for r in range(1, 8):
        for c in range(1, 10):
            ws.cell(r, c).fill = _fill(NAVY)
    ws.row_dimensions[1].height = 24
    _put(ws, 3, 2, 8, "디지털 의료기기 소프트웨어", _font(11, color="C9D4E3"), border=None, align=MID)
    _put(ws, 4, 2, 8, DOC_TITLE, _font(24, True, "FFFFFF"), border=None, align=MID)
    _put(ws, 5, 2, 8, "진단결과 · 조치관리대장", _font(12, color="E3E9F2"), border=None, align=MID)
    ws.row_dimensions[4].height = 40
    ws.row_dimensions[5].height = 22
    _put(ws, 9, 2, 8, result["project"], _font(20, True, NAVY), border=None, align=MID)
    ws.row_dimensions[9].height = 34
    _put(ws, 10, 2, 8, "회차 %s · 진단일 %s" % (result["run_id"], _dt(result["finished"])[:10]),
         _font(11, color=MUTED), border=None, align=MID)

    _section(ws, 12, 2, 8, "문서 정보")
    ran = [RUN_KO.get(k, k) + ("" if v == "실행" else " (미실행)") for k, v in result["domains"].items()]
    tv = " · ".join("%s %s" % (t["name"], _ver(t)) for t in tools if t.get("available"))
    src = ("커밋 %s (브랜치 %s)%s" % ((git.get("commit") or "")[:12], git.get("branch") or "-",
                                   " · 커밋되지 않은 변경 있음" if git.get("dirty") else "")) if git.get("repo") else "git 저장소 아님"
    info = [("대상 시스템", result["project"]), ("진단 회차", result["run_id"]),
            ("진단 일시", "%s ~ %s" % (_dt(result["started"]), _dt(result["finished"])[11:])),
            ("소스 버전", src), ("진단 영역", " · ".join(ran)), ("진단 기준", CRITERIA),
            ("진단 도구", "medsec-scan %s%s" % (result["medsec_version"], (" — " + tv) if tv else "")),
            ("보고서 구성", "진단결과(1~8 시트) · 조치(9~11 시트) · 부록")]
    r = 13
    for k, v in info:
        _put(ws, r, 2, 2, k, _font(10, True, NAVY), PALE, MID)
        _put(ws, r, 3, 8, v, align=MID)
        _fit(ws, r, [(v, _width_of(ws, 3, 8), 10)], 22)
        r += 1

    r += 1
    _section(ws, r, 2, 8, "결재")
    r += 1
    _put(ws, r, 2, 2, "구분", _font(10, True, "FFFFFF"), NAVY, CENTER)
    for i, role in enumerate(("작성", "검토", "승인")):
        _put(ws, r, 3 + i * 2, 4 + i * 2, role, _font(10, True, "FFFFFF"), NAVY, CENTER)
    ws.row_dimensions[r].height = 22
    for label, h in (("소속·직위", 24), ("성명", 24), ("일자", 24), ("서명", 44)):
        r += 1
        _put(ws, r, 2, 2, label, _font(10, True, NAVY), PALE, CENTER)
        for i in range(3):
            _put(ws, r, 3 + i * 2, 4 + i * 2, None, align=CENTER, unlock=True)
        ws.row_dimensions[r].height = h

    r += 2
    _section(ws, r, 2, 8, "목차")
    for name, desc in TOC:
        r += 1
        c = _put(ws, r, 2, 3, name, _font(10, True, LINK), align=MID)
        _link(c, name, "A1")
        _put(ws, r, 4, 8, desc, _font(10, color=INK), align=MID)
        ws.row_dimensions[r].height = 19

    r += 2
    _section(ws, r, 2, 8, "유의사항", 10)
    notes = [
        "1. 이 보고서는 자동 진단 도구의 결과(증적)를 정리한 것이며 인허가 적합 여부를 판정하지 않습니다. 공공 감리를 대체하지 않습니다.",
        "2. 개발책임자는 노란 칸만 기입합니다. 나머지 칸은 진단 결과이므로 시트 보호로 잠겨 있습니다(암호 없음).",
        "3. 산출물 무결성은 같은 폴더 run-manifest.json 의 SHA-256 으로 확인합니다.",
        "4. AI 보조 검토 의견은 이 보고서에 포함하지 않습니다(같은 폴더 ai-review.md, 비증적).",
    ]
    for n in notes:
        r += 1
        _put(ws, r, 2, 8, n, _font(9, color=MUTED), border=None)
        _fit(ws, r, [(n, _width_of(ws, 2, 8), 9)])
    _print(ws, landscape=False, fit_height=True)


def _dashboard(ws, data, result, code, groups, ledger_info):
    s = result["summary"]
    n_code, n_sca = len(code), s["total"] - len(code)
    _widths(ws, [25] + [9.5] * 11)
    _sheet_title(ws, "대시보드", "%s · 회차 %s · 진단 %s. 수치는 진단 시점 기준이며, '조치 진행 현황'은 %s 기입에 따라 자동으로 바뀝니다."
                 % (result["project"], result["run_id"], _dt(result["finished"]), S_LEDGER), 12)

    # 핵심 수치 카드
    code_sev = {k: sum(1 for f in code if f["severity"] == k) for k in SEV_ORDER}
    cards = [("총 발견", s["total"], NAVY, "소스·설정 %d · 구성요소 %d" % (n_code, n_sca))]
    cards += [(SEV_KO[k], s["by_severity"].get(k, 0), SEV_COLOR[k],
               "소스 %d · 구성요소 %d" % (code_sev[k], s["by_severity"].get(k, 0) - code_sev[k])) for k in SEV_ORDER]
    edge = Border(left=CARD_EDGE, right=CARD_EDGE)
    for i, (label, val, color, sub) in enumerate(cards):
        c1, c2 = 1 + i * 2, 2 + i * 2
        _put(ws, 4, c1, c2, label, _font(10, True, "FFFFFF"), color, CENTER, edge)
        _put(ws, 5, c1, c2, val, _font(24, True, "FFFFFF"), color, CENTER, edge)
        _put(ws, 6, c1, c2, sub, _font(8.5, color="FFFFFF"), color, CENTER, edge)
    ws.row_dimensions[4].height, ws.row_dimensions[5].height, ws.row_dimensions[6].height = 20, 38, 20

    # 발견 수와 조치 대상 / 조치 진행 현황
    _section(ws, 8, 1, 7, "발견 수와 조치 대상")
    _section(ws, 8, 9, 12, "조치 진행 현황 (%s)" % S_LEDGER)
    r = 9
    for c1, c2, t in ((1, 1, "구분"), (2, 2, "발견 수"), (3, 6, "조치 단위"), (7, 7, "대장 행")):
        _head(ws, r, c1, t, c2=c2)
    rows = [("소스코드·설정·시크릿·AI", n_code, "발견 1건 = 대장 1행", n_code),
            ("오픈소스 구성요소", n_sca, "취약점을 패키지@버전·위치 단위로 묶음", len(groups)),
            ("합계", s["total"], "", n_code + len(groups))]
    for k, (a, b, c, d) in enumerate(rows):
        bold = k == 2
        fill = PALE if bold else None
        _put(ws, r + 1 + k, 1, 1, a, _font(10, bold), fill, MID)
        _put(ws, r + 1 + k, 2, 2, b, _font(10, bold), fill, CENTER)
        _put(ws, r + 1 + k, 3, 6, c, _font(10, color=MUTED), fill, MID)
        _put(ws, r + 1 + k, 7, 7, d, _font(10, True), fill, CENTER)
        ws.row_dimensions[r + 1 + k].height = 20
    note = "구성요소 취약점은 증적(6.구성요소 취약점)에는 취약점 단위로, 조치(10.조치관리대장)에는 패키지 단위로 적습니다. 패키지를 올리면 그 안의 취약점이 함께 해소됩니다."
    _put(ws, r + 4, 1, 7, note, _font(8.5, color=MUTED), border=None)
    _fit(ws, r + 4, [(note, _width_of(ws, 1, 7), 8.5)])

    total, col, first, last = ledger_info
    rng = "%s!$%s$%d:$%s$%d" % (quote_sheetname(S_LEDGER), col, first, col, max(first, last))
    _head(ws, r, 9, "구분", c2=11)
    _head(ws, r, 12, "행 수")
    prog = [("대장 전체", total, None), ("조치완료", '=COUNTIF(%s,"조치완료")' % rng, None),
            ("예외요청(위험 수용)", '=COUNTIF(%s,"예외요청")' % rng, None),
            ("미조치", '=COUNTIF(%s,"미조치")' % rng, None),
            ("미기입", "=L10-SUM(L11:L13)", None),
            ("처리율(조치완료+예외요청)", '=IF(L10=0,"-",(L11+L12)/L10)', "0%")]
    for k, (label, val, fmt) in enumerate(prog):
        rr = r + 1 + k
        bold = k in (0, 5)
        _put(ws, rr, 9, 11, label, _font(10, bold), PALE if bold else None, MID)
        cell = _put(ws, rr, 12, 12, val, _font(10, True), PALE if bold else None, CENTER)
        if fmt:
            cell.number_format = fmt
        ws.row_dimensions[rr].height = 20

    # 심각도 × 영역 / 행안부 판정 분포
    r = 17
    _section(ws, r, 1, 7, "심각도 × 진단 영역")
    _section(ws, r, 9, 12, "행안부 69개 항목 판정")
    r += 1
    _head(ws, r, 1, "진단 영역")
    for i, k in enumerate(SEV_ORDER):
        _put(ws, r, 2 + i, 2 + i, SEV_KO[k], _font(10, True, "FFFFFF"), SEV_COLOR[k], CENTER)
    _head(ws, r, 7, "합계")
    ws.row_dimensions[r].height = 22
    by = {}
    for f in result["findings"]:
        by.setdefault(f["domain"], {}).setdefault(f["severity"], 0)
        by[f["domain"]][f["severity"]] += 1
    rr = r
    for run_key, state in result["domains"].items():
        dom = RUN_TO_DOMAIN.get(run_key, run_key)
        rr += 1
        label = DOMAIN_KO.get(dom, dom) + ("" if state == "실행" else " (미실행)")
        _put(ws, rr, 1, 1, label, _font(10), None, MID)
        cnt = by.get(dom, {})
        for i, k in enumerate(SEV_ORDER):
            v = cnt.get(k, 0) if state == "실행" else "-"
            _put(ws, rr, 2 + i, 2 + i, v, _font(10, bool(v) and v != "-", INK if v else MUTED), None, CENTER)
        _put(ws, rr, 7, 7, sum(cnt.values()) if state == "실행" else "-", _font(10, True), PALE, CENTER)
        _fit(ws, rr, [(label, 25, 10)], 20)
    rr += 1
    _put(ws, rr, 1, 1, "합계", _font(10, True), PALE, MID)
    for i, k in enumerate(SEV_ORDER):
        _put(ws, rr, 2 + i, 2 + i, s["by_severity"].get(k, 0), _font(10, True), PALE, CENTER)
    _put(ws, rr, 7, 7, s["total"], _font(10, True), PALE, CENTER)
    ws.row_dimensions[rr].height = 20

    _head(ws, r, 9, "판정", c2=10)
    _head(ws, r, 11, "항목 수")
    _head(ws, r, 12, "비율")
    mois = s.get("mois_status") or {}
    n_mois = sum(mois.values()) or 1
    for k, (st, v) in enumerate(mois.items()):
        q = r + 1 + k
        cell = _put(ws, q, 9, 10, st, align=CENTER)
        _badge(cell, st)
        _put(ws, q, 11, 11, v, _font(10, True), None, CENTER)
        _put(ws, q, 12, 12, v / n_mois, _font(10), None, CENTER).number_format = "0%"
        ws.row_dimensions[q].height = max(ws.row_dimensions[q].height or 0, 20)
    tail = max(rr, r + len(mois))

    # 차트(원자료는 숨김 시트)
    r = tail + 2
    ws.row_breaks.append(Break(id=r - 1))
    _section(ws, r, 1, 12, "분포 차트")
    d = 1
    data.cell(d, 1, "심각도")
    data.cell(d, 2, "건수")
    for i, k in enumerate(SEV_ORDER, 1):
        data.cell(d + i, 1, SEV_KO[k])
        data.cell(d + i, 2, s["by_severity"].get(k, 0))
    d2 = d + 7
    doms = list((s.get("by_domain") or {}).items())
    data.cell(d2, 1, "영역")
    data.cell(d2, 2, "건수")
    for i, (k, v) in enumerate(doms, 1):
        data.cell(d2 + i, 1, DOMAIN_KO.get(k, k))
        data.cell(d2 + i, 2, v)
    d3 = d2 + len(doms) + 2
    data.cell(d3, 1, "판정")
    data.cell(d3, 2, "항목 수")
    for i, (k, v) in enumerate(mois.items(), 1):
        data.cell(d3 + i, 1, k)
        data.cell(d3 + i, 2, v)
    for c, label in ((1, "심각도별 발견"), (5, "진단 영역별 발견"), (9, "행안부 판정 분포")):
        _put(ws, r + 1, c, c + 3, label, _font(10, True, INK), border=None, align=MID)
    anchor = r + 2
    ws.add_chart(_bar(data, d, 5, [SEV_COLOR[k] for k in SEV_ORDER]), "A%d" % anchor)
    if doms:
        ws.add_chart(_bar(data, d2, len(doms), None, horizontal=True), "E%d" % anchor)
    if mois:
        ws.add_chart(_bar(data, d3, len(mois), [STATUS_COLOR.get(k, NAVY) for k in mois]), "I%d" % anchor)
    for q in range(anchor, anchor + 13):
        ws.row_dimensions[q].height = 15

    # 상위 10
    r = anchor + 14
    _section(ws, r, 1, 7, "주요 취약 유형 상위 10 (소스코드·설정·시크릿·AI)")
    _section(ws, r, 9, 12, "조치 우선 구성요소 상위 10")
    r += 1
    _head(ws, r, 1, "유형", c2=4)
    _head(ws, r, 5, "그룹")
    _head(ws, r, 6, "건수")
    _head(ws, r, 7, "최고\n심각도")
    _head(ws, r, 9, "패키지@버전 · 위치", c2=10)
    _head(ws, r, 11, "심각도")
    _head(ws, r, 12, "취약점")
    ws.row_dimensions[r].height = 34
    types = {}
    for f in code:
        t = types.setdefault(_gkey(f), {"label": _item(f), "n": 0, "sev": f["severity"]})
        t["n"] += 1
        if SEV_RANK[f["severity"]] < SEV_RANK[t["sev"]]:
            t["sev"] = f["severity"]
    top_types = sorted(types.items(), key=lambda kv: (SEV_RANK[kv[1]["sev"]], -kv[1]["n"]))[:10]
    for k in range(10):
        q = r + 1 + k
        if k < len(top_types):
            key, t = top_types[k]
            _put(ws, q, 1, 4, t["label"], align=MID)
            _put(ws, q, 5, 5, key, _font(10, color=MUTED), None, CENTER)
            _put(ws, q, 6, 6, t["n"], _font(10, True), None, CENTER)
            _badge(_put(ws, q, 7, 7, SEV_KO[t["sev"]], align=CENTER), SEV_KO[t["sev"]])
        elif k == 0:
            _put(ws, q, 1, 7, "소스코드·설정 발견이 없습니다.", _font(10, color=MUTED), align=MID)
        pkg = ""
        if k < len(groups):
            g = groups[k]
            where = g["file"].rsplit("/", 1)[0] if "/" in g["file"] else g["file"]
            pkg = "%s@%s\n%s" % (g["package"], g["version"], _path(where, _width_of(ws, 9, 10)))
            _put(ws, q, 9, 10, CellRichText(
                TextBlock(InlineFont(rFont=FONT, sz=10, color=INK), "%s@%s" % (g["package"], g["version"])),
                TextBlock(InlineFont(rFont=FONT, sz=8.5, color=MUTED), "\n" + _path(where, _width_of(ws, 9, 10)))), align=MID)
            _badge(_put(ws, q, 11, 11, SEV_KO[g["severity"]], align=CENTER), SEV_KO[g["severity"]])
            _put(ws, q, 12, 12, g["count"], _font(10, True), None, CENTER)
        elif k == 0:
            _put(ws, q, 9, 12, "취약한 구성요소가 없습니다.", _font(10, color=MUTED), align=MID)
        parts = [(top_types[k][1]["label"], _width_of(ws, 1, 4), 10)] if k < len(top_types) else []
        if pkg:
            parts.append((pkg, _width_of(ws, 9, 10), 10))
        _fit(ws, q, parts or [("", 10, 10)], 20)
    q = r + 12
    tip = "상세는 %s·%s, 조치 기입은 %s·%s 시트를 쓰십시오." % (S_FIND, S_GROUP, S_LEDGER, S_BULK)
    _put(ws, q, 1, 12, tip, _font(9, color=MUTED), border=None)
    _print(ws, landscape=True)


def _bar(data, head_row, count, colors, horizontal=False):
    ch = BarChart()
    ch.type = "bar" if horizontal else "col"
    ch.legend = None
    ch.width, ch.height = 7.4, 6.2
    ch.gapWidth = 60
    ch.add_data(Reference(data, min_col=2, min_row=head_row, max_row=head_row + count), titles_from_data=True)
    ch.set_categories(Reference(data, min_col=1, min_row=head_row + 1, max_row=head_row + count))
    s = ch.series[0]
    s.graphicalProperties.solidFill = NAVY
    s.graphicalProperties.line.solidFill = NAVY
    for i, c in enumerate(colors or []):
        pt = DataPoint(idx=i)
        pt.graphicalProperties.solidFill = c
        pt.graphicalProperties.line.solidFill = c
        s.dPt.append(pt)
    ch.dataLabels = DataLabelList()
    ch.dataLabels.showVal = True
    ch.y_axis.majorGridlines = None
    ch.y_axis.delete = True
    ch.x_axis.delete = False
    return ch


def _overview(ws, result, tools):
    _widths(ws, [18, 22, 32, 22])
    git = result["git"]
    _sheet_title(ws, "1. 진단 개요", None, 4)
    W = _width_of(ws, 2, 4)

    def kv(r, k, v):
        _put(ws, r, 1, 1, k, _font(10, True, NAVY), PALE, MID)
        _put(ws, r, 2, 4, v, align=MID)
        _fit(ws, r, [(v, W, 10), (k, 18, 10)], 22)

    def para(r, text, size=10, color=INK):
        _put(ws, r, 1, 4, text, _font(size, color=color), border=None)
        _fit(ws, r, [(text, _width_of(ws, 1, 4), size)])

    r = 3
    _section(ws, r, 1, 4, "1-1. 진단 목적")
    para(r + 1, "디지털 의료기기 소프트웨어의 소스코드·설정·오픈소스 구성요소에서 보안약점을 개발 단계에서 찾아 조치하고, "
                "그 활동을 식약처 고시 제2025-30호가 요구하는 보안 활동 문서로 남기기 위해 수행한다. "
                "이 진단은 개발 단계의 자체 진단이며, 공공 감리를 대체하거나 인허가 적합 여부를 판정하지 않는다.")
    r += 3
    _section(ws, r, 1, 4, "1-2. 진단 정보")
    src = ("커밋 %s (브랜치 %s)%s" % ((git.get("commit") or "")[:12], git.get("branch") or "-",
                                   " · 커밋되지 않은 변경 있음" if git.get("dirty") else "")) if git.get("repo") else "git 저장소 아님"
    items = [("대상 시스템", result["project"]), ("진단 회차", result["run_id"]),
             ("진단 일시", "%s ~ %s" % (_dt(result["started"], True), _dt(result["finished"], True)[11:])),
             ("소스 버전", src),
             ("진단 영역", "\n".join("%s: %s" % (RUN_KO.get(k, k), v) for k, v in result["domains"].items())),
             ("AI 보안 규칙", "적용 (식약처 고시 제12조, AI 기능 감지)" if result["ai_on"] else "미적용 (AI 기능 미감지)"),
             ("구성요소 취약점 출처", result["sca_source"]),
             ("취약점 DB 기준 시각", "\n".join(_osv_db_lines(result)) or "온라인 조회(진단 시점의 최신 DB)"),
             ("의존성 잠금 파일", "\n".join(result.get("lockfiles") or []) or "없음"),
             ("진단 기준", CRITERIA)]
    for k, v in items:
        r += 1
        kv(r, k, v)

    r += 2
    _section(ws, r, 1, 4, "1-3. 진단 대상")
    r += 1
    for c, t in enumerate(("대상", "경로", "언어·프레임워크", "결정 방식"), 1):
        _head(ws, r, c, t)
    ws.row_dimensions[r].height = 22
    for t in result["targets"]:
        r += 1
        prof = ", ".join(t["profiles"]) or "-"
        if t.get("unknown"):
            prof += "\n(프로필 없음: %s → 제한적 진단)" % ", ".join(t["unknown"])
        vals = [t["name"], t["path"], prof, {"auto": "자동 탐지", "input": "사용자 입력", "config": "설정 파일"}.get(t["source"], t["source"])]
        for c, v in enumerate(vals, 1):
            _put(ws, r, c, c, v, align=TOP)
        _fit(ws, r, [(vals[0], 18, 10), (vals[1], 22, 10), (prof, 32, 10)], 20)

    r += 2
    _section(ws, r, 1, 4, "1-4. 진단 도구")
    r += 1
    for c, t in enumerate(("도구", "버전", "용도", "라이선스 · 설치"), 1):
        _head(ws, r, c, t)
    ws.row_dimensions[r].height = 22
    r += 1
    _put(ws, r, 1, 1, "medsec-scan", _font(10, True))
    _put(ws, r, 2, 2, result["medsec_version"])
    _put(ws, r, 3, 3, "진단 하네스(규칙·매핑·보고서)")
    _put(ws, r, 4, 4, "Apache-2.0")
    ws.row_dimensions[r].height = 20
    if tools:
        for t in tools:
            r += 1
            inst = ("고정 버전" if t.get("pinned") else (t.get("source") or "-")) if t.get("available") else "미설치"
            vals = [t["name"], _ver(t) if t.get("available") else "-", TOOL_USE.get(t["name"], ""),
                    "%s · %s" % (t.get("license") or "-", inst)]
            for c, v in enumerate(vals, 1):
                _put(ws, r, c, c, v, _font(10, c == 1, INK if t.get("available") else MUTED))
            _fit(ws, r, [(vals[2], 32, 10), (vals[3], 22, 10)], 20)
    else:
        r += 1
        _put(ws, r, 1, 4, "도구 버전은 같은 폴더 run-manifest.json 에 기록되어 있습니다.", _font(10, color=MUTED), align=MID)

    r += 2
    _section(ws, r, 1, 4, "1-5. 진단 방법")
    for line in ("① 진단 대상의 언어·프레임워크·AI 기능을 자동 탐지(또는 입력)해 적용할 규칙팩을 정한다.",
                 "② 고정 버전 도구로 소스코드 정적 분석·시크릿 탐지·SBOM 생성·구성요소 취약점 조회·IaC 점검을 실행한다.",
                 "③ 결과를 행안부 69개 항목·CWE·OWASP·식약처 조항에 연결하고, 같은 위치·같은 문제는 하나로 합친다.",
                 "④ 도구 결과를 증적으로 보존(SHA-256)하고, 개발책임자가 조치관리대장에 조치·예외를 기입한다."):
        r += 1
        para(r, line)

    r += 2
    _section(ws, r, 1, 4, "1-6. 한계와 유의사항")
    notes = []
    for k, v in (result.get("skipped") or {}).items():
        notes.append("미실행 — %s: %s" % (RUN_KO.get(k, k), ", ".join(v)))
    notes += ["경고 — %s" % w for w in result.get("warnings") or []]
    if result.get("low_confidence_languages"):
        notes.append("진단 신뢰도 낮음 — %s: 분석 엔진의 언어 지원 수준이 낮아 미탐지가 있을 수 있으므로 코드 검토를 병행하십시오."
                     % ", ".join(result["low_confidence_languages"]))
    notes += ["자동 진단은 오탐·미탐이 있을 수 있습니다. 판정 방식이 '보조'인 발견은 사람의 검토가 필요한 후보입니다.",
              "심각도는 문맥을 모르는 기본값입니다. 노출면·데이터 민감도로 재배치하는 방법은 %s 시트를 따르십시오." % S_POLICY,
              "행안부 항목과 CWE·식약처 조항의 연결은 medsec-scan 의 초안 매핑입니다.",
              "구성요소의 '참고 업그레이드 기준'은 이번에 확인된 취약 범위만으로 계산한 값이므로 업그레이드 후 재진단으로 확인하십시오."]
    for n in notes:
        r += 1
        para(r, "· " + n)
    _print(ws, landscape=False)


def _mois(ws, result):
    cols = [Col("번호", 6, center=True), Col("단계", 6, center=True), Col("유형", 16), Col("항목명", 24),
            Col("CWE", 12), Col("판정", 11, badge=True), Col("발견", 6, center=True), Col("최고\n심각도", 8, badge=True),
            Col("적용\n규칙", 7, center=True), Col("비고", 36), Col("수동 점검 결과 (기입)", 32, "input")]
    rows, open_rows = [], set()
    for i, r in enumerate(result["mois_table"]):
        rows.append([r["no"], "설계" if r["phase"] == "design" else "구현", r["category"], r["name"], r["cwe"], r["status"],
                     r["findings"] or None, SEV_KO.get(r["max_severity"]) if r.get("max_severity") else None,
                     r["rules"] or None, r["note"] or None, None])
        if r["status"] in ("설계 점검표", "수동 확인 필요"):
            open_rows.add(i)
    note = ("판정: 탐지(발견 있음) · 미탐지(실행된 규칙에서 발견 없음) · 해당 없음(대상 언어·기능에 해당하지 않음) · "
            "수동 확인 필요(자동 규칙 없음) · 설계 점검표(설계 단계 항목). '수동 확인 필요'와 '설계 점검표' 항목은 "
            "오른쪽 노란 칸에 점검 결과를 적습니다(설계 점검표의 질문은 비고 열). CWE·식약처 연결은 medsec-scan 초안 매핑입니다.")
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "2. 행정안전부 소프트웨어 보안약점 판정표 (69개)", note, len(cols))
    _table(ws, cols, rows, input_rows=open_rows)
    _print(ws, title_row=4)


def _mfds(ws, result):
    cols = [Col("조항", 8, center=True), Col("제목", 20), Col("요지(요약)", 38), Col("커버", 8, center=True),
            Col("근거", 52), Col("관련 발견", 8, center=True), Col("높음 이상", 8, center=True)]
    rows = [[r["no"], r["title"], r["summary"], r["coverage"], r["evidence"], r["findings"] or None, r["open_high"] or None]
            for r in result["mfds_table"]]
    note = ("식약처 고시 제2025-30호 「디지털의료기기 전자적 침해행위 보안지침」의 조항별로 이 진단이 제공하는 근거를 정리했습니다. "
            "하네스는 근거 자료를 제공할 뿐 인허가 적합 여부를 판정하지 않습니다. 조항 요지는 요약입니다.")
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "3. 식약처 고시 제2025-30호 조항별 근거", note, len(cols))
    _table(ws, cols, rows)
    _print(ws, title_row=4)


def _findings(ws, code, guide_rows):
    W_LOC, W_BODY = 24, 44
    cols = [Col("발견ID", 13), Col("심각도", 7, badge=True), Col("분류", 22), Col("위치", W_LOC),
            Col("제목 · 설명", W_BODY), Col("코드 조각 (비밀값 가림)", 34, mono=True, fill=CODE_FILL),
            Col("탐지", 11), Col("가이드", 7, center=True)]
    rows, links, at = [], {}, {}
    for i, f in enumerate(code):
        cls = "%s\nCWE: %s\nOWASP: %s · 식약처: %s" % (_item(f), ", ".join(f.get("cwe") or []) or "-",
                                                    ", ".join(f.get("owasp2025") or []) or "-", ", ".join(f.get("mfds") or []) or "-")
        loc = _path("%s:%s" % (f["file"], f["line"] or "-"), W_LOC)
        if f.get("target"):
            loc += "\n대상: %s" % f["target"]
        body = CellRichText(TextBlock(InlineFont(rFont=FONT, sz=10, b=True, color=INK), f["title"]),
                            TextBlock(InlineFont(rFont=FONT, sz=10, color=INK), "\n" + (f.get("message") or "")))
        det = f["tool"] + ("".join(" +" + x for x in f.get("also_detected_by") or []))
        det += "\n" + ("자동" if f["detection"] == "auto" else "보조(검토 필요)")
        gid = f.get("guide")
        rows.append([f["id"], SEV_KO.get(f["severity"], f["severity"]), cls, loc, body,
                     _wrap_code((f.get("snippet") or "").strip("\n"), 34) or "-", det, "보기" if gid in guide_rows else "-"])
        if gid in guide_rows:
            links[(i, 7)] = (S_GUIDE, "B%d" % guide_rows[gid])
        at[f["id"]] = i
    note = ("소스코드·설정·시크릿·AI 영역의 발견 %d건입니다(심각도 순). 코드 조각의 비밀값은 앞부분만 남기고 가렸습니다. "
            "'가이드'를 누르면 %s 시트의 해당 조치 방법으로 이동합니다. 탐지 '보조(검토 필요)'는 사람의 확인이 필요한 후보입니다."
            % (len(code), S_GUIDE))
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "4. 발견 상세 — 소스코드·설정·시크릿·AI (%d건)" % len(code), note, len(cols))
    first, _ = _table(ws, cols, rows, links=links)
    _print(ws, title_row=4)
    return {fid: first + i for fid, i in at.items()}


def _groups(ws, groups, guide_rows, adv_rows):
    cols = [Col("묶음ID", 13), Col("심각도", 7, badge=True), Col("패키지@버전", 24), Col("위치", 24),
            Col("의존 관계", 9, center=True), Col("취약점", 17), Col("참고 업그레이드 기준", 16),
            Col("기준 설명", 30), Col("CWE", 16)]
    rows, links, at = [], {}, {}
    for i, g in enumerate(groups):
        mix = " · ".join("%s %d" % (SEV_KO[k], g["by_severity"][k]) for k in SEV_ORDER if g["by_severity"].get(k))
        rows.append([g["id"], SEV_KO.get(g["severity"]), _path("%s@%s" % (g["package"], g["version"]), 24), _path(g["file"], 24),
                     {True: "직접", False: "간접"}.get(g.get("direct"), "미상"), "%d건\n%s" % (g["count"], mix),
                     g["min_safe"] or "-", g["min_safe_note"], ", ".join(g["cwe"][:6]) or "-"])
        if g["id"] in adv_rows:
            links[(i, 0)] = (S_ADV, "A%d" % adv_rows[g["id"]])
        at[g["id"]] = i
    note = ("조치는 구성요소(패키지) 단위로 합니다. 묶음ID를 누르면 %s 시트의 취약점 목록으로 이동합니다. "
            "'참고 업그레이드 기준'은 이번에 확인된 취약 범위만으로 계산한 값이므로 업그레이드 후 반드시 재진단으로 확인하십시오. "
            "간접 의존성은 이를 끌어오는 상위 패키지를 올리거나, 불가하면 overrides(npm) · pnpm.overrides(pnpm)로 버전을 고정합니다."
            % S_ADV)
    if groups and groups[0].get("guide") in guide_rows:
        note += " 조치 방법은 %s 시트에 있습니다." % S_GUIDE
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "5. 오픈소스 구성요소 조치 묶음 (%d개)" % len(groups), note, len(cols))
    first, _ = _table(ws, cols, rows, empty="취약한 구성요소가 없습니다.", links=links)
    _print(ws, title_row=4)
    return {gid: first + i for gid, i in at.items()}


def _advisories(ws, groups):
    cols = [Col("묶음ID", 13), Col("발견ID", 13), Col("패키지@버전", 22), Col("취약점 ID", 20), Col("별칭(CVE 등)", 18),
            Col("심각도", 7, badge=True), Col("CVSS", 6, center=True), Col("취약 범위", 18), Col("수정 버전", 14), Col("요약", 48)]
    rows, urls = [], []
    for g in groups:
        for a in g["advisories"]:
            rng = a.get("range") or ""
            if a.get("uncertain"):
                rng = (rng + " " if rng else "") + "(범위 자동 판정 불가)"
            rows.append([g["id"], a["finding_id"], "%s@%s" % (g["package"], g["version"]), a["id"], ", ".join(a.get("aliases") or []),
                         SEV_KO.get(a["severity"], a["severity"]), a.get("cvss") or None, rng, ", ".join(a.get("fixed") or []),
                         a["summary"]])
            urls.append(a.get("url") or _advisory_url(a))
    cols, rows = _drop_empty(cols, rows, keep={"묶음ID", "발견ID", "패키지@버전", "취약점 ID", "심각도", "요약"})
    idc = [c.name for c in cols].index("취약점 ID")
    links = {(i, idc): (None, u) for i, u in enumerate(urls) if u}
    note = ("증적 — 취약점(권고) 단위 상세입니다. 취약점 ID를 누르면 공개 권고문(GitHub Advisory·NVD·OSV)이 열립니다. "
            "조치는 %s 시트의 패키지 단위로 기입합니다." % S_GROUP)
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "6. 오픈소스 구성요소 취약점 상세 (%d건)" % len(rows), note, len(cols))
    first, _ = _table(ws, cols, rows, empty="구성요소 취약점이 없습니다.", links=links)
    _print(ws, title_row=4)
    at = {}
    for i, row in enumerate(rows):
        at.setdefault(row[0], first + i)
    return at


def _sbom(ws, result):
    comps = sorted(result.get("sbom_components") or [], key=lambda c: (c["name"].lower(), c["version"]))
    cols = [Col("이름", 28), Col("버전", 12), Col("라이선스", 22), Col("위치", 40), Col("purl", 46)]
    rows = [[_path(c["name"], 28), c["version"], ", ".join(c.get("licenses") or []) or "-",
             "\n".join(_path(x, 40) for x in (c.get("locations") or [])[:2]) or "-",
             _path(c.get("purl") or "-", 46)] for c in comps]
    files = ", ".join(sorted(v.split("/")[-1] for v in (result.get("sbom_files") or {}).values())) or "미생성"
    note = "소프트웨어 구성요소 명세(SBOM) — 구성요소 %d개. 원본 파일: %s (CycloneDX·SPDX)." % (len(comps), files)
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "7. 소프트웨어 구성요소 명세서(SBOM)", note, len(cols))
    _table(ws, cols, rows, empty="SBOM 구성요소 정보가 없습니다(SCA·SBOM 영역 미실행 또는 구성요소 없음).")
    _print(ws, title_row=4)


def _md_inline(s):
    s = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r"\1 (\2)", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)
    return re.sub(r"`([^`]+)`", r"\1", s)


def _guides(ws, result, code, groups):
    _widths(ws, [2, 96])
    used, count = [], {}
    for f in code:
        if f.get("guide"):
            count[f["guide"]] = count.get(f["guide"], 0) + 1
            if f["guide"] not in used:
                used.append(f["guide"])
    for g in groups:
        if g.get("guide"):
            count[g["guide"]] = count.get(g["guide"], 0) + 1
            if g["guide"] not in used:
                used.append(g["guide"])
    note = ("이번 회차의 발견에 쓰인 조치가이드 %d종입니다. 같은 유형은 같은 가이드를 참조하므로 가이드마다 한 번씩 싣습니다. "
            "%s·%s 시트의 '가이드' 링크가 이곳을 가리킵니다." % (len(used), S_FIND, S_GROUP))
    _sheet_title(ws, "8. 조치가이드", note, 2)
    W = 96
    anchors, r = {}, 4
    for gid in used:
        txt = guide_text(gid)
        if not txt:
            continue
        lines = txt.splitlines()
        title = lines[0].lstrip("# ").strip() if lines else gid
        anchors[gid] = r
        _put(ws, r, 1, 2, title, _font(11, True, "FFFFFF"), NAVY, MID, border=None)
        _fit(ws, r, [(title, W, 11)], 26)
        r += 1
        meta = "가이드 ID %s · 이번 회차 적용 %d건" % (gid, count.get(gid, 0))
        _put(ws, r, 2, 2, meta, _font(9, color=MUTED), border=None, align=MID)
        ws.row_dimensions[r].height = 18
        i, in_code = 1, False
        while i < len(lines):
            ln = lines[i]
            i += 1
            if ln.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                r += 1
                c = _put(ws, r, 2, 2, ln if ln.strip() else " ", _font(9, color="2B3A55", name=MONO), CODE_FILL, TOP, border=None)
                c.alignment = Alignment(wrap_text=True, vertical="top", indent=1)
                ws.row_dimensions[r].height = _h(_lines(ln, W - 2, 9), 9, 3)
                continue
            if not ln.strip() or re.match(r"^\|[\s:|-]+\|?$", ln):
                continue
            r += 1
            if ln.startswith("#"):
                text = _md_inline(ln.lstrip("#").strip())
                _put(ws, r, 2, 2, text, _font(10.5, True, NAVY), border=Border(bottom=_SIDE), align=Alignment(vertical="bottom"))
                ws.row_dimensions[r].height = 24
                continue
            if ln.startswith("|"):
                cells = [_md_inline(x.strip()) for x in ln.strip().strip("|").split("|")]
                text = "  │  ".join(cells)
                head = not re.match(r"^\|", lines[i - 2]) if i >= 2 else True
                _put(ws, r, 2, 2, text, _font(9.5, head), PALE if head else None, TOP, border=Border(bottom=_SIDE))
                ws.row_dimensions[r].height = _h(_lines(text, W, 9.5), 9.5)
                continue
            m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", ln)
            if m:
                mark = "•" if m.group(2) in "-*" else m.group(2)
                text = "%s %s" % (mark, _md_inline(m.group(3)))
                c = _put(ws, r, 2, 2, text, border=None)
                c.alignment = Alignment(wrap_text=True, vertical="top", indent=1 + len(m.group(1)) // 2)
            else:
                text = _md_inline(ln)
                _put(ws, r, 2, 2, text, border=None)
            ws.row_dimensions[r].height = _h(_lines(text, W - 2))
        r += 3
    if not used:
        _put(ws, 4, 1, 2, "이번 회차에는 조치가이드가 연결된 발견이 없습니다.", _font(10, color=MUTED), border=None)
    _print(ws, landscape=False)
    return anchors


def _policy(ws, result):
    _widths(ws, [16, 80])
    _sheet_title(ws, "9. 조치 우선순위와 위험 수용 기준", "하네스가 제공하는 고정 권고 기준입니다(회차별 AI 의견이 아닙니다). "
                 "%s·%s 시트를 기입할 때 이 기준을 따르십시오." % (S_LEDGER, S_BULK), 2)
    W = 80

    def para(r, text, bold=False, color=INK, size=10):
        _put(ws, r, 1, 2, text, _font(size, bold, color), border=None)
        _fit(ws, r, [(text, W + 16, size)])

    r = 4
    _section(ws, r, 1, 2, "원칙")
    for line in policy.PRINCIPLE:
        r += 1
        para(r, "· " + line)
    r += 2
    _section(ws, r, 1, 2, "심각도별 처리 기준")
    r += 1
    _head(ws, r, 1, "심각도")
    _head(ws, r, 2, "처리 기준")
    ws.row_dimensions[r].height = 22
    level_color = {"긴급·높음": SEV_COLOR["critical"], "중간": SEV_COLOR["medium"], "낮음": SEV_COLOR["low"], "정보": SEV_COLOR["info"]}
    for lv, how in policy.LEVELS:
        r += 1
        c = _put(ws, r, 1, 1, lv, align=CENTER)
        c.fill = _fill(level_color.get(lv, NAVY))
        c.font = _font(10, True, "FFFFFF")
        _put(ws, r, 2, 2, how, align=MID)
        _fit(ws, r, [(how, W, 10)], 24)
    r += 2
    _section(ws, r, 1, 2, "주의 — 심각도 재배치")
    for line in policy.CAUTION:
        r += 1
        para(r, line)
    r += 2
    _section(ws, r, 1, 2, "이번 회차 기준")
    for line in policy.summary_lines(result):
        r += 1
        para(r, "· " + line)
    _print(ws, landscape=False)


def _ledger(ws, result, code, groups, find_rows, group_rows):
    cols = [Col("발견ID", 13), Col("심각도", 7, badge=True), Col("일괄 그룹", 13, center=True), Col("영역", 11, center=True),
            Col("위치", 24), Col("제목", 30),
            Col("조치구분", 10, "input", center=True), Col("조치방식", 12, "input", center=True), Col("조치내역", 34, "input"),
            Col("담당자", 9, "input", center=True), Col("조치일", 11, "input", center=True, date=True), Col("예외사유", 26, "input"),
            Col("승인자", 9, "input", center=True), Col("승인일", 11, "input", center=True, date=True),
            Col("만료일", 11, "input", center=True, date=True),
            Col("상태\n(이행점검)", 10, "verify", center=True), Col("이행점검 결과", 22, "verify")]
    entries = []
    for i, f in enumerate(code):
        entries.append((SEV_RANK.get(f["severity"], 9), 0, i, [
            f["id"], SEV_KO.get(f["severity"]), _gkey(f), DOMAIN_SHORT.get(f["domain"], f["domain"]),
            _path("%s:%s" % (f["file"], f["line"] or "-"), 24), f["title"]] + [None] * 9 + [f["status"], None],
            (S_FIND, find_rows.get(f["id"]))))
    for i, g in enumerate(groups):
        entries.append((SEV_RANK.get(g["severity"], 9), 1, i, [
            g["id"], SEV_KO.get(g["severity"]), SCA_KEY, DOMAIN_SHORT["sca"], _path(g["file"], 24),
            "취약한 구성요소 %s@%s — 취약점 %d건, 참고 업그레이드 기준 %s" % (g["package"], g["version"], g["count"], g["min_safe"] or "-")]
            + [None] * 9 + [g.get("status") or "신규", None], (S_GROUP, group_rows.get(g["id"]))))
    entries.sort(key=lambda e: e[:3])
    rows = [e[3] for e in entries]
    links = {(i, 0): (e[4][0], "A%d" % e[4][1]) for i, e in enumerate(entries) if e[4][1]}
    top = 6
    note = ("노란 칸만 기입합니다. 조치구분·조치방식은 목록에서 고르고 날짜는 YYYY-MM-DD 로 적습니다. "
            "조치구분이 '조치완료'면 조치내역·조치일을, '예외요청'이면 예외사유·승인자·승인일·만료일을 모두 적어야 하며 빠진 칸은 분홍색으로 표시됩니다. "
            "같은 유형을 한 번에 처리하려면 '일괄 그룹'으로 필터하거나 %s 시트를 쓰십시오. 회색 칸은 이행점검(재진단) 때 도구가 채웁니다. "
            "처리 순서와 수용 기준은 %s 시트를 따르십시오. 발견ID를 누르면 상세로 이동합니다." % (S_BULK, S_POLICY))
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "10. 조치관리대장 (%d행)" % len(rows), note, len(cols))
    first, last = _table(ws, cols, rows, top=top, links=links, empty="조치할 발견이 없습니다.")
    L = lambda n: _col_letter(cols, n)
    if rows:
        rng = lambda n: "%s%d:%s%d" % (L(n), first, L(n), last)
        kind = "$%s%d" % (L("조치구분"), first)
        prog = ('="진행 현황 — 대장 %d행 · 조치완료 "&COUNTIF(%s,"조치완료")&" · 예외요청 "&COUNTIF(%s,"예외요청")'
                '&" · 미조치 "&COUNTIF(%s,"미조치")&" · 미기입 "&(%d-COUNTA(%s))'
                % (len(rows), rng("조치구분"), rng("조치구분"), rng("조치구분"), len(rows), rng("조치구분")))
        _put(ws, 4, 1, 8, prog, _font(10, True, NAVY), PALE, MID, border=None)
        ws.row_dimensions[4].height = 22
        dv1 = DataValidation(type="list", formula1='"조치완료,예외요청,미조치"', allow_blank=True,
                             error="목록에서 고르십시오: 조치완료 · 예외요청 · 미조치", errorTitle="조치구분", showErrorMessage=True)
        dv2 = DataValidation(type="list", formula1='"직접 수정,AI 제안 적용,설정 변경,기타"', allow_blank=True,
                             error="목록에서 고르십시오.", errorTitle="조치방식", showErrorMessage=True)
        dv3 = DataValidation(type="date", operator="between", formula1="DATE(2000,1,1)", formula2="DATE(2100,12,31)",
                             allow_blank=True, error="날짜(YYYY-MM-DD)로 적으십시오.", errorTitle="날짜", showErrorMessage=True)
        for dv in (dv1, dv2, dv3):
            ws.add_data_validation(dv)
        dv1.add(rng("조치구분"))
        dv2.add(rng("조치방식"))
        for n in ("조치일", "승인일", "만료일"):
            dv3.add(rng(n))
        warn = _fill(WARN_FILL)
        for n in ("예외사유", "승인자", "승인일", "만료일"):
            ws.conditional_formatting.add(rng(n), FormulaRule(
                formula=['AND(%s="예외요청",%s%d="")' % (kind, L(n), first)], fill=warn))
        for n in ("조치내역", "조치일"):
            ws.conditional_formatting.add(rng(n), FormulaRule(
                formula=['AND(%s="조치완료",%s%d="")' % (kind, L(n), first)], fill=warn))
        ws.conditional_formatting.add(rng("만료일"), FormulaRule(
            formula=['AND(%s%d<>"",%s%d<TODAY())' % (L("만료일"), first, L("만료일"), first)],
            font=Font(name=FONT, bold=True, color=WARN_INK)))
    _print(ws, paper="A3", title_row=top)
    return len(rows), L("조치구분"), first, last


def _bulk(ws, code, groups):
    cols = [Col("그룹", 13, center=True), Col("유형", 32), Col("대장 행", 8, center=True), Col("최고\n심각도", 9, badge=True),
            Col("일괄 방침", 12, "input", center=True), Col("사유", 36, "input"), Col("승인자", 9, "input", center=True),
            Col("승인일", 11, "input", center=True, date=True), Col("만료일", 11, "input", center=True, date=True)]
    agg = {}
    for f in code:
        a = agg.setdefault(_gkey(f), {"label": _item(f), "n": 0, "sev": f["severity"]})
        a["n"] += 1
        if SEV_RANK[f["severity"]] < SEV_RANK[a["sev"]]:
            a["sev"] = f["severity"]
    for g in groups:
        a = agg.setdefault(SCA_KEY, {"label": "(행안부 외) 취약한 오픈소스 구성요소 — 패키지별 행", "n": 0, "sev": g["severity"]})
        a["n"] += 1
        if SEV_RANK[g["severity"]] < SEV_RANK[a["sev"]]:
            a["sev"] = g["severity"]
    items = sorted(agg.items(), key=lambda kv: (SEV_RANK[kv[1]["sev"]], -kv[1]["n"], kv[0]))
    rows = [[k, a["label"], a["n"], SEV_KO[a["sev"]]] + [None] * 5 for k, a in items]
    note = ("같은 유형을 한 번에 판단할 때 씁니다. 여기 적은 방침은 그 그룹에 속한 %s 행의 처리 근거가 됩니다. "
            "건별로 다르게 처리할 행은 대장에 따로 적으십시오. '일괄 수용'이면 사유·승인자·승인일·만료일을 모두 적어야 하며 빠진 칸은 분홍색으로 표시됩니다. "
            "긴급·높음은 건별 처리가 원칙입니다(%s)." % (S_LEDGER, S_POLICY))
    _widths(ws, [c.width for c in cols])
    _sheet_title(ws, "11. 유형별 일괄조치 (%d개 그룹)" % len(rows), note, len(cols))
    first, last = _table(ws, cols, rows, empty="일괄 처리할 그룹이 없습니다.")
    if rows:
        L = lambda n: _col_letter(cols, n)
        rng = lambda n: "%s%d:%s%d" % (L(n), first, L(n), last)
        dv = DataValidation(type="list", formula1='"일괄 조치,일괄 수용,건별 처리"', allow_blank=True,
                            error="목록에서 고르십시오: 일괄 조치 · 일괄 수용 · 건별 처리", errorTitle="일괄 방침", showErrorMessage=True)
        dvd = DataValidation(type="date", operator="between", formula1="DATE(2000,1,1)", formula2="DATE(2100,12,31)",
                             allow_blank=True, error="날짜(YYYY-MM-DD)로 적으십시오.", errorTitle="날짜", showErrorMessage=True)
        ws.add_data_validation(dv)
        ws.add_data_validation(dvd)
        dv.add(rng("일괄 방침"))
        dvd.add(rng("승인일"))
        dvd.add(rng("만료일"))
        kind = "$%s%d" % (L("일괄 방침"), first)
        for n in ("사유", "승인자", "승인일", "만료일"):
            ws.conditional_formatting.add(rng(n), FormulaRule(
                formula=['AND(%s="일괄 수용",%s%d="")' % (kind, L(n), first)], fill=_fill(WARN_FILL)))
        ws.conditional_formatting.add(rng("만료일"), FormulaRule(
            formula=['AND(%s%d<>"",%s%d<TODAY())' % (L("만료일"), first, L("만료일"), first)],
            font=Font(name=FONT, bold=True, color=WARN_INK)))
    _print(ws, title_row=4)


def _repro(ws, result, tools):
    _widths(ws, [24, 72])
    git = result["git"]
    _sheet_title(ws, "부록. 재현 정보", "같은 커밋·같은 도구 잠금(tools.lock)·같은 설정으로 다시 실행하면 같은 결과를 재현할 수 있습니다. "
                 "도구 버전·규칙 해시·설정 해시·산출물 SHA-256 은 같은 폴더 run-manifest.json 에 기록되어 있습니다.", 2)
    tl = "\n".join("%s %s (%s)" % (t["name"], _ver(t) if t.get("available") else "-",
                                   "고정 버전" if t.get("pinned") else ("미설치" if not t.get("available") else t.get("source") or "-"))
                   for t in tools) or "run-manifest.json 참조"
    info = [("프로젝트", result["project"]), ("실행 ID", result["run_id"]),
            ("진단 시작", _dt(result["started"], True)), ("진단 종료", _dt(result["finished"], True)),
            ("커밋", git.get("commit") or "(git 아님)"), ("브랜치", git.get("branch") or "-"),
            ("작업 트리 변경", "있음 (커밋되지 않은 변경 포함)" if git.get("dirty") else "없음"),
            ("medsec-scan 버전", result["medsec_version"]), ("도구", tl),
            ("진단 대상", "\n".join("%s (%s) ← %s" % (t["name"], ",".join(t["profiles"]) or "프로필 없음",
                                                    {"auto": "자동 탐지", "input": "사용자 입력", "config": "설정 파일"}.get(t["source"], t["source"]))
                                for t in result["targets"])),
            ("영역별 실행", "\n".join("%s: %s" % (RUN_KO.get(k, k), v) for k, v in result["domains"].items())),
            ("구성요소 취약점 출처", result["sca_source"]),
            ("오프라인 취약점 DB", ("%s\n%s" % ((result.get("osv_db") or {}).get("dir") or "", "\n".join(_osv_db_lines(result, True))))
                                if result.get("osv_db") else "사용 안 함(온라인 조회)"),
            ("미실행 사유", "\n".join("%s: %s" % (RUN_KO.get(k, k), ", ".join(v)) for k, v in result["skipped"].items()) or "-"),
            ("경고", "\n".join(result["warnings"]) or "-"),
            ("산출물 무결성", "run-manifest.json — 산출물별 SHA-256, 규칙 해시, 설정 해시")]
    r = 3
    for k, v in info:
        r += 1
        _put(ws, r, 1, 1, k, _font(10, True, NAVY), PALE, MID)
        _put(ws, r, 2, 2, v, align=MID)
        _fit(ws, r, [(v, 72, 10)], 22)
    _print(ws, landscape=False)


# ───────────────────────────── 진입점 ─────────────────────────────

def write(ctx, result: dict, path: str) -> str:
    wb = Workbook()
    base = Font(name=FONT, size=10)
    wb._fonts = IndexedList([base])          # 기본 글꼴(열 너비 단위의 기준)을 맑은 고딕 10pt 로
    wb._named_styles["Normal"].font = base
    wb.calculation.fullCalcOnLoad = True
    wb.properties.title = "%s — %s" % (DOC_TITLE, result["project"])
    wb.properties.subject = "진단결과 · 조치관리대장 (회차 %s)" % result["run_id"]
    wb.properties.creator = "medsec-scan %s" % result["medsec_version"]

    first = wb.active
    first.title = ORDER[0]
    ws = {ORDER[0]: first}
    for name in ORDER[1:]:
        ws[name] = wb.create_sheet(name)
    for name, sheet in ws.items():
        sheet.sheet_properties.tabColor = (NAVY if name in (S_COVER, S_DASH) else
                                           TAB_ACTION if name in (S_POLICY, S_LEDGER, S_BULK) else
                                           TAB_APPX if name == S_REPRO else TAB_RESULT)
    ws[S_DATA].sheet_state = "hidden"

    code, groups = _prepare(result)
    tools = _tools(ctx)
    guide_rows = _guides(ws[S_GUIDE], result, code, groups)
    find_rows = _findings(ws[S_FIND], code, guide_rows)
    adv_rows = _advisories(ws[S_ADV], groups)
    group_rows = _groups(ws[S_GROUP], groups, guide_rows, adv_rows)
    ledger_info = _ledger(ws[S_LEDGER], result, code, groups, find_rows, group_rows)
    _cover(ws[S_COVER], result, tools)
    _dashboard(ws[S_DASH], ws[S_DATA], result, code, groups, ledger_info)
    _overview(ws[S_OVER], result, tools)
    _mois(ws[S_MOIS], result)
    _mfds(ws[S_MFDS], result)
    _sbom(ws[S_SBOM], result)
    _policy(ws[S_POLICY], result)
    _bulk(ws[S_BULK], code, groups)
    _repro(ws[S_REPRO], result, tools)

    for name, sheet in ws.items():
        if name != S_DATA:
            _header_footer(sheet, result)
            _protect(sheet)
    wb.active = 0
    wb.save(path)
    return path
