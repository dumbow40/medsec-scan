"""조치 우선순위·위험 수용 기준 — HTML·Excel 보고서가 함께 쓰는 고정 권고 기준.

설계서 §14.1. 이 문구는 **하네스가 제공하는 권고 기준**이며 회차별 AI 의견이 아니다.
AI 보조 검토는 종전대로 `ai-review.md` 에만 둔다.
"""
import collections

from ..mapping import SEV_KO

PRINCIPLE = [
    "심각도는 '조치 여부'가 아니라 '순서'를 정하는 값입니다.",
    "처리 방법은 두 가지입니다. ① 조치한다 ② 위험을 수용하고 기록한다(사유·승인자·승인일·만료일). "
    "기록 없는 미조치는 인정되지 않습니다.",
    "근거: 식약처 고시 제2025-30호 제2조는 보안 활동의 수행과 문서화를 요구합니다. "
    "심각도별 조치 면제 규정은 없습니다.",
    "수용할 때는 반드시 만료일을 적습니다. 끝을 정하지 않은 수용은 방치가 됩니다.",
]

LEVELS = [
    ("긴급·높음", "전건 조치. 조치하지 못하면 건별로 예외 승인을 받고 만료일을 적습니다."),
    ("중간", "조치가 기본입니다. 구성요소 취약점은 개별 판단 대상이 아니라 패키지 업그레이드로 묶어서 처리합니다."),
    ("낮음", "유형 단위로 한 번 판단합니다(표본 확인 후 유형 전체를 조치 또는 수용). "
             "다만 서버·인증·저장 경로에 있는 건은 개별 확인합니다."),
    ("정보", "수용이 기본입니다. 수용했다는 기록만 남깁니다."),
]

CAUTION = [
    "심각도는 문맥을 모르는 기본값입니다. 다음 두 가지로 한 번 재배치한 뒤 순서를 정하십시오.",
    "① 노출면 — 인터넷에 공개된 경로인가, 내부 스크립트인가.",
    "② 데이터 민감도 — 환자정보·인증정보가 지나는 경로인가.",
    "예: '로그에 민감정보 기록'은 중간이지만 환자정보가 기록되면 실질은 개인정보 유출입니다. "
    "반대로 예시용 설정 파일(.env.example)의 값은 높음으로 나와도 실제 비밀값이 아닐 수 있습니다.",
]

BULK = (
    "같은 유형이 수십 건이면 조치관리대장의 '일괄 그룹' 열로 필터해 한 번에 기입하거나, "
    "'11.유형별 일괄조치' 시트에 그룹 단위로 한 번 적습니다(일괄 방침·사유·승인자·승인일·만료일). "
    "그룹 단위로 적은 내용은 그 그룹에 속한 대장 행의 처리 근거가 됩니다."
)


def _group_label(f: dict) -> str:
    """일괄 처리 그룹 — 행안부 항목 번호, 없으면 '행안부 외' 분류."""
    if f.get("mois_no"):
        return "%s %s" % (f["mois_no"], f.get("mois_name") or "")
    return "(행안부 외) %s" % (f.get("ext_name") or "기타")


def group_label(f: dict) -> str:
    """사람이 읽는 유형 이름."""
    return _group_label(f)


def group_key(f: dict) -> str:
    """일괄 기입용 짧은 묶음 키 — 긴 항목명을 대장에 반복하지 않는다."""
    if f.get("mois_no"):
        return str(f["mois_no"])
    return "외-%s" % (f.get("ext_name") or "기타")


def numbers(result: dict) -> dict:
    """회차별 수치 — '총 N건'과 실제 판단 대상 수가 다르다는 점을 보여준다."""
    findings = result.get("findings") or []
    groups = result.get("sca_groups") or []
    sev = collections.Counter(f["severity"] for f in findings)
    hi_groups = [g for g in groups if g["severity"] in ("critical", "high")]
    lo_groups = [g for g in groups if g["severity"] in ("medium", "low")]
    carried = sum(1 for g in hi_groups for a in g["advisories"] if a["severity"] in ("medium", "low"))
    types = collections.Counter(
        _group_label(f) for f in findings
        if f["domain"] != "sca" and f["severity"] in ("medium", "low", "info")
    )
    src_mid_low = [f for f in findings if f["domain"] != "sca" and f["severity"] in ("medium", "low")]
    return {
        "sev": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "groups_total": len(groups),
        "groups_high": len(hi_groups),
        "groups_low": len(lo_groups),
        "carried": carried,
        "decide_source": len(src_mid_low),
        "types": types.most_common(6),
        "types_total": len(types),
    }


def summary_lines(result: dict) -> list:
    """회차 수치를 문장으로. 보고서마다 같은 내용을 쓴다."""
    n = numbers(result)
    out = []
    if n["groups_total"]:
        out.append(
            "구성요소 취약점의 조치 단위는 취약점이 아니라 패키지입니다. 이번 회차의 조치 묶음 %d개 중 %d개가 "
            "긴급·높음이고, 그 패키지를 올리면 같은 패키지 안의 중간·낮음 취약점 %d건도 함께 해소됩니다. "
            "중간·낮음만 있는 묶음은 %d개입니다."
            % (n["groups_total"], n["groups_high"], n["carried"], n["groups_low"])
        )
    if n["decide_source"]:
        out.append(
            "중간·낮음 중 소스코드·설정 발견은 %d건이고 유형으로는 %d종입니다. 건별이 아니라 유형 단위로 판단하십시오."
            % (n["decide_source"], n["types_total"])
        )
    if n["types"]:
        out.append("중간 이하 주요 유형: " + " · ".join("%s %d건" % (t, c) for t, c in n["types"]))
    out.append(BULK)
    return out
