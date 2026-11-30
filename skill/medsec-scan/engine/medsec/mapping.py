"""행안부 69개·식약처 고시·OWASP 매핑과 판정표 계산."""
import os
from typing import Dict, List, Optional

import yaml

from .util import GUIDES_DIR, MAPPINGS_DIR

SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_KO = {"critical": "긴급", "high": "높음", "medium": "중간", "low": "낮음", "info": "정보"}
DOMAIN_KO = {"sast": "소스코드(SAST)", "ai": "AI 보안", "secrets": "시크릿", "sca": "오픈소스 구성요소(SCA)",
             "iac": "IaC·컨테이너"}


def _load(name: str) -> dict:
    with open(os.path.join(MAPPINGS_DIR, name), encoding="utf-8") as f:
        return yaml.safe_load(f)


class Mappings:
    def __init__(self):
        self.mois_doc = _load("mois_items.yaml")
        self.mfds_doc = _load("mfds_2025_30.yaml")
        self.ref = _load("reference.yaml")
        self.mois: Dict[str, dict] = {i["id"]: i for i in self.mois_doc["items"]}
        self.categories = self.mois_doc["categories"]
        self.ext: Dict[str, dict] = self.ref.get("extra_categories") or {}
        self.owasp = self.ref["owasp_top10_2025"]["items"]

    # ───── 발견 사항 보강 ─────
    def enrich(self, f: dict) -> dict:
        mid = f.get("mois")
        if mid and mid in self.mois:
            item = self.mois[mid]
            f["mois_name"] = item["name"]
            f["mois_no"] = item["num"]
            f["mois_category"] = self.categories[mid[5:7]]["name"]
            f["cwe"] = f.get("cwe") or list(item.get("cwe") or [])
            f["owasp2025"] = f.get("owasp2025") or list(item.get("owasp2025") or [])
            mfds = list(item.get("mfds") or [])
        elif f.get("ext") and f["ext"] in self.ext:
            e = self.ext[f["ext"]]
            f["mois_name"] = None
            f["ext_name"] = e["name"]
            f["cwe"] = f.get("cwe") or list(e.get("cwe") or [])
            f["owasp2025"] = f.get("owasp2025") or list(e.get("owasp2025") or [])
            mfds = list(e.get("mfds") or [])
        else:
            mfds = []
        for extra in f.get("mfds_extra") or []:
            if extra not in mfds:
                mfds.append(extra)
        if "제14조" not in mfds:
            mfds.append("제14조")  # 모든 발견 사항은 개발·검증 활동(보안코딩 표준)의 근거
        f["mfds"] = sorted(set(mfds), key=lambda s: int("".join(ch for ch in s if ch.isdigit()) or 0))
        guide_id = f.get("guide") or mid or f.get("ext")
        if guide_id and os.path.isfile(os.path.join(GUIDES_DIR, guide_id + ".md")):
            f["guide"] = guide_id
        else:
            f["guide"] = None
        return f

    # ───── 행안부 69개 판정표 ─────
    def mois_table(self, findings: List[dict], coverage: Dict[str, List[str]], languages: List[str],
                   na_by_lang: Dict[str, List[str]]) -> List[dict]:
        """각 항목 판정: 탐지 / 미탐지 / 해당 없음 / 수동 확인 필요 / 설계 점검표.

        coverage: 항목ID → 이번 실행에서 적용된 규칙ID 목록
        na_by_lang: 언어ID → 해당 없음 항목ID 목록 (대상에 있는 언어만)
        """
        by_item: Dict[str, List[dict]] = {}
        for f in findings:
            if f.get("mois"):
                by_item.setdefault(f["mois"], []).append(f)
        rows = []
        for item in self.mois_doc["items"]:
            iid = item["id"]
            cat = self.categories[iid[5:7]]
            row = {"id": iid, "no": item["num"], "phase": cat["phase"], "category": cat["name"],
                   "name": item["name"], "cwe": ", ".join(item.get("cwe") or []),
                   "rules": len(coverage.get(iid, [])), "findings": len(by_item.get(iid, [])),
                   "max_severity": None, "status": "", "note": ""}
            if cat["phase"] == "design":
                row["status"] = "설계 점검표"
                row["note"] = item.get("checklist", "")
                rows.append(row)
                continue
            fs = by_item.get(iid, [])
            if fs:
                row["status"] = "탐지"
                row["max_severity"] = max((f["severity"] for f in fs), key=lambda s: SEV_ORDER.get(s, 0))
            elif languages and all(iid in (na_by_lang.get(l) or []) for l in languages):
                row["status"] = "해당 없음"
                row["note"] = self._na_note(languages, na_by_lang)
            elif coverage.get(iid):
                row["status"] = "미탐지"
                row["note"] = "적용 규칙 %d개 실행, 발견 없음" % len(coverage[iid])
            else:
                row["status"] = "수동 확인 필요"
                row["note"] = "이 언어 구성에 자동 규칙 없음 — 코드 검토·설계 점검표로 확인"
            rows.append(row)
        return rows

    @staticmethod
    def _na_note(languages: List[str], na_by_lang: Dict[str, List[str]]) -> str:
        return "대상 언어(%s)에 해당하지 않음" % ", ".join(languages)

    # ───── 식약처 고시 조항별 근거표 ─────
    def mfds_table(self, findings: List[dict], domains_run: Dict[str, str], ai_on: bool) -> List[dict]:
        rows = []
        cov_ko = {"direct": "직접", "partial": "일부", "core": "핵심", "out": "범위 외"}
        for a in self.mfds_doc["articles"]:
            fs = [f for f in findings if a["art"] in (f.get("mfds") or [])]
            status = cov_ko.get(a["coverage"], a["coverage"])
            evidence = a.get("evidence", "")
            if a["art"] == "제12조" and not ai_on:
                status, evidence = "해당 없음", "AI 기능이 감지·입력되지 않음"
            if a["art"] == "제16조":
                evidence += " — " + ("SBOM 생성됨" if domains_run.get("sca_sbom") == "실행" else "SBOM 미생성(영역 꺼짐 또는 도구 없음)")
            rows.append({"no": a["art"], "title": a["title"], "summary": a["summary"], "coverage": status,
                         "evidence": evidence, "findings": len(fs),
                         "open_high": sum(1 for f in fs if SEV_ORDER.get(f["severity"], 0) >= 3)})
        return rows


def guide_text(guide_id: Optional[str]) -> str:
    if not guide_id:
        return ""
    p = os.path.join(GUIDES_DIR, guide_id + ".md")
    if not os.path.isfile(p):
        return ""
    with open(p, encoding="utf-8") as f:
        return f.read()
