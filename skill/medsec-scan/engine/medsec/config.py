"""설정(medsec.yml) 로드와 기본값. CLI 옵션이 설정 파일보다 우선한다."""
import copy
import os
from typing import Optional

import yaml

DEFAULTS = {
    "version": 1,
    "project": {"name": None},
    "domains": {"sast": True, "sca_sbom": True, "secrets": True, "iac": True, "ai_security": "auto",
                "quality_review": True},
    "targets": [],
    "exclude": [],
    "sca": {"osv_db": None, "osv_db_max_age_days": 7},  # 오프라인 취약점 DB(설계서 §5.5)
    "reports": {"formats": ["sarif", "json", "xlsx", "html"], "output_dir": ".medsec"},
    "ai": {"provider": "claude"},
    "gate": {"fail_on": "none"},
    "secrets_git_history": True,
}

DOMAIN_ALIASES = {"sast": "sast", "sca": "sca_sbom", "sbom": "sca_sbom", "sca_sbom": "sca_sbom",
                  "secrets": "secrets", "secret": "secrets", "iac": "iac", "container": "iac", "ai": "ai_security",
                  "ai_security": "ai_security"}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load(root: str, path: Optional[str] = None) -> dict:
    cfg_path = path or os.path.join(root, "medsec.yml")
    user = {}
    if os.path.isfile(cfg_path):
        with open(cfg_path, encoding="utf-8") as f:
            user = yaml.safe_load(f) or {}
    cfg = _merge(DEFAULTS, user)
    cfg["_config_path"] = cfg_path if os.path.isfile(cfg_path) else None
    if os.environ.get("CI") and "ai" not in user:
        cfg["ai"]["provider"] = "off"  # CI 기본: AI 보조 꺼짐 (설계서 §10)
    return cfg


def apply_domain_filter(cfg: dict, only: Optional[str]) -> None:
    """--domains sast,secrets 처럼 지정하면 나머지 영역을 끈다."""
    if not only:
        return
    want = {DOMAIN_ALIASES.get(d.strip().lower()) for d in only.split(",") if d.strip()}
    for k in ("sast", "sca_sbom", "secrets", "iac"):
        cfg["domains"][k] = k in want
    if "ai_security" not in want and cfg["domains"].get("ai_security") == "auto":
        # AI 규칙은 SAST 의 일부로 실행되므로 sast 를 고른 경우에만 auto 유지
        cfg["domains"]["ai_security"] = "auto" if "sast" in want else False
