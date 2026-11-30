"""SARIF 2.1.0 출력 — GitHub 코드 스캐닝 등 다른 도구가 읽을 수 있는 형식."""
from ..util import write_json

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def write(ctx, result: dict, path: str) -> str:
    rules, idx = [], {}
    results = []
    for f in result["findings"]:
        rid = f["rule_id"]
        if rid not in idx:
            idx[rid] = len(rules)
            rules.append({
                "id": rid, "name": rid, "shortDescription": {"text": f["title"]},
                "helpUri": None,
                "properties": {"tags": [t for t in [f.get("mois"), f.get("ext")] + list(f.get("cwe") or []) if t],
                               "medsec": {"mois": f.get("mois"), "mois_name": f.get("mois_name"), "ext": f.get("ext"),
                                          "owasp2025": f.get("owasp2025"), "mfds": f.get("mfds")}},
            })
            if rules[-1]["helpUri"] is None:
                rules[-1].pop("helpUri")
        loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}
        if f["line"]:
            loc["physicalLocation"]["region"] = {"startLine": f["line"], "endLine": max(f["end_line"], f["line"])}
        results.append({
            "ruleId": rid, "ruleIndex": idx[rid], "level": LEVEL.get(f["severity"], "warning"),
            "message": {"text": "[%s] %s" % (f["id"], f["message"] or f["title"])},
            "locations": [loc],
            "partialFingerprints": {"medsecFingerprint/v1": f["fingerprint"]},
            "properties": {"medsec_id": f["id"], "severity": f["severity"], "domain": f["domain"], "tool": f["tool"],
                           "detection": f["detection"], "confidence": f["confidence"], "mfds": f["mfds"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "medsec-scan", "version": result["medsec_version"],
                                "informationUri": "https://github.com/dumbow40/medsec-scan", "rules": rules}},
            "automationDetails": {"id": "medsec-scan/%s" % result["run_id"]},
            "versionControlProvenance": ([{"repositoryUri": "local", "revisionId": result["git"].get("commit"),
                                           "branch": result["git"].get("branch")}] if result["git"].get("commit") else []),
            "results": results,
        }],
    }
    write_json(path, sarif)
    return path
