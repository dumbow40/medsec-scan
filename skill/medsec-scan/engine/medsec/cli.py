"""명령행 인터페이스.

  medsec-scan detect   [--target 폴더] [--stack ...] [--json]   언어·프레임워크 탐지 결과(확인 질문용)
  medsec-scan profiles [--json]                                 지원 언어·프레임워크 목록
  medsec-scan run      [--target 폴더] [--stack ...] [--domains sast,secrets,sca,iac] [--output 폴더]
  medsec-scan validate [--json]                                 규칙 시험 실행(도구 유효성 확인)
  medsec-scan doctor                                            도구 설치·고정 상태 점검
  medsec-scan osv-db   update|status --dir 폴더 [--ecosystems npm,PyPI]   오프라인 취약점 DB 받기·상태(설계서 §5.5)
  medsec-scan verify  --ledger 조치관리대장.xlsx               (P2) 이행점검

진단 결과와 관계없이 run 은 종료코드 0 을 돌려준다(빌드 차단 없음, 설계서 §9).
"""
import argparse
import json
import os
import sys

from . import __version__


def _root(args) -> str:
    return os.path.abspath(args.root or os.getcwd())


def cmd_profiles(args) -> int:
    from .profiles import Registry
    lst = Registry().listing()
    if args.json:
        print(json.dumps(lst, ensure_ascii=False, indent=2))
        return 0
    print("■ 지원 언어")
    for l in lst["languages"]:
        print("  %-11s %-12s 별칭: %s%s" % (l["id"], l["name"], ", ".join(l["aliases"]),
                                           "  (진단 신뢰도 낮음)" if l["confidence"] == "low" else ""))
    print("■ 지원 프레임워크·기능")
    for f in lst["frameworks"]:
        print("  %-13s %-28s 별칭: %s" % (f["id"], f["name"], ", ".join(f["aliases"])))
    print("\n입력 예) --stack backend=java,spring --stack web=vue   |   --stack typescript,nestjs,prisma")
    return 0


def cmd_detect(args) -> int:
    from . import config as config_mod
    from .profiles import Registry
    from .runner import plan
    root = _root(args)
    cfg = config_mod.load(root, args.config)
    reg = Registry()
    targets, warnings = plan(root, cfg, args.stack or [], args.target, reg)
    ai = any("ai" in t["profiles"] for t in targets)
    if args.json:
        print(json.dumps({"root": root, "targets": targets, "warnings": warnings, "ai_detected": ai},
                         ensure_ascii=False, indent=2))
        return 0
    print("■ 프로젝트: %s" % root)
    for t in targets:
        names = [(reg.languages.get(p) or reg.frameworks.get(p) or {}).get("name", p) for p in t["profiles"]]
        print("  - 대상 '%s' (%s): %s  [%s]" % (t["name"], t["path"], ", ".join(names) or "감지된 언어 없음",
                                              {"auto": "자동 탐지", "input": "입력", "config": "설정"}.get(t["source"], t["source"])))
        for ev in t.get("evidence") or []:
            print("      · %s" % ev)
        if t.get("unknown"):
            print("      ! 프로필 없음(제한적 진단): %s" % ", ".join(t["unknown"]))
    print("  AI 기능 감지: %s" % ("예 → AI 보안 규칙(식약처 제12조) 적용" if ai else "아니오"))
    for w in warnings:
        print("  ! %s" % w)
    return 0


def cmd_run(args) -> int:
    from .runner import run
    root = _root(args)
    res = run(root, args.config, args.stack or [], args.target, args.domains, args.output,
              args.format.split(",") if args.format else None)
    s = res["summary"]
    if args.json:
        print(json.dumps({k: res[k] for k in ("run_id", "run_dir", "outputs", "summary", "targets", "domains",
                                               "skipped", "warnings", "errors", "sca_source", "ai_on")},
                         ensure_ascii=False, indent=2))
        return 0
    print("■ medsec-scan %s 진단 완료 — %s" % (__version__, res["run_id"]))
    print("  대상: %s" % "; ".join("%s(%s)" % (t["name"], ",".join(t["profiles"]) or "-") for t in res["targets"]))
    print("  영역: %s" % " · ".join("%s=%s" % kv for kv in res["domains"].items()))
    print("  발견: 총 %d건 (긴급 %d · 높음 %d · 중간 %d · 낮음 %d · 정보 %d)" % (
        s["total"], *(s["by_severity"][k] for k in ("critical", "high", "medium", "low", "info"))))
    print("  행안부 69개 판정: %s" % " · ".join("%s %d" % kv for kv in s["mois_status"].items()))
    print("  구성요소 취약점 출처: %s" % res["sca_source"])
    for w in res["warnings"]:
        print("  ! %s" % w)
    for k, v in res["skipped"].items():
        print("  ! 미실행(%s): %s" % (k, ", ".join(v)))
    for e in res["errors"][:10]:
        print("  ✗ %s" % e)
    print("  보고서:")
    for name, p in res["outputs"].items():
        print("    - %s" % p)
    return 0


def cmd_doctor(args) -> int:
    from .tools import Tools
    t = Tools()
    print("■ medsec-scan %s / Python %s / 플랫폼 %s" % (__version__, sys.version.split()[0], t.platform))
    print("  도구 설치 경로: %s" % t.dir)
    ok = True
    for n in ("opengrep", "gitleaks", "syft", "osv-scanner", "hadolint", "checkov", "bandit"):
        i = t.info(n)
        req = n in ("opengrep", "gitleaks", "syft", "osv-scanner", "hadolint")
        state = ("고정 버전 ✓" if i["pinned"] else "버전 미고정") if i["available"] else ("없음 ✗" if req else "없음(선택)")
        if req and not i["pinned"]:
            ok = False
        print("  %-12s %-14s %s %s" % (n, state, i.get("version") or "", ("← " + i["source"]) if i["available"] else ""))
    if not ok:
        print("\n  → 필수 도구를 고정 버전으로 설치하려면: bash .claude/skills/medsec-scan/bin/install-tools.sh")
    if not t.info("checkov")["available"]:
        if sys.version_info < (3, 10):
            print("\n  · Checkov(선택)는 Python 3.10 이상이 필요합니다(현재 %s). 3.10 이상을 설치한 뒤:"
                  % sys.version.split()[0])
            print("    MEDSEC_PYTHON=<python3.10 이상 경로> bash .claude/skills/medsec-scan/bin/install-tools.sh --with-checkov --only checkov")
        else:
            print("\n  · Checkov(선택) 설치: bash .claude/skills/medsec-scan/bin/install-tools.sh --with-checkov --only checkov")
        print("    (없어도 Dockerfile·compose 는 내장 점검과 Hadolint 로 진단됩니다)")
    return 0


def cmd_validate(args) -> int:
    from .validate import run_validate
    return run_validate(args)


def cmd_osv_db(args) -> int:
    """오프라인 취약점 DB 받기·상태(설계서 §5.5). 주기 실행은 cron·작업 스케줄러·CI 일정 실행으로 한다."""
    from . import osvdb
    db = os.path.abspath(args.dir)
    if args.action == "status":
        print("■ 오프라인 취약점 DB 상태")
        return osvdb.status(db)
    if args.ecosystems:
        ecos = [e.strip() for e in args.ecosystems.split(",") if e.strip()]
    else:
        root = os.path.abspath(args.root or os.getcwd())
        ecos = osvdb.ecosystems_in(root)
        if not ecos:
            print("잠금 파일에서 생태계를 찾지 못했습니다(%s). --ecosystems npm,PyPI 처럼 지정하십시오. 지원: %s"
                  % (root, ", ".join(osvdb.KNOWN)))
            return 2
        print("  잠금 파일 기준 생태계: %s" % ", ".join(ecos))
    print("■ 오프라인 취약점 DB 받기 → %s (출처 %s)" % (db, osvdb.base_url()))
    rc = osvdb.update(db, ecos)
    print("\n  진단 때 사용: MEDSEC_OSV_DB=%s 또는 medsec.yml 의 sca.osv_db" % db)
    return rc


def cmd_verify(args) -> int:
    print("이행점검(verify)은 2단계(P2)에서 제공합니다. 지금은 'run' 으로 재진단한 뒤 이전 조치관리대장과 비교하세요.")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="medsec-scan", description="디지털 의료기기 소스코드 보안 진단 하네스")
    p.add_argument("--version", action="version", version="medsec-scan " + __version__)
    sub = p.add_subparsers(dest="cmd")

    def common(sp, stack=True):
        sp.add_argument("--root", help="프로젝트 루트(기본: 현재 폴더)")
        sp.add_argument("--config", help="설정 파일 경로(기본: <루트>/medsec.yml)")
        if stack:
            sp.add_argument("--target", action="append", help="진단할 폴더(여러 번 지정 가능)")
            sp.add_argument("--stack", action="append",
                            help="언어·프레임워크 입력. 형식 '[폴더=]프로필,프로필' 예) backend=java,spring (여러 번 지정 가능)")
        sp.add_argument("--json", action="store_true", help="JSON 으로 출력")

    sp = sub.add_parser("profiles", help="지원 언어·프레임워크 목록")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_profiles)
    sp = sub.add_parser("detect", help="언어·프레임워크 탐지(확인 질문용)")
    common(sp)
    sp.set_defaults(fn=cmd_detect)
    sp = sub.add_parser("run", help="진단 실행")
    common(sp)
    sp.add_argument("--domains", help="실행할 영역만 지정: sast,secrets,sca,iac")
    sp.add_argument("--output", help="결과 폴더(기본: <루트>/.medsec)")
    sp.add_argument("--format", help="보고서 형식: sarif,json,xlsx,html (기본: 설정 파일)")
    sp.set_defaults(fn=cmd_run)
    sp = sub.add_parser("validate", help="규칙 시험(도구 유효성 확인)")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--output", help="결과 저장 폴더(기본: 현재 폴더의 .medsec/validate)")
    sp.set_defaults(fn=cmd_validate)
    sp = sub.add_parser("doctor", help="도구 설치 상태 점검")
    sp.set_defaults(fn=cmd_doctor)
    sp = sub.add_parser("osv-db", help="오프라인 취약점 DB(OSV) 받기·상태 확인")
    sp.add_argument("action", choices=["update", "status"], help="update: 받기·갱신 / status: 기준 시각 확인")
    sp.add_argument("--dir", required=True, help="DB 폴더(진단 때 MEDSEC_OSV_DB 또는 설정 sca.osv_db 로 지정)")
    sp.add_argument("--ecosystems", help="받을 생태계(쉼표 구분, 대소문자 정확히). 예) npm,PyPI — 생략하면 --root 의 잠금 파일로 판단")
    sp.add_argument("--root", help="생태계를 판단할 프로젝트 루트(기본: 현재 폴더)")
    sp.set_defaults(fn=cmd_osv_db)
    sp = sub.add_parser("verify", help="(P2) 이행점검")
    sp.add_argument("--ledger")
    sp.set_defaults(fn=cmd_verify)
    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 0
    return args.fn(args)
