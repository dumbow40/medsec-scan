"""medsec-scan 진단 엔진 진입점.

`bin/medsec-scan` 런처가 `python3 -I` 로 이 파일을 실행한다.
-I(격리 모드)로 실행하므로 사용자 환경의 PYTHONPATH·사용자 site-packages 는 읽지 않고,
동봉 라이브러리(_vendor)와 엔진 패키지만 경로에 넣는다.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "_vendor"))
sys.path.insert(0, HERE)

if sys.version_info < (3, 9):
    sys.stderr.write("[medsec-scan] Python 3.9 이상이 필요합니다. 현재: %s\n" % sys.version.split()[0])
    sys.exit(2)

from medsec.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
