# 제3자 구성요소 라이선스 고지

> medsec-scan 자체(엔진·규칙·조치가이드·문서)는 **Apache License 2.0**(`LICENSE`)을 따릅니다. 이 문서는 함께 배포되거나 설치 시 내려받는 **제3자 구성요소**의 고지입니다.

medsec-scan 배포본(zip)과 진단 이미지(`ghcr.io/dumbow40/medsec-scan`)에는 아래 오픈소스 구성요소가 포함되거나, 설치 스크립트가 아래 위치에서 내려받습니다. 각 구성요소는 원 저작자의 라이선스를 따릅니다. 라이선스 원문은 `licenses/` 폴더에 있습니다.

## 진단 도구 (`skill/medsec-scan/tools.lock` 에 버전·SHA-256 고정)

| 구성요소 | 버전 | 라이선스 | 출처 | 원문 | 포함 방식 |
|---|---|---|---|---|---|
| Opengrep | v2.1.0 | LGPL-2.1 | https://github.com/opengrep/opengrep | `licenses/opengrep-LICENSE.txt`, `licenses/opengrep-COPYRIGHT.txt` | 이미지에 실행 파일 포함 / 로컬은 설치 스크립트가 공식 릴리스에서 내려받음 |
| Gitleaks | v8.30.1 | MIT | https://github.com/gitleaks/gitleaks | `licenses/gitleaks-LICENSE.txt` | 위와 같음 |
| Syft | v1.57.2 | Apache-2.0 | https://github.com/anchore/syft | `licenses/syft-LICENSE.txt` | 위와 같음 |
| OSV-Scanner | v2.7.1 | Apache-2.0 | https://github.com/google/osv-scanner | `licenses/osv-scanner-LICENSE.txt` | 위와 같음 |
| Hadolint | v2.15.1 | GPL-3.0 | https://github.com/hadolint/hadolint | `licenses/hadolint-LICENSE.txt` | 위와 같음 (별도 프로그램으로 실행, 링크하지 않음) |
| Checkov | 3.4.11 | Apache-2.0 | https://github.com/bridgecrewio/checkov | `licenses/checkov-LICENSE.txt` | 이미지에 PyPI 패키지로 설치 / 로컬은 선택 설치 |

- 모든 도구는 수정하지 않은 공식 릴리스 바이너리·패키지를 그대로 사용합니다. 소스코드는 위 출처에서 받을 수 있습니다.
- Opengrep(LGPL-2.1)·Hadolint(GPL-3.0)는 medsec-scan 엔진이 별도 프로세스로 실행하며, 엔진 코드와 링크하지 않습니다.
- Checkov 는 실행에 필요한 Python 의존성(각 패키지 라이선스 적용)을 함께 설치합니다. 이미지 안의 `pip list` 로 전체 목록을 확인할 수 있습니다.

## 엔진에 동봉한 Python 라이브러리 (`skill/medsec-scan/engine/_vendor/`)

| 구성요소 | 버전 | 라이선스 | 원문 |
|---|---|---|---|
| PyYAML | 6.0.2 (순수 Python 구현) | MIT | `engine/_vendor/LICENSES/PyYAML-LICENSE` |
| openpyxl | 3.1.5 | MIT | `engine/_vendor/LICENSES/openpyxl-LICENSE` |
| et-xmlfile | 2.0.0 | MIT | `engine/_vendor/LICENSES/et_xmlfile-LICENSE` |

## 진단 규칙
- `skill/medsec-scan/rules/` 의 규칙은 medsec-scan 이 직접 작성했습니다. Semgrep Registry 규칙(Semgrep Rules License)은 포함하지 않습니다.

## 진단 이미지 베이스
- Docker 공식 이미지 `python:3.12-slim-bookworm`(Debian 기반). 포함된 OS 패키지는 각 패키지 라이선스(Debian `/usr/share/doc/*/copyright`)를 따릅니다. 릴리스마다 사용한 베이스 이미지 digest 를 릴리스 노트와 이미지 레이블(`org.opencontainers.image.base.name`)에 기록합니다.
