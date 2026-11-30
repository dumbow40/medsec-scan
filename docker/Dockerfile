# medsec-scan 진단 이미지 (CI·로컬 공용)
# 빌드: 저장소 루트에서  docker build -f docker/Dockerfile -t medsec-scan:dev .
# 릴리스 워크플로는 빌드 시점의 베이스 이미지 digest 를 조회해 BASE_IMAGE 로 넘기고 릴리스 노트에 기록한다.
ARG BASE_IMAGE=python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="medsec-scan" \
      org.opencontainers.image.description="디지털 의료기기 소스코드 보안 진단 하네스" \
      org.opencontainers.image.source="https://github.com/dumbow40/medsec-scan"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MEDSEC_HOME=/opt/medsec-tools \
    MEDSEC_RUNTIME=local

# git: 소스 버전 기록·시크릿 이력 점검 / curl: 고정 도구 내려받기(설치 스크립트가 SHA-256 검증)
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*'

COPY skill/medsec-scan /opt/medsec-scan
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /opt/medsec-scan/
COPY licenses /opt/medsec-scan/licenses

# tools.lock 에 고정된 버전만 설치하고 SHA-256 이 다르면 빌드 실패
RUN bash /opt/medsec-scan/bin/install-tools.sh --with-checkov \
 && chmod -R a+rX /opt/medsec-tools /opt/medsec-scan \
 && python3 -I /opt/medsec-scan/engine/medsec_cli.py doctor

# 비root 실행 (GitHub 호스티드 러너의 작업공간 소유자 uid 1001 과 맞춤)
RUN useradd --uid 1001 --create-home --shell /usr/sbin/nologin medsec
USER medsec
WORKDIR /work

ENTRYPOINT ["python3", "-I", "/opt/medsec-scan/engine/medsec_cli.py"]
CMD ["run"]
