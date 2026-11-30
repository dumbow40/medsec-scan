# 2-15 무결성 검사 없는 코드 다운로드

## 무엇이 문제인가
외부에서 받은 코드·모델·이미지를 해시·서명 확인 없이 쓰면, 배포처가 오염됐을 때 악성 코드가 그대로 들어옵니다.

## 대표 사례
- `<script src="https://cdn...">` 에 SRI(`integrity`)가 없음
- AI 모델을 **revision(커밋) 고정 없이** 내려받음, `trust_remote_code=True`
- Docker 이미지·모델 서버 이미지를 `:latest` 같은 **변경 가능한 태그**로 사용
- Dockerfile 의 `curl ... | sh`

## 공격 시나리오
모델 저장소 계정이 탈취되어 같은 이름의 모델이 악성 가중치로 바뀌면, 다음 배포 때 욕창 판정 결과가 조작되거나(데이터 무결성) pickle 가중치를 통해 서버 코드가 실행됩니다.

## 조치 방법
1. CDN 스크립트에는 `integrity` 와 `crossorigin` 을 붙이거나, 빌드에 포함해 자체 서버에서 제공합니다.
2. 모델은 `revision=<커밋 해시>` 로 고정하고, 내려받은 파일의 SHA-256 을 기록·검증합니다. `trust_remote_code` 는 끕니다. 가중치는 safetensors 형식을 씁니다(5-5 가이드).
3. 컨테이너 이미지는 digest(`@sha256:...`)로 고정합니다.
4. 설치 스크립트는 받아서 해시를 확인한 뒤 실행합니다.

## 취약한 코드 → 안전한 코드
```html
<!-- 안전 -->
<script src="https://cdn.example/lib.min.js" integrity="sha384-..." crossorigin="anonymous"></script>
```
```python
# 취약: AutoModel.from_pretrained("org/model", trust_remote_code=True)
AutoModel.from_pretrained("org/model", revision="3f1c2a9...", trust_remote_code=False)
```
```yaml
# docker-compose.yml — 취약: image: ollama/ollama:latest
image: ollama/ollama@sha256:<digest>
```

## 조치 확인
재진단 후 같은 발견이 사라졌는지 확인하고, 모델 파일 해시를 배포 기록에 남깁니다.

## 참고
- CWE-494: https://cwe.mitre.org/data/definitions/494.html
- OWASP Top 10 for LLM 2025 LLM03(Supply Chain), OWASP ML Security Top 10 ML06(AI Supply Chain Attacks)
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
