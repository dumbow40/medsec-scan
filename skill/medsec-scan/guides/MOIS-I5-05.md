# 5-5 신뢰할 수 없는 데이터의 역직렬화

## 무엇이 문제인가
외부 데이터를 객체로 복원하는 기능 중 일부(Python `pickle`, `yaml.load`, Java `ObjectInputStream`, PHP `unserialize`, Node `node-serialize`)는 복원 과정에서 코드를 실행합니다. **PyTorch `.pt/.pth`·`.pkl` 모델 가중치도 pickle** 이라 같은 위험이 있습니다.

## 공격 시나리오
공개 모델 저장소에서 받은 `.pt` 파일에 악성 pickle 이 들어 있으면, `torch.load` 하는 순간 추론 서버에서 공격자 코드가 실행됩니다.

## 조치 방법
1. 데이터 교환은 JSON 등 코드 실행이 없는 형식을 쓰고, 스키마로 검증합니다.
2. YAML 은 `yaml.safe_load` 를 씁니다.
3. 모델 가중치는 **safetensors** 형식을 쓰고, PyTorch 는 `torch.load(..., weights_only=True)` 를 씁니다.
4. 출처·해시가 확인된 모델만 씁니다(2-15 가이드).

## 취약한 코드 → 안전한 코드
```python
# 취약
obj = pickle.loads(request.data)
cfg = yaml.load(text, Loader=yaml.Loader)
model = torch.load("wound.pt")

# 안전
obj = json.loads(request.data)
cfg = yaml.safe_load(text)
from safetensors.torch import load_file
state = load_file("wound.safetensors")
state = torch.load("wound.pt", weights_only=True)   # 불가피하게 .pt 를 쓸 때
```

## 조치 확인
재진단 후 같은 발견이 사라졌는지, 배포 모델 파일이 safetensors 인지 확인합니다.

## 참고
- CWE-502: https://cwe.mitre.org/data/definitions/502.html
- PyTorch `torch.load` 보안 안내: https://pytorch.org/docs/stable/generated/torch.load.html
- OWASP ML Security Top 10 ML06(AI Supply Chain Attacks)
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 코드오류
