# (행안부 외) 운영 환경 내부정보·인터페이스 노출

## 무엇이 문제인가
운영 환경에 개발용 인터페이스가 열려 있으면 공격 표면이 넓어집니다.

## 대표 사례
- Swagger(OpenAPI) 문서·GraphQL introspection 이 운영에서 공개
- Vite 개발 서버를 `host: true`/`0.0.0.0` 으로 외부에 공개
- **로컬 LLM 추론 서버(Ollama 11434 등)를 `0.0.0.0` 으로 공개** — 이 서버들은 기본적으로 인증이 없음
- `X-Powered-By` 헤더로 프레임워크 노출

## 조치 방법
1. Swagger 는 운영에서 끄거나 인증 뒤에 둡니다.
2. 개발 서버는 운영 배포에 쓰지 않습니다(정적 빌드 결과를 웹 서버로 제공).
3. 추론 서버는 `127.0.0.1` 또는 내부 네트워크에만 바인딩하고, 백엔드만 접근하게 합니다. 외부에 열어야 하면 인증 프록시(API 키·mTLS)를 앞에 둡니다. vLLM 은 `--api-key` 를 지정합니다.
4. `app.disable('x-powered-by')` 또는 helmet 사용.

## 취약한 코드 → 안전한 코드
```ts
// 취약
SwaggerModule.setup('docs', app, document);

// 안전
if (process.env.NODE_ENV !== 'production') SwaggerModule.setup('docs', app, document);
```
```yaml
# docker-compose.yml — 취약: ports: ["11434:11434"], OLLAMA_HOST=0.0.0.0
services:
  ollama:
    image: ollama/ollama@sha256:<digest>
    expose: ["11434"]          # 백엔드와 같은 내부 네트워크에서만 접근
    networks: [internal]
networks:
  internal: { internal: true }
```

## 조치 확인
재진단 후 외부에서 `/docs`, `:11434` 접속이 되지 않는지 확인합니다.

## 참고
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP Top 10:2025 A02 Security Misconfiguration
- 식약처 고시 제2025-30호 제6조(기술적 보안), 제12조(인공지능 보안)
