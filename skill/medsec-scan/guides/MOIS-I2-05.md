# 2-5 암호화되지 않은 중요정보

## 무엇이 문제인가
환자 정보·인증 토큰·이미지를 평문으로 저장하거나 HTTP 로 전송하면, 저장소 유출·네트워크 도청 때 그대로 노출됩니다. 건강정보는 「개인정보 보호법」 제23조의 민감정보입니다.

## 대표 사례
- 앱이 `http://` 로 API 호출, Capacitor/Android `cleartext` 허용, iOS ATS 예외
- 인증 토큰을 `localStorage` 에 저장(XSS 한 번에 탈취)
- DB 의 주민번호·연락처·진단 메모 컬럼 평문 저장, 객체 저장소 암호화 미설정
- AI 추론 서버와 백엔드 사이 평문 통신

## 조치 방법
1. 모든 통신은 HTTPS(TLS 1.2 이상). 앱의 평문 허용 설정을 끕니다.
2. 웹 토큰은 `HttpOnly; Secure; SameSite` 쿠키에 두거나, 앱은 Keychain/Keystore 기반 보안 저장소(예: Capacitor Secure Storage)를 씁니다.
3. 민감 컬럼은 애플리케이션 계층 암호화(AES-256-GCM, 키는 KMS)로 저장합니다.
4. 객체 저장소는 서버 측 암호화(SSE-KMS 등)를 켭니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
localStorage.setItem('token', token);
// capacitor.config.ts: server: { cleartext: true }

// 안전(웹): 서버가 쿠키로 발급
res.cookie('access_token', token, { httpOnly: true, secure: true, sameSite: 'strict', maxAge: 15 * 60 * 1000 });
// capacitor.config.ts: cleartext 제거, API 주소는 https://
```

## 조치 확인
재진단 후 앱을 실행해 프록시 도구로 HTTP 요청이 없는지, 브라우저 저장소에 토큰이 없는지 확인합니다.

## 참고
- CWE-311/312/319/922: https://cwe.mitre.org/data/definitions/311.html
- 「개인정보 보호법」 제23조(민감정보), 제29조(안전조치의무)
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
