# 1-3 경로 조작 및 자원 삽입

## 무엇이 문제인가
요청 값으로 파일 경로를 만들면 `../` 로 의도한 폴더 밖의 파일을 읽거나 덮어쓸 수 있습니다.

## 공격 시나리오
욕창 이미지 다운로드 API `GET /wounds/file/:name` 에 `../../.env` 를 넣으면 DB 접속 정보·JWT 키가 담긴 환경 파일이 내려갑니다. 업로드 경로에 쓰이면 서버 설정 파일을 덮어쓸 수 있습니다.

## 조치 방법
1. 파일은 DB 의 ID 로 찾고, 실제 경로는 서버가 정합니다(요청 값을 경로로 쓰지 않음).
2. 꼭 이름을 받아야 하면 `path.basename` 으로 디렉터리 부분을 제거하고 허용 문자만 남깁니다.
3. 최종 경로를 `path.resolve` 로 정규화한 뒤 **기준 폴더 아래인지 확인**합니다.
4. 업로드 파일은 웹 루트 밖·무작위 이름으로 저장합니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
return fs.readFileSync('/srv/uploads/' + name);

// 안전
const BASE = path.resolve('/srv/uploads');
const target = path.resolve(BASE, path.basename(name));
if (!target.startsWith(BASE + path.sep)) throw new BadRequestException();
return fs.createReadStream(target);
```

## 조치 확인
재진단 후 `../`, `..%2f`, 절대경로(`/etc/passwd`)를 넣어 400 응답이 나오는지 직접 확인합니다.

## 참고
- CWE-22: https://cwe.mitre.org/data/definitions/22.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021), KISA 「JavaScript 시큐어코딩 가이드」(2022)
