# 2-3 중요한 자원에 대한 잘못된 권한 설정

## 무엇이 문제인가
컨테이너·파일·클라우드 저장소·앱 구성요소에 필요 이상의 권한을 주면, 한 곳이 뚫렸을 때 피해가 커집니다.

## 대표 사례
- 컨테이너가 **root** 로 실행됨(Dockerfile 에 `USER` 없음)
- 클라우드 저장소(S3·GCS·Azure Blob)가 **공개 읽기**로 설정됨 → 욕창 이미지가 인터넷에 노출
- Android `exported="true"` 구성요소, 파일 권한 `0777`

## 조치 방법
1. Dockerfile 에 전용 사용자를 만들고 마지막에 `USER` 로 전환합니다.
2. 저장소는 공개 접근 차단(S3 Block Public Access)을 켜고, 파일은 서버가 발급하는 **만료 서명 URL** 로만 내려줍니다.
3. Android 구성요소는 필요한 것만 `exported="true"` 로 두고 권한(permission)을 지정합니다.
4. 파일 권한은 소유자만 읽기·쓰기(`0600`/`0640`)로 둡니다.

## 취약한 코드 → 안전한 코드
```dockerfile
# 안전
FROM node:22-bookworm-slim
WORKDIR /app
COPY --chown=node:node . .
USER node
```
```ts
// S3 업로드: 공개 ACL 금지, 서버 측 암호화
await s3.send(new PutObjectCommand({ Bucket, Key, Body, ServerSideEncryption: 'aws:kms' })); // ACL: 'public-read' 금지
const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket, Key }), { expiresIn: 300 });
```

## 조치 확인
재진단 후 `docker run --rm <이미지> id` 결과가 root(uid=0)가 아닌지, 저장소 객체 주소를 로그인 없이 열 수 없는지 확인합니다.

## 참고
- CWE-732: https://cwe.mitre.org/data/definitions/732.html
- Docker 빌드 모범사례(USER): https://docs.docker.com/build/building/best-practices/
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 보안기능
