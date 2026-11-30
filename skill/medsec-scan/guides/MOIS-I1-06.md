# 1-6 위험한 형식 파일 업로드

## 무엇이 문제인가
업로드 파일의 형식·크기를 검사하지 않으면 실행 가능한 파일(웹셸)이나 초대형 파일로 서버가 장악되거나 멈춥니다.

## 공격 시나리오
- 욕창 이미지 업로드에 `shell.html`·`.svg`(스크립트 포함)를 올리면, 같은 도메인에서 열릴 때 XSS 가 됩니다.
- 크기 제한이 없으면 수 GB 파일 몇 개로 디스크·메모리가 고갈되고 AI 추론 서버까지 멈춥니다.
- 확장자·Content-Type 은 공격자가 마음대로 바꿀 수 있습니다.

## 조치 방법
1. **크기 제한**: Multer `limits.fileSize`, NestJS `MaxFileSizeValidator`.
2. **형식 검사**: 확장자 허용 목록 + **파일 시그니처(매직 넘버)** 확인(예: `file-type` 패키지). SVG·HTML 은 받지 않습니다.
3. **재인코딩**: 이미지를 `sharp` 로 다시 저장하면 숨은 페이로드와 **EXIF(촬영 위치·기기 정보 등)** 가 제거됩니다. 환자 사진의 메타데이터 노출도 막습니다.
4. **저장**: 웹 루트 밖·객체 저장소에 무작위 이름으로 저장하고, 내려줄 때 `Content-Disposition: attachment` 와 고정된 `Content-Type` 을 씁니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약
@Post('upload') @UseInterceptors(FileInterceptor('file'))
upload(@UploadedFile() file: Express.Multer.File) { return this.svc.save(file); }

// 안전
@Post('upload')
@UseInterceptors(FileInterceptor('file', { limits: { fileSize: 10 * 1024 * 1024, files: 1 } }))
async upload(@UploadedFile(new ParseFilePipe({
  validators: [new MaxFileSizeValidator({ maxSize: 10 * 1024 * 1024 }),
               new FileTypeValidator({ fileType: /^image\/(jpeg|png)$/ })],
})) file: Express.Multer.File) {
  // file-type(v17 이상)은 ESM 전용 — CommonJS 프로젝트는 const { fileTypeFromBuffer } = await import('file-type')
  const type = await fileTypeFromBuffer(file.buffer);          // 시그니처 확인
  if (!type || !['image/jpeg', 'image/png'].includes(type.mime)) throw new BadRequestException();
  // 재인코딩: sharp 는 withMetadata() 를 쓰지 않으면 EXIF 등 메타데이터를 버린다
  const clean = await sharp(file.buffer).rotate().jpeg({ quality: 90 }).toBuffer();
  return this.svc.save(clean, randomUUID() + '.jpg');
}
```

## 조치 확인
재진단 후 확장자만 바꾼 HTML 파일과 제한을 넘는 파일을 올려 거부되는지 확인합니다.

## 참고
- CWE-434: https://cwe.mitre.org/data/definitions/434.html, CWE-400(자원 고갈)
- OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- NestJS 파일 업로드: https://docs.nestjs.com/techniques/file-upload
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021)
