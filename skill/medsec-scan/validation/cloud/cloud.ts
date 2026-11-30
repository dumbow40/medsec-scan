// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import { S3Client, PutObjectCommand, GetObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';

export async function save(s3: S3Client, key: string, body: Buffer) {
  // ruleid: medsec.cloud.public-object-acl
  await s3.send(new PutObjectCommand({ Bucket: 'wounds', Key: key, Body: body, ACL: "public-read" }));
  // ok: medsec.cloud.public-object-acl
  await s3.send(new PutObjectCommand({ Bucket: 'wounds', Key: key, Body: body, ServerSideEncryption: 'aws:kms' }));
  // ruleid: medsec.cloud.long-presigned-url
  const url = await getSignedUrl(s3, new GetObjectCommand({ Bucket: 'wounds', Key: key }), { expiresIn: 604800 });
  // ok: medsec.cloud.long-presigned-url
  const url2 = await getSignedUrl(s3, new GetObjectCommand({ Bucket: 'wounds', Key: key }), { expiresIn: 300 });
  return [url, url2];
}
