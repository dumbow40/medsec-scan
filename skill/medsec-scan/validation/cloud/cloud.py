# medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import boto3

s3 = boto3.client("s3")
# ruleid: medsec.cloud.py-public-acl
s3.put_object(Bucket="wounds", Key="a.jpg", Body=b"", ACL="public-read")
# ok: medsec.cloud.py-public-acl
s3.put_object(Bucket="wounds", Key="a.jpg", Body=b"")
# ruleid: medsec.cloud.py-long-presigned-url
u = s3.generate_presigned_url("get_object", Params={"Bucket": "wounds", "Key": "a.jpg"}, ExpiresIn=86400)
# ok: medsec.cloud.py-long-presigned-url
u2 = s3.generate_presigned_url("get_object", Params={"Bucket": "wounds", "Key": "a.jpg"}, ExpiresIn=300)
