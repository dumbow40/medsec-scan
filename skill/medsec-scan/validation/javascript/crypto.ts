// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import * as crypto from 'crypto';
import * as bcrypt from 'bcrypt';
import * as jwt from 'jsonwebtoken';

export function hashes(data: string, password: string, key: Buffer, iv: Buffer) {
  // ruleid: medsec.js.weak-hash
  crypto.createHash("md5").update(data);
  // ruleid: medsec.js.weak-hash
  crypto.createHash("sha1").update(data);
  // ok: medsec.js.weak-hash
  crypto.createHash("sha256").update(data);
  // ruleid: medsec.js.weak-cipher
  crypto.createCipheriv("des-ede3-cbc", key, iv);
  // ruleid: medsec.js.weak-cipher
  crypto.createCipheriv("aes-128-ecb", key, null);
  // ruleid: medsec.js.weak-cipher
  crypto.createCipher("aes192", "pw");
  // ok: medsec.js.weak-cipher
  crypto.createCipheriv("aes-256-gcm", key, iv);
  // ruleid: medsec.js.password-unsalted-hash
  const h = crypto.createHash("sha256").update(password).digest("hex");
  // ruleid: medsec.js.short-rsa-key
  crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
  // ok: medsec.js.short-rsa-key
  crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
}

export async function pw(p: string) {
  // ruleid: medsec.js.bcrypt-low-rounds
  await bcrypt.hash(p, 8);
  // ok: medsec.js.bcrypt-low-rounds
  await bcrypt.hash(p, 12);
}

export function tokens() {
  // ruleid: medsec.js.insecure-random
  const resetToken = Math.random().toString(36).slice(2);
  // ok: medsec.js.insecure-random
  const jitter = Math.random() * 100;
  return { resetToken, jitter };
}

export function makeOtpCode() {
  // ruleid: medsec.js.insecure-random-fn
  return Math.floor(Math.random() * 1000000);
}

export function tls(https: any) {
  // ruleid: medsec.js.tls-verification-disabled
  const agent = new https.Agent({ rejectUnauthorized: false });
  // ruleid: medsec.js.tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  // ok: medsec.js.tls-verification-disabled
  const agent2 = new https.Agent({ rejectUnauthorized: true });
}

export function auth(token: string, key: string) {
  // ruleid: medsec.js.jwt-verify-no-algorithms
  jwt.verify(token, key);
  // ok: medsec.js.jwt-verify-no-algorithms
  jwt.verify(token, key, { algorithms: ["RS256"] });
  // ruleid: medsec.js.jwt-none-or-decode
  const claims = jwt.decode(token);
}
