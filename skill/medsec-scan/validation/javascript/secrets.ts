// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다(값은 모두 가짜).

// ruleid: medsec.js.hardcoded-secret
const dbPassword = "Pr0d-DB-pw-2026";
// ruleid: medsec.js.hardcoded-secret
const config = { apiKey: "AbCdEf123456XyZ", region: "ap-northeast-2" };
// ok: medsec.js.hardcoded-secret
const passwordLabel = "비밀번호를 입력하세요";
// ok: medsec.js.hardcoded-secret
const clientSecret = process.env.CLIENT_SECRET;
// ok: medsec.js.hardcoded-secret
const apiKey = "changeme";

// ruleid: medsec.js.secret-in-comment
// 운영 DB 접속 password = Pr0d-DB-pw-2026
export const x = 1;
// ok: medsec.js.secret-in-comment
// 비밀번호는 환경변수로 주입한다
export const y = 2;
