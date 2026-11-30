// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import express from 'express';
import cors from 'cors';
import session from 'express-session';
import helmet from 'helmet';

export function setup() {
  // ruleid: medsec.js.express-no-helmet
  const app = express();
  // ruleid: medsec.js.cors-credentials-any-origin
  app.use(cors({ origin: true, credentials: true }));
  // ruleid: medsec.js.cors-default-any-origin
  app.use(cors());
  // ok: medsec.js.cors-credentials-any-origin
  app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
  // ruleid: medsec.js.session-hardcoded-secret
  app.use(session({ secret: "keyboard-cat-1234", resave: false }));
  // ruleid: medsec.js.cookie-insecure-flags
  app.use(session({ secret: process.env.S, cookie: { secure: false } }));
  return app;
}

export function setupSafe() {
  // ok: medsec.js.express-no-helmet
  const app = express();
  app.use(helmet());
  return app;
}

export function nest(app: any) {
  // ruleid: medsec.js.cors-credentials-any-origin
  app.enableCors({ origin: "*", credentials: true });
}

export function handler(req: any, res: any, password: string, patientName: string) {
  // ruleid: medsec.js.cookie-insecure-flags
  res.cookie('sid', 'v', { httpOnly: false });
  // ok: medsec.js.cookie-insecure-flags
  res.cookie('sid', 'v', { httpOnly: true, secure: true, sameSite: 'strict' });
  try {
    doWork();
  } catch (err) {
    // ruleid: medsec.js.error-stack-leak
    res.status(500).json({ message: 'fail', stack: err.stack });
  }
  // ruleid: medsec.js.empty-catch
  try { doWork(); } catch (e) { }
  // ok: medsec.js.empty-catch
  try { doWork(); } catch (e) { console.error('작업 실패'); }
  // ruleid: medsec.js.log-sensitive
  console.log('login', password);
  // ruleid: medsec.js.log-sensitive
  console.info(`patient=${patientName}`);
  // ok: medsec.js.log-sensitive
  console.log('login ok', req.id);
  // ruleid: medsec.js.debugger-statement
  debugger;
}

function doWork() {}
