// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import DOMPurify from 'dompurify';

export function AiResult({ html, token }: { html: string; token: string }) {
  // ruleid: medsec.react.sensitive-web-storage
  localStorage.setItem("accessToken", token);
  // ok: medsec.react.sensitive-web-storage
  localStorage.setItem("theme", "dark");
  return (
    <div>
      {/* ruleid: medsec.react.dangerously-set-inner-html */}
      <div dangerouslySetInnerHTML={{ __html: html }} />
      {/* ok: medsec.react.dangerously-set-inner-html */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
      {/* ruleid: medsec.react.javascript-url */}
      <a href="javascript:alert(1)">x</a>
      {/* ok: medsec.react.javascript-url */}
      <a href="/home">home</a>
    </div>
  );
}
