// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import { WebView } from 'react-native-webview';

export function Help() {
  return (
    <>
      {/* ruleid: medsec.mobile.webview-any-origin */}
      <WebView originWhitelist={["*"]} source={{ uri: 'https://help.example.com' }} />
      {/* ok: medsec.mobile.webview-any-origin */}
      <WebView originWhitelist={["https://help.example.com"]} source={{ uri: 'https://help.example.com' }} />
      {/* ruleid: medsec.mobile.webview-file-access */}
      <WebView allowFileAccess={true} source={{ uri: 'file:///x' }} />
    </>
  );
}
