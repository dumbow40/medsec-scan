// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import 'dart:io';

// ruleid: medsec.dart.hardcoded-secret
const String apiKey = 'AbCdEf123456XyZ';
// ok: medsec.dart.hardcoded-secret
const String apiKeyLabel = 'API 키';

void setup(HttpClient client, SharedPreferences prefs, Database db, String id, String token) async {
  // ruleid: medsec.dart.bad-certificate-callback
  client.badCertificateCallback = (cert, host, port) => true;
  // ruleid: medsec.dart.sensitive-shared-prefs
  await prefs.setString('access_token', token);
  // ok: medsec.dart.sensitive-shared-prefs
  await prefs.setString('theme', 'dark');
  // ruleid: medsec.dart.sql-concat
  await db.rawQuery('SELECT * FROM patient WHERE id = $id');
  // ok: medsec.dart.sql-concat
  await db.rawQuery('SELECT * FROM patient WHERE id = ?', [id]);
}
