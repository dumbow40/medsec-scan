// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import java.io.*;
import java.security.MessageDigest;
import java.sql.*;
import java.util.Random;
import javax.crypto.Cipher;
import javax.net.ssl.*;
import javax.xml.parsers.DocumentBuilderFactory;

public class Core {
    // ruleid: medsec.java.hardcoded-secret
    String dbPassword = "Pr0d-db-pw-2026";
    // ok: medsec.java.hardcoded-secret
    String passwordLabel = "비밀번호";

    void sql(Statement st, Connection c, String id) throws Exception {
        // ruleid: medsec.java.sql-injection
        st.executeQuery("SELECT * FROM patient WHERE id = " + id);
        // ok: medsec.java.sql-injection
        PreparedStatement ps = c.prepareStatement("SELECT * FROM patient WHERE id = ?");
    }

    void cmd(String f) throws Exception {
        // ruleid: medsec.java.os-command
        Runtime.getRuntime().exec("convert " + f);
        // ok: medsec.java.os-command
        Runtime.getRuntime().exec("ls");
    }

    void crypto() throws Exception {
        // ruleid: medsec.java.weak-hash
        MessageDigest.getInstance("MD5");
        // ok: medsec.java.weak-hash
        MessageDigest.getInstance("SHA-256");
        // ruleid: medsec.java.weak-cipher
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: medsec.java.weak-cipher
        Cipher.getInstance("AES");
        // ok: medsec.java.weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: medsec.java.insecure-random
        int resetCode = new Random().nextInt(999999);
    }

    Object ser(InputStream in) throws Exception {
        // ruleid: medsec.java.unsafe-deserialization
        return new ObjectInputStream(in).readObject();
    }

    void xml() throws Exception {
        // ruleid: medsec.java.xxe
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.newDocumentBuilder();
    }

    void xmlSafe() throws Exception {
        // ok: medsec.java.xxe
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }

    class TrustAll implements X509TrustManager {
        public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { check(); }
        // ruleid: medsec.java.trust-all-certs
        public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}
        public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
    }

    void sec(HttpSecurity http) throws Exception {
        // ruleid: medsec.java.spring-csrf-disabled
        http.csrf().disable();
    }

    // ruleid: medsec.java.spring-cors-any
    @CrossOrigin(origins = "*")
    public String list() { return ""; }
}
