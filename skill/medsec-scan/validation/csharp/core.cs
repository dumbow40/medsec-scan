// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
using System.Diagnostics;
using System.Data.SqlClient;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;

public class Core
{
    public void Sql(SqlConnection conn, string id)
    {
        // ruleid: medsec.cs.sql-injection
        var cmd = new SqlCommand("SELECT * FROM Patient WHERE Id = " + id, conn);
        // ok: medsec.cs.sql-injection
        var cmd2 = new SqlCommand("SELECT * FROM Patient WHERE Id = @id", conn);
    }

    public void Run(string f)
    {
        // ruleid: medsec.cs.os-command
        Process.Start(f);
        // ok: medsec.cs.os-command
        Process.Start("notepad.exe");
    }

    public void Crypto()
    {
        // ruleid: medsec.cs.weak-crypto
        var h = MD5.Create();
        // ok: medsec.cs.weak-crypto
        var h2 = SHA256.Create();
        // ruleid: medsec.cs.unsafe-deserialization
        var bf = new BinaryFormatter();
    }

    public void Tls(HttpClientHandler handler)
    {
        // ruleid: medsec.cs.cert-validation-disabled
        handler.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
    }

    public void Secrets()
    {
        // ruleid: medsec.cs.hardcoded-secret
        string dbPassword = "Pr0d-db-pw-2026";
        // ok: medsec.cs.hardcoded-secret
        string dbPasswordLabel = "비밀번호";
    }

    public void Cors(CorsPolicyBuilder p)
    {
        // ruleid: medsec.cs.cors-any-origin
        p.AllowAnyOrigin();
        // ok: medsec.cs.cors-any-origin
        p.WithOrigins("https://app.example.com");
    }
}
