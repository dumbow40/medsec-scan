// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
package main

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

// ruleid: medsec.go.hardcoded-secret
const dbPassword = "Pr0d-db-pw-2026"

// ok: medsec.go.hardcoded-secret
const dbPasswordLabel = "비밀번호"

func q(db *sql.DB, id string) {
	// ruleid: medsec.go.sql-injection
	db.Query("SELECT * FROM patient WHERE id = " + id)
	// ruleid: medsec.go.sql-injection
	db.Exec(fmt.Sprintf("DELETE FROM patient WHERE id = %s", id))
	// ok: medsec.go.sql-injection
	db.Query("SELECT * FROM patient WHERE id = $1", id)
}

func c(f string) {
	// ruleid: medsec.go.os-command
	exec.Command("sh", "-c", "convert "+f)
	// ok: medsec.go.os-command
	exec.Command("convert", f)
}

func cr(b []byte) {
	// ruleid: medsec.go.weak-crypto
	md5.Sum(b)
	// ok: medsec.go.weak-crypto
	sha256.Sum256(b)
	// ruleid: medsec.go.tls-insecure-skip-verify
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: medsec.go.tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
}

func h(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: medsec.go.path-traversal
	os.ReadFile("/srv/uploads/" + name)
	// ok: medsec.go.path-traversal
	os.ReadFile("/srv/uploads/" + filepath.Base(name))
}
