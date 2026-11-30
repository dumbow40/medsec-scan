// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import CryptoKit
import Foundation

// ruleid: medsec.swift.hardcoded-secret
let apiKey = "AbCdEf123456XyZ"
// ok: medsec.swift.hardcoded-secret
let apiKeyLabel = "API 키"

func save(token: String, data: Data) {
    // ruleid: medsec.swift.sensitive-userdefaults
    UserDefaults.standard.set(token, forKey: "accessToken")
    // ok: medsec.swift.sensitive-userdefaults
    UserDefaults.standard.set(true, forKey: "onboarded")
    // ruleid: medsec.swift.weak-hash
    let h = Insecure.MD5.hash(data: data)
    // ok: medsec.swift.weak-hash
    let h2 = SHA256.hash(data: data)
}
