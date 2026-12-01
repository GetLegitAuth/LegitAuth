// ============================================================================
// 🛡️ LegitAuth Official Swift SDK (Ed25519 Cryptographic Edition)
// Apple CryptoKit Ed25519 • Zero External Packages • iOS 13+ / macOS 10.15+
// Anti-Replay Nonces • Rolling Leases • Remote Variables • Swift 5.7+
// ============================================================================

import Foundation
import CryptoKit

public struct UserData: Codable {
    public var username: String = ""
    public var expires_at: String = ""
    public var hwid: String = ""
    public var rank: String = "Member"
    public var ip: String = ""
    public var licenseKey: String = ""
    public var identityId: String = ""
    public var plan: String = "Member"
}

public struct AuthResponse {
    public var success: Bool = false
    public var message: String = ""
    public var code: String = ""
}

public class LegitAuthApp {
    private static let pinnedKeyId = "__LEGITAUTH_ED25519_KEY_ID__"
    private static let pinnedPublicPem = "__LEGITAUTH_ED25519_PUBLIC_PEM__"
    private static let spkiPrefix = Data([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00])
    private static let apiPrefix = "/api/client/v3"

    public let name: String
    public let ownerId: String
    public let secret: String
    public let version: String
    public let apiUrl: String
    public var devMessage: String = ""
    public var serverVersion: String = ""
    public var userData: UserData = UserData()
    public var response: AuthResponse = AuthResponse(success: true, message: "Initialized Successfully", code: "OK")

    private var responseKeys: [String: Curve25519.Signing.PublicKey] = [:]
    private let privateKey: Curve25519.Signing.PrivateKey
    private let publicPem: String
    private let installationHash: String
    private var token: String = ""
    private var sessionId: String = ""
    private var identityId: String = ""
    private var appId: String = ""
    private var slot: String = ""
    private var credKind: String = ""
    private var credSalt: String = ""
    private var credVerifier: String = ""
    private var identitySnapshot: [String: Any] = [:]
    private var offlineRecord: [String: Any]? = nil
    private var offlineSession: Bool = false
    private var deadlineMs: Int64 = 0
    private var serverEpochMs: Int64 = 0
    private var anchorWallMs: Int64 = 0
    private var heartbeatSec: Double = 60.0
    private var jitterSec: Double = 5.0
    public var autoHeartbeat: Bool = true
    private var hbTask: Task<Void, Never>? = nil
    private var lastWasNetworkError: Bool = false
    private static var cachedHwidValue: String? = nil

    public init(name: String, ownerId: String, secret: String, version: String = "1.0.0", apiUrl: String = "https://legitauth.site") {
        self.name = name
        self.ownerId = ownerId
        self.secret = secret
        self.version = version

        var clean = apiUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if clean.hasSuffix("/api/client/v3") { clean = String(clean.dropLast(14)) }
        else if clean.hasSuffix("/api/client") { clean = String(clean.dropLast(11)) }
        self.apiUrl = clean

        let udKey = "legitauth.v3.identity." + Self.sha256Hex(Data((clean + "\n" + Self.staticHWID()).utf8))
        if let saved = UserDefaults.standard.data(forKey: udKey), let loaded = try? Curve25519.Signing.PrivateKey(rawRepresentation: saved) {
            self.privateKey = loaded
        } else {
            self.privateKey = Curve25519.Signing.PrivateKey()
            UserDefaults.standard.set(self.privateKey.rawRepresentation, forKey: udKey)
        }
        let spki = Self.spkiPrefix + self.privateKey.publicKey.rawRepresentation
        self.publicPem = "-----BEGIN PUBLIC KEY-----\n\(spki.base64EncodedString())\n-----END PUBLIC KEY-----\n"
        self.installationHash = Self.sha256Hex(spki)

        if !Self.pinnedPublicPem.hasPrefix("__LEGITAUTH") && !Self.pinnedPublicPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let norm = Self.pinnedPublicPem.replacingOccurrences(of: "\\n", with: "\n")
            pinPublicKeyPem(norm)
        }
    }

    deinit { hbTask?.cancel() }

    public func pinPublicKeyPem(_ pem: String) {
        if let (pub, kid) = Self.parsePem(pem) {
            responseKeys[kid] = pub
        }
    }

    private static func parsePem(_ pem: String) -> (Curve25519.Signing.PublicKey, String)? {
        let body = pem.replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END PUBLIC KEY-----", with: "")
            .components(separatedBy: .whitespacesAndNewlines).joined()
        guard let der = Data(base64Encoded: body), der.count == 44, der.prefix(12) == spkiPrefix else { return nil }
        guard let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: der.suffix(32)) else { return nil }
        return (pub, sha256Hex(der))
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func staticHWID() -> String {
        if let c = cachedHwidValue { return c }
        var parts: [String] = []
        #if os(macOS)
        let matchingDict = IOServiceMatching("IOPlatformExpertDevice")
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matchingDict)
        if service != 0 {
            if let prop = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String {
                parts.append(prop)
            }
            if let ser = IORegistryEntryCreateCFProperty(service, "IOPlatformSerialNumber" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String {
                parts.append(ser)
            }
            IOObjectRelease(service)
        }
        #endif
        if parts.isEmpty {
            let cached = UserDefaults.standard.string(forKey: "legitauth_hwid_v3") ?? UUID().uuidString
            UserDefaults.standard.set(cached, forKey: "legitauth_hwid_v3")
            parts.append(cached)
        }
        let h = sha256Hex(Data(parts.joined(separator: "|").utf8))
        cachedHwidValue = h
        return h
    }

    public func getHWID() -> String { Self.staticHWID() }

    private static func pbkdf2Sha256B64(_ secret: String, salt: Data, iterations: Int = 120_000) -> String {
        let key = SymmetricKey(data: Data(secret.utf8))
        var blk = salt
        blk.append(contentsOf: [0, 0, 0, 1])
        var u = Data(HMAC<SHA256>.authenticationCode(for: blk, using: key))
        var acc = [UInt8](u)
        let rounds = max(1, iterations)
        if rounds > 1 {
            for _ in 1..<rounds {
                u = Data(HMAC<SHA256>.authenticationCode(for: u, using: key))
                for j in 0..<32 { acc[j] ^= u[j] }
            }
        }
        return Data(acc).base64EncodedString()
    }

    private func slotOf(kind: String, val: String) -> String {
        let norm = kind == "user" ? val.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() : val.trimmingCharacters(in: .whitespacesAndNewlines)
        return Self.sha256Hex(Data("\(kind)\n\(norm)".utf8))
    }

    public var hasAccess: Bool {
        if !token.isEmpty && deadlineMs > trustedNowMs() { return true }
        return offlineSession && validOfflineRecord(offlineRecord)
    }

    private func trustedNowMs() -> Int64 {
        let wall = Int64(Date().timeIntervalSince1970 * 1000)
        return serverEpochMs == 0 ? wall : serverEpochMs + (wall - anchorWallMs)
    }

    private func ensureServerKey() async -> Bool {
        if !responseKeys.isEmpty { return true }
        guard let url = URL(string: "\(apiUrl)\(Self.apiPrefix)/public-key") else { return false }
        do {
            let (data, resp) = try await URLSession.shared.data(from: url)
            guard (resp as? HTTPURLResponse)?.statusCode == 200,
                  let doc = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let pem = doc["publicKeyPem"] as? String,
                  let kid = doc["keyId"] as? String,
                  let (pub, computed) = Self.parsePem(pem), computed == kid else { return false }
            responseKeys[kid] = pub
            return true
        } catch {
            response = AuthResponse(success: false, message: "Unable to contact public-key endpoint.", code: "NETWORK_ERROR")
            return false
        }
    }

    private func sendSigned(path: String, bodyData: Data, authenticated: Bool) async -> (Bool, [String: Any]?) {
        lastWasNetworkError = false
        guard await ensureServerKey(), let url = URL(string: "\(apiUrl)\(path)") else {
            if response.code == "NETWORK_ERROR" { lastWasNetworkError = true }
            return (false, nil)
        }
        var rnd = [UInt8](repeating: 0, count: 24)
        _ = SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd)
        let nonce = rnd.map { String(format: "%02x", $0) }.joined()
        let bodySha = Self.sha256Hex(bodyData)
        let ts = String(trustedNowMs())

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = bodyData
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("LegitAuth-Swift/3.0", forHTTPHeaderField: "User-Agent")
        req.setValue(nonce, forHTTPHeaderField: "X-LegitAuth-Nonce")

        if authenticated {
            guard !token.isEmpty else {
                response = AuthResponse(success: false, message: "Sign in first.", code: "NOT_SIGNED_IN")
                return (false, nil)
            }
            struct ReqProof: Encodable {
                let type: String; let method: String; let path: String; let bodySha256: String
                let nonce: String; let timestamp: String; let tokenHash: String
            }
            let enc = JSONEncoder()
            enc.outputFormatting = [.withoutEscapingSlashes]
            guard let proofBytes = try? enc.encode(ReqProof(
                type: "legitauth.request.v3", method: "POST", path: path, bodySha256: bodySha,
                nonce: nonce, timestamp: ts, tokenHash: Self.sha256Hex(Data(token.utf8))
            )), let sig = try? privateKey.signature(for: proofBytes) else { return (false, nil) }
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.setValue(ts, forHTTPHeaderField: "X-LegitAuth-Timestamp")
            req.setValue(sig.base64EncodedString(), forHTTPHeaderField: "X-LegitAuth-Signature")
        }

        do {
            let (data, httpResp) = try await URLSession.shared.data(for: req)
            let status = (httpResp as? HTTPURLResponse)?.statusCode ?? 0
            guard let outer = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ver = outer["verification"] as? [String: Any],
                  let kid = ver["keyId"] as? String,
                  let sp = ver["signedPayload"] as? String,
                  let sigB64 = ver["signature"] as? String,
                  let sigBytes = Data(base64Encoded: sigB64),
                  let pub = responseKeys[kid],
                  pub.isValidSignature(sigBytes, for: Data(sp.utf8)),
                  let claims = try JSONSerialization.jsonObject(with: Data(sp.utf8)) as? [String: Any],
                  let reqMeta = claims["request"] as? [String: Any],
                  let sResp = claims["response"] as? [String: Any],
                  (claims["type"] as? String) == "legitauth.response.v3",
                  (claims["keyId"] as? String) == kid,
                  (claims["httpStatus"] as? Int) == status,
                  (reqMeta["method"] as? String) == "POST",
                  (reqMeta["path"] as? String) == path,
                  (reqMeta["nonce"] as? String) == nonce,
                  (reqMeta["bodySha256"] as? String) == bodySha else {
                response = AuthResponse(success: false, message: "Server Ed25519 signature verification failed.", code: "RESPONSE_INVALID")
                return (false, nil)
            }

            if let stStr = claims["serverTime"] as? String {
                let iso = ISO8601DateFormatter()
                iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                if let dt = iso.date(from: stStr) {
                    serverEpochMs = Int64(dt.timeIntervalSince1970 * 1000)
                    anchorWallMs = Int64(Date().timeIntervalSince1970 * 1000)
                }
            }

            let okFlag = (sResp["success"] as? Bool) ?? false
            let code = (sResp["code"] as? String) ?? ""
            let msg = (sResp["message"] as? String) ?? ""
            let payloadData = sResp["data"] as? [String: Any]
            response = AuthResponse(success: okFlag && status < 400, message: msg, code: code)
            return (response.success, payloadData)
        } catch {
            lastWasNetworkError = true
            response = AuthResponse(success: false, message: error.localizedDescription, code: "NETWORK_ERROR")
            return (false, nil)
        }
    }

    public func initializeApp() async -> Bool {
        let body = (try? JSONSerialization.data(withJSONObject: [
            "owner_id": ownerId, "secret": secret, "app_name": name, "version": version
        ])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/initialize", bodyData: body, authenticated: false)
        if ok, let d = d {
            appId = (d["appId"] as? String) ?? ""
            devMessage = (d["devMessage"] as? String) ?? ""
            serverVersion = (d["version"] as? String) ?? ""
        }
        return ok
    }

    private func applyUser(_ d: [String: Any]) {
        identityId = (d["identityId"] as? String) ?? ""
        userData.identityId = identityId
        if let id = d["identity"] as? [String: Any] {
            let t = (id["type"] as? String) ?? ""
            let uname = t == "user" ? ((id["name"] as? String) ?? "") : ""
            let lkey = (id["licenseKey"] as? String) ?? (t == "license" ? ((id["name"] as? String) ?? "") : "")
            userData.username = uname.isEmpty ? lkey : uname
            userData.licenseKey = lkey
            userData.hwid = (id["hwid"] as? String) ?? ""
            userData.ip = (id["ipAddress"] as? String) ?? ""
            userData.plan = (id["plan"] as? String) ?? "Member"
            userData.rank = userData.plan
            userData.expires_at = (id["expiry"] as? String) ?? "Lifetime"
        }
    }

    private func startHeartbeat() {
        hbTask?.cancel()
        guard autoHeartbeat && !token.isEmpty else { return }
        hbTask = Task { [weak self] in
            while let self = self, !Task.isCancelled && !self.token.isEmpty {
                let jitter = Double.random(in: -self.jitterSec...self.jitterSec)
                let secs = max(5.0, self.heartbeatSec + jitter)
                try? await Task.sleep(nanoseconds: UInt64(secs * 1_000_000_000))
                if Task.isCancelled || self.token.isEmpty { break }
                _ = await self.checkSession()
            }
        }
    }

    private func authCore(kind: String, username: String = "", password: String = "", key: String = "") async -> Bool {
        if !token.isEmpty || offlineSession { await logout() }
        let chBody = (try? JSONSerialization.data(withJSONObject: [
            "owner_id": ownerId, "secret": secret, "app_name": name, "installationPublicKey": publicPem
        ])) ?? Data()
        let (ok, ch) = await sendSigned(path: "\(Self.apiPrefix)/challenge", bodyData: chBody, authenticated: false)
        if !ok {
            if lastWasNetworkError && kind != "register" {
                return tryOfflineLogin(kind: kind, username: username, password: password, key: key)
            }
            return false
        }
        guard let ch = ch, let chId = ch["challengeId"] as? String, let chPayload = ch["payload"] as? String else { return false }

        let opData = (try? JSONSerialization.data(withJSONObject: [
            "type": kind == "license" ? "license" : "user",
            "owner_id": ownerId, "secret": secret, "app_name": name, "version": version,
            "hwid": getHWID(), "pc_name": ProcessInfo.processInfo.hostName,
            "username": username, "password": password, "license_key": key
        ])) ?? Data()
        let opRaw = String(data: opData, encoding: .utf8) ?? "{}"

        struct ChProof: Encodable { let challenge: String; let operation: String }
        let enc = JSONEncoder(); enc.outputFormatting = [.withoutEscapingSlashes]
        guard let proof = try? enc.encode(ChProof(challenge: chPayload, operation: opRaw)),
              let sig = try? privateKey.signature(for: proof) else { return false }

        let authBody = (try? JSONSerialization.data(withJSONObject: [
            "challengeId": chId, "operationPayload": opRaw, "signature": sig.base64EncodedString()
        ])) ?? Data()
        let route = kind == "register" ? "\(Self.apiPrefix)/register" : "\(Self.apiPrefix)/login"
        let (ok2, d) = await sendSigned(path: route, bodyData: authBody, authenticated: false)
        guard ok2, let d = d else { return false }

        token = (d["token"] as? String) ?? ""
        sessionId = (d["sessionId"] as? String) ?? ""
        appId = (d["application"] as? String) ?? appId
        devMessage = (d["devMessage"] as? String) ?? ""
        serverVersion = (d["appVersion"] as? String) ?? ""
        if let dl = d["accessDeadline"] as? String {
            let iso = ISO8601DateFormatter(); iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let dt = iso.date(from: dl) { deadlineMs = Int64(dt.timeIntervalSince1970 * 1000) }
        }
        if let hb = d["heartbeatSeconds"] as? Double { heartbeatSec = max(5.0, min(3600.0, hb)) }
        if let jt = d["jitterSeconds"] as? Double { jitterSec = max(0.0, min(15.0, jt)) }
        applyUser(d)
        identitySnapshot = ["identityId": identityId, "identity": d["identity"] ?? [:]]

        let ck = kind == "license" ? "license" : "user"
        let sec = ck == "user" ? password : key
        var saltBytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, 16, &saltBytes)
        let salt = Data(saltBytes)
        credKind = ck
        credSalt = salt.base64EncodedString()
        credVerifier = Self.pbkdf2Sha256B64(sec, salt: salt, iterations: 120_000)
        slot = slotOf(kind: ck, val: ck == "user" ? username : key)
        offlineSession = false
        startHeartbeat()
        return true
    }

    public func login(username: String, password: String) async -> Bool { await authCore(kind: "user", username: username, password: password) }
    public func license(key: String) async -> Bool { await authCore(kind: "license", key: key) }
    public func register(username: String, password: String, key: String) async -> Bool { await authCore(kind: "register", username: username, password: key) }
    public func checkSession() async -> Bool {
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/session/check", bodyData: Data("{}".utf8), authenticated: true)
        if ok, let d = d {
            if let dl = d["accessDeadline"] as? String {
                let iso = ISO8601DateFormatter(); iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                if let dt = iso.date(from: dl) { deadlineMs = Int64(dt.timeIntervalSince1970 * 1000) }
            }
            applyUser(d)
        }
        return ok
    }
    public func getVariable(_ varName: String) async -> String? {
        let body = (try? JSONSerialization.data(withJSONObject: ["name": varName])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/data/get", bodyData: body, authenticated: true)
        return ok ? (d?["value"] as? String) : nil
    }
    public func getMetadata(_ key: String? = nil) async -> Any? {
        let obj: [String: Any] = (key != nil && !key!.isEmpty) ? ["key": key!] : [:]
        let body = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8)
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/metadata/get", bodyData: body, authenticated: true)
        guard ok, let d = d else { return nil }
        return (key != nil && !key!.isEmpty) ? d["value"] : d["items"]
    }
    public func getFlag(_ key: String, defaultValue: Bool = false) async -> Bool {
        let body = (try? JSONSerialization.data(withJSONObject: ["key": key])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/flags/check", bodyData: body, authenticated: true)
        return (ok && d?["enabled"] as? Bool != nil) ? (d?["enabled"] as! Bool) : defaultValue
    }
    public func getSignedScript(_ name: String) async -> (runtime: String, content: String)? {
        let body = (try? JSONSerialization.data(withJSONObject: ["name": name])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/scripts/get", bodyData: body, authenticated: true)
        guard ok, let d = d,
              let sp = d["signedPayload"] as? String,
              let sigB64 = d["signature"] as? String,
              let sig = Data(base64Encoded: sigB64),
              let claims = try? JSONSerialization.jsonObject(with: Data(sp.utf8)) as? [String: Any],
              let kid = claims["keyId"] as? String,
              let pub = responseKeys[kid],
              pub.isValidSignature(sig, for: Data(sp.utf8)) else {
            response = AuthResponse(success: false, message: "Signed script verification failed.", code: "SCRIPT_INVALID")
            return nil
        }
        let content = (d["content"] as? String) ?? ""
        let csha = Self.sha256Hex(Data(content.utf8))
        guard (claims["type"] as? String) == "legitauth.script.v1",
              (claims["name"] as? String) == name,
              (claims["sha256"] as? String) == csha,
              appId.isEmpty || (claims["appId"] as? String) == appId else {
            response = AuthResponse(success: false, message: "Signed script claim mismatch.", code: "SCRIPT_INVALID")
            return nil
        }
        let rt = (claims["runtime"] as? String) ?? (d["runtime"] as? String) ?? "text"
        return (rt, content)
    }
    public func changePassword(currentPassword: String, newPassword: String) async -> Bool {
        let body = (try? JSONSerialization.data(withJSONObject: ["currentPassword": currentPassword, "newPassword": newPassword])) ?? Data()
        let (ok, _) = await sendSigned(path: "\(Self.apiPrefix)/account/password", bodyData: body, authenticated: true)
        if ok && credKind == "user" {
            var sb = [UInt8](repeating: 0, count: 16); _ = SecRandomCopyBytes(kSecRandomDefault, 16, &sb)
            let salt = Data(sb)
            credSalt = salt.base64EncodedString()
            credVerifier = Self.pbkdf2Sha256B64(newPassword, salt: salt, iterations: 120_000)
        }
        return ok
    }
    public func checkUpdate() async -> [String: Any]? {
        let body = (try? JSONSerialization.data(withJSONObject: [
            "owner_id": ownerId, "secret": secret, "app_name": name, "version": version
        ])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/update/check", bodyData: body, authenticated: false)
        return ok ? d : nil
    }
    public func deviceStart() async -> [String: Any]? {
        let body = (try? JSONSerialization.data(withJSONObject: [
            "owner_id": ownerId, "secret": secret, "app_name": name, "hwid": getHWID(), "installationPublicKey": publicPem
        ])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/device/start", bodyData: body, authenticated: false)
        return ok ? d : nil
    }
    public func devicePoll(_ deviceCode: String) async -> Bool {
        struct PollProof: Encodable { let action: String; let deviceCode: String }
        let enc = JSONEncoder(); enc.outputFormatting = [.withoutEscapingSlashes]
        guard let proof = try? enc.encode(PollProof(action: "devicePoll", deviceCode: deviceCode)),
              let sig = try? privateKey.signature(for: proof) else { return false }
        let body = (try? JSONSerialization.data(withJSONObject: [
            "deviceCode": deviceCode, "signature": sig.base64EncodedString()
        ])) ?? Data()
        let (ok, d) = await sendSigned(path: "\(Self.apiPrefix)/device/poll", bodyData: body, authenticated: false)
        if ok, let d = d, (d["status"] as? String) == "approved", let tok = d["token"] as? String, !tok.isEmpty {
            token = tok
            sessionId = (d["sessionId"] as? String) ?? ""
            appId = (d["application"] as? String) ?? appId
            devMessage = (d["devMessage"] as? String) ?? ""
            serverVersion = (d["appVersion"] as? String) ?? ""
            applyUser(d)
            identitySnapshot = ["identityId": identityId, "identity": d["identity"] ?? [:]]
            offlineSession = false
            startHeartbeat()
            return true
        }
        return false
    }
    public func log(_ message: String) async {
        let body = (try? JSONSerialization.data(withJSONObject: ["message": message])) ?? Data()
        _ = await sendSigned(path: "\(Self.apiPrefix)/logs/add", bodyData: body, authenticated: true)
    }
    public func saveCredentials(username: String, password: String = "") -> Bool {
        let key = "legitauth.v3.creds.\(Self.sha256Hex(Data("\(apiUrl)\n\(ownerId)\n\(name)".utf8)))"
        guard let raw = try? JSONSerialization.data(withJSONObject: ["username": username, "password": password]) else { return false }
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: key, kSecAttrService as String: "LegitAuth"]
        SecItemDelete(q as CFDictionary)
        var add = q; add[kSecValueData as String] = raw
        if SecItemAdd(add as CFDictionary, nil) == errSecSuccess { return true }
        UserDefaults.standard.set(raw, forKey: key)
        return true
    }
    public func loadCredentials() -> (username: String, password: String)? {
        let key = "legitauth.v3.creds.\(Self.sha256Hex(Data("\(apiUrl)\n\(ownerId)\n\(name)".utf8)))"
        var rawData: Data? = nil
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: key, kSecAttrService as String: "LegitAuth", kSecReturnData as String: true]
        var ref: CFTypeRef?
        if SecItemCopyMatching(q as CFDictionary, &ref) == errSecSuccess { rawData = ref as? Data }
        if rawData == nil { rawData = UserDefaults.standard.data(forKey: key) }
        guard let d = rawData, let obj = try? JSONSerialization.jsonObject(with: d) as? [String: String], let u = obj["username"] else { return nil }
        return (u, obj["password"] ?? "")
    }
    public func saveOffline() async -> Bool {
        guard !token.isEmpty && !credKind.isEmpty else { return false }
        let (ok, ch) = await sendSigned(path: "\(Self.apiPrefix)/offline/challenge", bodyData: Data("{}".utf8), authenticated: true)
        guard ok, let ch = ch, let chId = ch["challengeId"] as? String, let payload = ch["payload"] as? String else { return false }
        struct OffOp: Encodable { let action: String; let sessionId: String }
        struct OffProof: Encodable { let challenge: String; let operation: String }
        let enc = JSONEncoder(); enc.outputFormatting = [.withoutEscapingSlashes]
        guard let opData = try? enc.encode(OffOp(action: "offlinePermit", sessionId: sessionId)),
              let opStr = String(data: opData, encoding: .utf8),
              let proof = try? enc.encode(OffProof(challenge: payload, operation: opStr)),
              let sig = try? privateKey.signature(for: proof) else { return false }
        let body = (try? JSONSerialization.data(withJSONObject: ["challengeId": chId, "signature": sig.base64EncodedString()])) ?? Data()
        let (ok2, permit) = await sendSigned(path: "\(Self.apiPrefix)/offline/permit", bodyData: body, authenticated: true)
        guard ok2, let permit = permit else { return false }
        let wall = Int64(Date().timeIntervalSince1970 * 1000)
        let rec: [String: Any] = [
            "appId": appId, "identityId": identityId, "kind": credKind, "salt": credSalt,
            "verifier": credVerifier, "iterations": 120_000, "permit": permit,
            "trustedTime": trustedNowMs(), "localTime": wall, "user": identitySnapshot
        ]
        guard validOfflineRecord(rec), let data = try? JSONSerialization.data(withJSONObject: rec) else { return false }
        UserDefaults.standard.set(data, forKey: "legitauth.v3.offline.\(slot)")
        return true
    }
    private func validOfflineRecord(_ rec: [String: Any]?) -> Bool {
        guard let rec = rec else { return false }
        let wall = Int64(Date().timeIntervalSince1970 * 1000)
        guard wall >= anchorWallMs && wall >= ((rec["localTime"] as? Int64) ?? 0),
              let permit = rec["permit"] as? [String: Any],
              let sp = permit["signedPayload"] as? String,
              let sigB64 = permit["signature"] as? String,
              let sig = Data(base64Encoded: sigB64),
              let claims = try? JSONSerialization.jsonObject(with: Data(sp.utf8)) as? [String: Any],
              let kid = claims["keyId"] as? String,
              let pub = responseKeys[kid],
              pub.isValidSignature(sig, for: Data(sp.utf8)) else { return false }
        let tr = (rec["trustedTime"] as? Int64) ?? 0
        let loc = (rec["localTime"] as? Int64) ?? 0
        let recNow = serverEpochMs == 0 ? (tr + wall - loc) : trustedNowMs()
        let issued = (claims["issuedAt"] as? Int64) ?? 0
        let expires = (claims["expiresAt"] as? Int64) ?? 0
        return (claims["type"] as? String) == "legitauth.offline.v1" &&
            (claims["appId"] as? String) == (rec["appId"] as? String) &&
            (claims["subjectId"] as? String) == (rec["identityId"] as? String) &&
            (claims["installationKeyHash"] as? String) == installationHash &&
            recNow + 5000 >= issued && recNow < expires
    }
    private func tryOfflineLogin(kind: String, username: String, password: String, key: String) -> Bool {
        let s = slotOf(kind: kind, val: kind == "user" ? username : key)
        guard let data = UserDefaults.standard.data(forKey: "legitauth.v3.offline.\(s)"),
              let rec = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              validOfflineRecord(rec),
              let saltB64 = rec["salt"] as? String,
              let salt = Data(base64Encoded: saltB64) else { return false }
        let sec = kind == "user" ? password : key
        let iters = (rec["iterations"] as? Int) ?? 60_000
        let actual = Self.pbkdf2Sha256B64(sec, salt: salt, iterations: iters)
        guard actual == (rec["verifier"] as? String) else {
            response = AuthResponse(success: false, message: "Incorrect offline credentials.", code: "INVALID_CREDENTIALS")
            return false
        }
        slot = s; offlineRecord = rec; offlineSession = true
        if let u = rec["user"] as? [String: Any] { applyUser(u) }
        response = AuthResponse(success: true, message: "Signed in offline.", code: "OFFLINE_ACCESS")
        return true
    }
    public func logout() async {
        hbTask?.cancel(); hbTask = nil
        if !token.isEmpty { _ = await sendSigned(path: "\(Self.apiPrefix)/session/logout", bodyData: Data("{}".utf8), authenticated: true) }
        token = ""; sessionId = ""; deadlineMs = 0; offlineSession = false; userData = UserData()
    }
}
