// ============================================================================
// 🛡️ LegitAuth Official Swift SDK (v2.5)
// Native iOS, iPadOS & macOS Licensing & Cryptographic User Auth
// Swift 5.7+ • Async/Await • URLSession • Zero External Dependencies
// ============================================================================

import Foundation

public struct UserData: Codable {
    public var username: String = ""
    public var expires_at: String = ""
    public var hwid: String = ""
    public var rank: String = "Member"
    public var ip: String = ""
}

public struct AuthResponse {
    public var success: Bool = false
    public var message: String = ""
}

public class LegitAuthApp {
    public let name: String
    public let ownerId: String
    public let secret: String
    public let version: String
    public let apiUrl: String
    public var userData: UserData = UserData()
    public var response: AuthResponse = AuthResponse(success: true, message: "Initialized Successfully")

    public init(name: String, ownerId: String, secret: String, version: String = "1.0.0", apiUrl: String = "https://legitauth.site/api/client") {
        self.name = name
        self.ownerId = ownerId
        self.secret = secret
        self.version = version
        self.apiUrl = apiUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    public func getHWID() -> String {
        #if os(macOS)
        let matchingDict = IOServiceMatching("IOPlatformExpertDevice")
        let service = IOServiceGetMatchingService(kIOMainPortDefault, matchingDict)
        if service != 0 {
            if let prop = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0).takeRetainedValue() as? String {
                IOObjectRelease(service)
                return prop
            }
            IOObjectRelease(service)
        }
        #endif
        return UUID().uuidString
    }

    private func post(endpoint: String, payload: [String: String]) async -> Bool {
        guard let url = URL(string: "\(self.apiUrl)\(endpoint)") else {
            self.response = AuthResponse(success: false, message: "Invalid URL")
            return false
        }

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("LegitAuth-Swift/2.5", forHTTPHeaderField: "User-Agent")

        do {
            req.httpBody = try JSONSerialization.data(withJSONObject: payload, options: [])
            let (data, _) = try await URLSession.shared.data(for: req)
            
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                let success = (json["success"] as? Bool) ?? false
                let msg = (json["message"] as? String) ?? ((json["detail"] as? String) ?? "Unknown server response")
                
                self.response = AuthResponse(success: success, message: msg)
                
                if success {
                    if let user = json["user"] as? [String: Any] {
                        self.userData.username = (user["username"] as? String) ?? (payload["username"] ?? "")
                        self.userData.expires_at = (user["expires_at"] as? String) ?? "Lifetime"
                        self.userData.hwid = (user["hwid"] as? String) ?? (payload["hwid"] ?? "")
                    }
                    return true
                }
            }
        } catch {
            self.response = AuthResponse(success: false, message: error.localizedDescription)
        }
        return false
    }

    public func login(username: String, password: String) async -> Bool {
        let payload: [String: String] = [
            "owner_id": self.ownerId,
            "secret": self.secret,
            "app_name": self.name,
            "username": username,
            "password": password,
            "hwid": self.getHWID()
        ]
        return await self.post(endpoint: "/login", payload: payload)
    }

    public func license(key: String) async -> Bool {
        let payload: [String: String] = [
            "owner_id": self.ownerId,
            "secret": self.secret,
            "app_name": self.name,
            "license_key": key,
            "hwid": self.getHWID()
        ]
        return await self.post(endpoint: "/login", payload: payload)
    }

    public func register(username: String, password: String, key: String) async -> Bool {
        let payload: [String: String] = [
            "owner_id": self.ownerId,
            "secret": self.secret,
            "app_name": self.name,
            "username": username,
            "password": password,
            "license_key": key,
            "hwid": self.getHWID()
        ]
        return await self.post(endpoint: "/register", payload: payload)
    }

    public func checkSession() async -> Bool {
        let payload: [String: String] = [
            "owner_id": self.ownerId,
            "secret": self.secret,
            "app_name": self.name,
            "username": self.userData.username,
            "hwid": self.getHWID()
        ]
        return await self.post(endpoint: "/session-check", payload: payload)
    }
}
