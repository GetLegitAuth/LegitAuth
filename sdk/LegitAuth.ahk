; ============================================================================
; 🛡️ LegitAuth Official AutoHotkey (AHK) SDK (v2.5)
; Automation Scripts • Gaming Macros • Key Licensing Protection
; Dual-Engine Compatible (AutoHotkey v1.1+ & v2.0+) • WinHTTP COM Object
; ============================================================================

class LegitAuthApp {
    Name := ""
    OwnerID := ""
    Secret := ""
    Version := "1.0.0"
    ApiURL := "https://legitauth.site/api/client"
    Username := ""
    ExpiresAt := ""
    HWID := ""
    ResponseSuccess := false
    ResponseMessage := ""

    __New(name, ownerId, secret, version := "1.0.0") {
        this.Name := name
        this.OwnerID := ownerId
        this.Secret := secret
        this.Version := version
        this.HWID := this.GetHWID()
        this.ResponseSuccess := true
        this.ResponseMessage := "Initialized Successfully"
    }

    GetHWID() {
        RegRead, guid, HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography, MachineGuid
        if (!guid) {
            guid := A_ComputerName . "_" . A_UserName
        }
        return guid
    }

    PostRequest(endpoint, payloadJson) {
        url := RTrim(this.ApiURL, "/") . endpoint
        try {
            http := ComObjCreate("WinHttp.WinHttpRequest.5.1")
            http.Open("POST", url, true)
            http.SetRequestHeader("Content-Type", "application/json")
            http.SetRequestHeader("User-Agent", "LegitAuth-AHK/2.5")
            http.Send(payloadJson)
            http.WaitForResponse(10)

            status := http.Status
            body := http.ResponseText

            if (InStr(body, """success"":true") || InStr(body, """success"": true")) {
                this.ResponseSuccess := true
                this.ResponseMessage := "Action completed successfully"
                return true
            } else {
                this.ResponseSuccess := false
                this.ResponseMessage := "Authentication rejected: " . body
                return false
            }
        } catch e {
            this.ResponseSuccess := false
            this.ResponseMessage := "Network error connecting to LegitAuth server"
            return false
        }
    }

    Login(username, password) {
        json := "{""owner_id"":""" . this.OwnerID . """,""secret"":""" . this.Secret . """,""app_name"":""" . this.Name . """,""username"":""" . username . """,""password"":""" . password . """,""hwid"":""" . this.HWID . """}"
        res := this.PostRequest("/login", json)
        if (res) {
            this.Username := username
        }
        return res
    }

    License(key) {
        json := "{""owner_id"":""" . this.OwnerID . """,""secret"":""" . this.Secret . """,""app_name"":""" . this.Name . """,""license_key"":""" . key . """,""hwid"":""" . this.HWID . """}"
        res := this.PostRequest("/login", json)
        return res
    }

    Register(username, password, key) {
        json := "{""owner_id"":""" . this.OwnerID . """,""secret"":""" . this.Secret . """,""app_name"":""" . this.Name . """,""username"":""" . username . """,""password"":""" . password . """,""license_key"":""" . key . """,""hwid"":""" . this.HWID . """}"
        res := this.PostRequest("/register", json)
        return res
    }

    CheckSession() {
        json := "{""owner_id"":""" . this.OwnerID . """,""secret"":""" . this.Secret . """,""app_name"":""" . this.Name . """,""username"":""" . this.Username . """,""hwid"":""" . this.HWID . """}"
        return this.PostRequest("/session-check", json)
    }

    Log(message) {
        json := "{""owner_id"":""" . this.OwnerID . """,""secret"":""" . this.Secret . """,""app_name"":""" . this.Name . """,""username"":""" . this.Username . """,""message"":""" . message . """}"
        this.PostRequest("/log", json)
    }
}
