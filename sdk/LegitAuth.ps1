<#
============================================================================
🛡️ LegitAuth Official PowerShell Module SDK (v2.5)
Windows Sysadmin • IT Automation • Script & Tool Licensing Engine
Compatible with PowerShell 5.1, 7.0+ Core (Cross-Platform)
============================================================================
#>

class LegitAuthUserData {
    [string]$Username = ""
    [string]$ExpiresAt = ""
    [string]$HWID = ""
    [string]$Rank = "Member"
    [string]$IP = ""
}

class LegitAuthResponse {
    [bool]$Success = $false
    [string]$Message = ""
}

class LegitAuthApp {
    [string]$Name
    [string]$OwnerID
    [string]$Secret
    [string]$Version
    [string]$ApiURL
    [LegitAuthUserData]$UserData
    [LegitAuthResponse]$Response

    LegitAuthApp([string]$name, [string]$ownerID, [string]$secret, [string]$version = "1.0.0", [string]$apiURL = "https://legitauth.site/api/client") {
        $this.Name = $name
        $this.OwnerID = $ownerID
        $this.Secret = $secret
        $this.Version = $version
        $this.ApiURL = $apiURL.TrimEnd('/')
        $this.UserData = [LegitAuthUserData]::new()
        $this.Response = [LegitAuthResponse]::new()
        $this.Response.Success = $true
        $this.Response.Message = "Initialized Successfully"
    }

    [string] GetHWID() {
        try {
            $guid = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -ErrorAction SilentlyContinue).MachineGuid
            if ($guid) {
                $sha = [System.Security.Cryptography.SHA256]::Create()
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($guid)
                $hash = $sha.ComputeHash($bytes)
                return ($hash | ForEach-Object { "{0:x2}" -f $_ }) -join ""
            }
        } catch {}
        return "FALLBACK_PS_HWID_" + $env:COMPUTERNAME
    }

    [bool] PostRequest([string]$endpoint, [hashtable]$payload) {
        $url = "$($this.ApiURL)$endpoint"
        $json = $payload | ConvertTo-Json -Compress

        try {
            $res = Invoke-RestMethod -Uri $url -Method Post -Body $json -ContentType "application/json" -UserAgent "LegitAuth-PowerShell/2.5" -TimeoutSec 10 -ErrorAction Stop
            
            if ($res.success -eq $true) {
                $this.Response.Success = $true
                $this.Response.Message = if ($res.message) { $res.message } else { "Action completed successfully" }
                if ($res.user) {
                    $this.UserData.Username = if ($res.user.username) { $res.user.username } else { $payload.username }
                    $this.UserData.ExpiresAt = if ($res.user.expires_at) { $res.user.expires_at } else { "Lifetime" }
                    $this.UserData.HWID = if ($res.user.hwid) { $res.user.hwid } else { $payload.hwid }
                }
                return $true
            } else {
                $this.Response.Success = $false
                $this.Response.Message = if ($res.message) { $res.message } elseif ($res.detail) { $res.detail } else { "Verification rejected" }
                return $false
            }
        } catch {
            $this.Response.Success = $false
            $this.Response.Message = "Connection failed: $($_.Exception.Message)"
            return $false
        }
    }

    [bool] Login([string]$username, [string]$password) {
        $payload = @{
            owner_id = $this.OwnerID
            secret   = $this.Secret
            app_name = $this.Name
            username = $username
            password = $password
            hwid     = $this.GetHWID()
        }
        return $this.PostRequest("/login", $payload)
    }

    [bool] License([string]$key) {
        $payload = @{
            owner_id    = $this.OwnerID
            secret      = $this.Secret
            app_name    = $this.Name
            license_key = $key
            hwid        = $this.GetHWID()
        }
        return $this.PostRequest("/login", $payload)
    }

    [bool] Register([string]$username, [string]$password, [string]$key) {
        $payload = @{
            owner_id    = $this.OwnerID
            secret      = $this.Secret
            app_name    = $this.Name
            username    = $username
            password    = $password
            license_key = $key
            hwid        = $this.GetHWID()
        }
        return $this.PostRequest("/register", $payload)
    }

    [bool] CheckSession() {
        $payload = @{
            owner_id = $this.OwnerID
            secret   = $this.Secret
            app_name = $this.Name
            username = $this.UserData.Username
            hwid     = $this.GetHWID()
        }
        return $this.PostRequest("/session-check", $payload)
    }

    [void] Log([string]$message) {
        $payload = @{
            owner_id = $this.OwnerID
            secret   = $this.Secret
            app_name = $this.Name
            username = $this.UserData.Username
            message  = $message
        }
        $null = $this.PostRequest("/log", $payload)
    }
}
