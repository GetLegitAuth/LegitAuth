@echo off
:: ============================================================================
:: LegitAuth Official Windows Batch SDK (Ed25519 Cryptographic Edition)
:: Native Windows Command Prompt (.bat / .cmd) with Ed25519 Verification
:: Strong HWID (SID+SMBIOS+GUID) - DPAPI Credentials & Offline (120k PBKDF2)
:: Enterprise Actions: login, license, register, var, metadata, flag, script, update, device
:: ============================================================================
setlocal enabledelayedexpansion

:: --- APPLICATION CREDENTIALS (FROM YOUR CREATOR DASHBOARD) ---
if "%APP_NAME%"=="" set "APP_NAME=MyConsoleTool"
if "%OWNER_ID%"=="" set "OWNER_ID=1"
if "%APP_SECRET%"=="" set "APP_SECRET=your_app_secret_here"
if "%APP_VERSION%"=="" set "APP_VERSION=1.0.0"
if "%API_URL%"=="" set "API_URL=https://legitauth.site"

set "LA_PINNED_KEY_ID=__LEGITAUTH_ED25519_KEY_ID__"
set "LA_PINNED_PUBLIC_PEM=__LEGITAUTH_ED25519_PUBLIC_PEM__"

if not "%LA_ACTION%"=="" goto :RUN_ENGINE

cls
echo =======================================================
echo     %APP_NAME% - LegitAuth Ed25519 Enterprise System
echo =======================================================
echo [1] Login with Username and Password
echo [2] Login with Single-Use License Key
echo [3] Register New Account
echo =======================================================
set /p "CHOICE=Select an option (1-3): "

if "%CHOICE%"=="1" goto :DO_LOGIN
if "%CHOICE%"=="2" goto :DO_LICENSE
if "%CHOICE%"=="3" goto :DO_REGISTER
goto :EOF

:DO_LOGIN
set /p "LA_USER=Enter Username: "
set /p "LA_PASS=Enter Password: "
set "LA_ACTION=login"
goto :RUN_ENGINE

:DO_LICENSE
set /p "LA_KEY=Enter License Key: "
set "LA_ACTION=license"
goto :RUN_ENGINE

:DO_REGISTER
set /p "LA_USER=Enter New Username: "
set /p "LA_PASS=Enter New Password: "
set /p "LA_KEY=Enter License Key: "
set "LA_ACTION=register"
goto :RUN_ENGINE

:RUN_ENGINE
set "LA_APP_NAME=%APP_NAME%"
set "LA_OWNER_ID=%OWNER_ID%"
set "LA_SECRET=%APP_SECRET%"
set "LA_VERSION=%APP_VERSION%"
set "LA_API_URL=%API_URL%"
set "LA_SELF_PATH=%~f0"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$raw = [System.IO.File]::ReadAllText($env:LA_SELF_PATH, [System.Text.Encoding]::UTF8); $m = '::___PS_' + 'ENGINE___'; $idx = $raw.IndexOf($m); $script = $raw.Substring($idx + $m.Length); Invoke-Expression $script"
set "AUTH_RC=%ERRORLEVEL%"

if %AUTH_RC% equ 0 (
    echo.
    echo [SUCCESS] Ed25519 Verification Passed! Welcome to %APP_NAME%!
    exit /b 0
) else (
    echo.
    echo [ERROR] Authentication rejected or signature check failed.
    exit /b 1
)

::___PS_ENGINE___
$ErrorActionPreference = 'Stop'
$cs = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

public static class BatEd25519
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    private static readonly BigInteger D;
    private static readonly BigInteger I;
    private static readonly Pt B;
    private static readonly byte[] Spki = new byte[] { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
    private struct Pt { public BigInteger X, Y, Z, T; public Pt(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; } }
    static BatEd25519() {
        D = Mod(-121665 * ModInv(121666, P)); I = BigInteger.ModPow(2, (P - 1) >> 2, P);
        BigInteger by = Mod(4 * ModInv(5, P)); BigInteger bx = RecoverX(by, 0); B = new Pt(bx, by, 1, Mod(bx * by));
        try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288 | SecurityProtocolType.Tls12; ServicePointManager.DefaultConnectionLimit = 64; ServicePointManager.Expect100Continue = false; } catch { }
    }
    public static string Sha256Hex(string s) { using (var sh = SHA256.Create()) return BitConverter.ToString(sh.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""))).Replace("-", "").ToLowerInvariant(); }
    public static string RandHex(int n) { byte[] b = new byte[n]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
    public static byte[] RandBytes(int n) { byte[] b = new byte[n]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); return b; }
    private static byte[] Sha512(byte[] a, byte[] b = null, byte[] c = null) {
        using (var sh = SHA512.Create()) {
            if (a != null) sh.TransformBlock(a, 0, a.Length, null, 0);
            if (b != null) sh.TransformBlock(b, 0, b.Length, null, 0);
            if (c != null) sh.TransformBlock(c, 0, c.Length, null, 0);
            sh.TransformFinalBlock(new byte[0], 0, 0); return sh.Hash;
        }
    }
    public static string PubPem(byte[] seed) {
        byte[] h = Sha512(seed); BigInteger a = Clamp(h); byte[] p32 = Enc(Mult(B, a));
        byte[] d = new byte[44]; Buffer.BlockCopy(Spki, 0, d, 0, 12); Buffer.BlockCopy(p32, 0, d, 12, 32);
        return "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(d) + "\n-----END PUBLIC KEY-----\n";
    }
    public static string KeyId(string pem) {
        string bd = pem.Replace("-----BEGIN PUBLIC KEY-----", "").Replace("-----END PUBLIC KEY-----", "").Replace("\r", "").Replace("\n", "").Trim();
        using (var sh = SHA256.Create()) return BitConverter.ToString(sh.ComputeHash(Convert.FromBase64String(bd))).Replace("-", "").ToLowerInvariant();
    }
    public static string Sign(byte[] seed, string m) {
        byte[] msg = Encoding.UTF8.GetBytes(m ?? ""), h = Sha512(seed); BigInteger a = Clamp(h);
        byte[] pf = new byte[32]; Buffer.BlockCopy(h, 32, pf, 0, 32); byte[] p32 = Enc(Mult(B, a));
        BigInteger r = FromLe(Sha512(pf, msg)) % L; byte[] rE = Enc(Mult(B, r));
        BigInteger k = FromLe(Sha512(rE, p32, msg)) % L, s = (r + k * a) % L;
        byte[] sig = new byte[64]; Buffer.BlockCopy(rE, 0, sig, 0, 32); Buffer.BlockCopy(ToLe(s), 0, sig, 32, 32);
        return Convert.ToBase64String(sig);
    }
    public static bool Verify(string pem, string m, string sigB64) {
        try {
            string bd = pem.Replace("-----BEGIN PUBLIC KEY-----", "").Replace("-----END PUBLIC KEY-----", "").Replace("\r", "").Replace("\n", "").Trim();
            byte[] der = Convert.FromBase64String(bd); if (der.Length != 44) return false;
            byte[] p32 = new byte[32]; Buffer.BlockCopy(der, 12, p32, 0, 32);
            byte[] sig = Convert.FromBase64String(sigB64.Trim()); if (sig.Length != 64) return false;
            byte[] rB = new byte[32], sB = new byte[32]; Buffer.BlockCopy(sig, 0, rB, 0, 32); Buffer.BlockCopy(sig, 32, sB, 0, 32);
            BigInteger s = FromLe(sB); if (s >= L) return false;
            Pt A, R; if (!Dec(p32, out A) || !Dec(rB, out R)) return false;
            BigInteger h = FromLe(Sha512(rB, p32, Encoding.UTF8.GetBytes(m ?? ""))) % L;
            return Eq(Mult(B, s), Add(R, Mult(A, h)));
        } catch { return false; }
    }
    public static string HashSecret(string secret, string saltB64, int iterations) {
        int rounds = iterations > 0 ? iterations : 120000;
        byte[] salt = Convert.FromBase64String(saltB64), pw = Encoding.UTF8.GetBytes(secret ?? ""), blk = new byte[salt.Length + 4];
        Buffer.BlockCopy(salt, 0, blk, 0, salt.Length); blk[salt.Length + 3] = 1;
        using (var hm = new HMACSHA256(pw)) {
            byte[] u = hm.ComputeHash(blk), acc = (byte[])u.Clone();
            for (int i = 1; i < rounds; i++) { u = hm.ComputeHash(u); for (int j = 0; j < acc.Length; j++) acc[j] ^= u[j]; }
            return Convert.ToBase64String(acc);
        }
    }
    [StructLayout(LayoutKind.Sequential)] private struct DATA_BLOB { public int cbData; public IntPtr pbData; }
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)] private static extern bool CryptProtectData(ref DATA_BLOB pIn, string d, ref DATA_BLOB pEnt, IntPtr r1, IntPtr r2, int f, ref DATA_BLOB pOut);
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)] private static extern bool CryptUnprotectData(ref DATA_BLOB pIn, IntPtr d, ref DATA_BLOB pEnt, IntPtr r1, IntPtr r2, int f, ref DATA_BLOB pOut);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr m);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint GetSystemFirmwareTable(uint p, uint id, byte[] b, uint s);
    public static void DpapiSave(string path, string key, string val) {
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        byte[] raw = Encoding.UTF8.GetBytes(val), ent = Encoding.UTF8.GetBytes(key);
        DATA_BLOB ib = new DATA_BLOB(), eb = new DATA_BLOB(), ob = new DATA_BLOB();
        GCHandle hi = GCHandle.Alloc(raw, GCHandleType.Pinned), he = GCHandle.Alloc(ent, GCHandleType.Pinned);
        try {
            ib.cbData = raw.Length; ib.pbData = hi.AddrOfPinnedObject(); eb.cbData = ent.Length; eb.pbData = he.AddrOfPinnedObject();
            if (CryptProtectData(ref ib, "LegitAuth", ref eb, IntPtr.Zero, IntPtr.Zero, 1, ref ob)) {
                byte[] c = new byte[ob.cbData]; Marshal.Copy(ob.pbData, c, 0, ob.cbData); File.WriteAllBytes(path, c);
            }
        } finally { if (hi.IsAllocated) hi.Free(); if (he.IsAllocated) he.Free(); if (ob.pbData != IntPtr.Zero) LocalFree(ob.pbData); }
    }
    public static string DpapiLoad(string path, string key) {
        if (!File.Exists(path)) return null;
        byte[] c = File.ReadAllBytes(path), ent = Encoding.UTF8.GetBytes(key);
        DATA_BLOB ib = new DATA_BLOB(), eb = new DATA_BLOB(), ob = new DATA_BLOB();
        GCHandle hi = GCHandle.Alloc(c, GCHandleType.Pinned), he = GCHandle.Alloc(ent, GCHandleType.Pinned);
        try {
            ib.cbData = c.Length; ib.pbData = hi.AddrOfPinnedObject(); eb.cbData = ent.Length; eb.pbData = he.AddrOfPinnedObject();
            if (!CryptUnprotectData(ref ib, IntPtr.Zero, ref eb, IntPtr.Zero, IntPtr.Zero, 1, ref ob)) return null;
            byte[] p = new byte[ob.cbData]; Marshal.Copy(ob.pbData, p, 0, ob.cbData); return Encoding.UTF8.GetString(p);
        } finally { if (hi.IsAllocated) hi.Free(); if (he.IsAllocated) he.Free(); if (ob.pbData != IntPtr.Zero) LocalFree(ob.pbData); }
    }
    public static string StrongHWID(string guid, string fallbackName) {
        var parts = new List<string>();
        if (!string.IsNullOrEmpty(guid)) parts.Add(guid.Trim());
        try { var id = WindowsIdentity.GetCurrent(); if (id != null && id.User != null) parts.Add(id.User.Value); } catch { }
        try {
            uint sz = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
            if (sz > 8 && sz <= 65536) {
                byte[] sm = new byte[sz];
                if (GetSystemFirmwareTable(0x52534D42, 0, sm, sz) == sz) {
                    int i = 8, n = sm.Length;
                    while (i + 4 <= n) {
                        byte st = sm[i], sl = sm[i + 1]; if (sl < 4 || i + sl > n) break;
                        int j = i + sl; while (j + 1 < n && !(sm[j] == 0 && sm[j + 1] == 0)) j++;
                        var strs = new List<string>(); int cur = i + sl;
                        while (cur < j) { int z = cur; while (z < j && sm[z] != 0) z++; if (z > cur) strs.Add(Encoding.ASCII.GetString(sm, cur, z - cur).Trim()); cur = z + 1; }
                        if (st == 1 && sl >= 0x18) parts.Add("UUID:" + BitConverter.ToString(sm, i + 8, 16).Replace("-", "").ToLowerInvariant());
                        else if (st == 2 && sl >= 8) {
                            if (sm[i + 7] > 0 && sm[i + 7] <= strs.Count) parts.Add("MB_SER:" + strs[sm[i + 7] - 1]);
                            if (sm[i + 5] > 0 && sm[i + 5] <= strs.Count) parts.Add("MB_PROD:" + strs[sm[i + 5] - 1]);
                        }
                        if (st == 127) break; i = j + 2;
                    }
                }
            }
        } catch { }
        if (parts.Count == 0) parts.Add("FALLBACK_BAT_" + (fallbackName ?? ""));
        return Sha256Hex(string.Join("|", parts));
    }
    public static string Post(string url, string body, string[] hk, string[] hv, out int status) {
        status = 0; var req = (HttpWebRequest)WebRequest.Create(url); req.Method = "POST"; req.Timeout = 15000; req.KeepAlive = false; req.ContentType = "application/json";
        for (int i = 0; i < hk.Length; i++) req.Headers[hk[i]] = hv[i];
        byte[] d = Encoding.UTF8.GetBytes(body ?? "{}");
        using (var s = req.GetRequestStream()) s.Write(d, 0, d.Length);
        try { using (var r = (HttpWebResponse)req.GetResponse()) { status = (int)r.StatusCode; using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd(); } }
        catch (WebException ex) { if (ex.Response != null) { using (var hr = (HttpWebResponse)ex.Response) { status = (int)hr.StatusCode; using (var sr = new StreamReader(hr.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd(); } } return ""; }
    }
    public static string Get(string url, out int status) {
        status = 0; var req = (HttpWebRequest)WebRequest.Create(url); req.Method = "GET"; req.Timeout = 10000; req.KeepAlive = false;
        try { using (var r = (HttpWebResponse)req.GetResponse()) { status = (int)r.StatusCode; using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd(); } }
        catch { return ""; }
    }
    private static BigInteger Clamp(byte[] h) { byte[] k = new byte[32]; Buffer.BlockCopy(h, 0, k, 0, 32); k[0] &= 248; k[31] &= 127; k[31] |= 64; return FromLe(k); }
    private static BigInteger FromLe(byte[] d) { byte[] u = new byte[d.Length + 1]; Buffer.BlockCopy(d, 0, u, 0, d.Length); return new BigInteger(u); }
    private static byte[] ToLe(BigInteger v) { byte[] r = v.ToByteArray(), o = new byte[32]; Buffer.BlockCopy(r, 0, o, 0, Math.Min(32, r.Length)); return o; }
    private static BigInteger Mod(BigInteger x) { BigInteger r = x % P; return r.Sign < 0 ? r + P : r; }
    private static BigInteger ModInv(BigInteger a, BigInteger m) { return BigInteger.ModPow(a < 0 ? (a % m) + m : a, m - 2, m); }
    private static BigInteger RecoverX(BigInteger y, int sign) {
        BigInteger y2 = Mod(y * y), u = Mod(y2 - 1), v = Mod(D * y2 + 1), v3 = Mod(v * v * v), v7 = Mod(v3 * v3 * v);
        BigInteger c = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), (P - 5) >> 3, P)); BigInteger chk = Mod(v * c * c);
        if (chk == Mod(-u)) c = Mod(c * I); else if (chk != u) throw new Exception("pt");
        if ((c.IsEven ? 0 : 1) != sign) c = P - c; return c;
    }
    private static byte[] Enc(Pt p) { BigInteger zi = ModInv(p.Z, P), x = Mod(p.X * zi), y = Mod(p.Y * zi); byte[] o = ToLe(y); if (!x.IsEven) o[31] |= 0x80; return o; }
    private static bool Dec(byte[] e, out Pt p) { p = default(Pt); byte[] yc = (byte[])e.Clone(); int sg = (yc[31] >> 7) & 1; yc[31] &= 0x7F; BigInteger y = FromLe(yc); if (y >= P) return false; try { BigInteger x = RecoverX(y, sg); p = new Pt(x, y, 1, Mod(x * y)); return true; } catch { return false; } }
    private static Pt Dbl(Pt p) { BigInteger a = Mod(p.X * p.X), b = Mod(p.Y * p.Y), c = Mod(2 * p.Z * p.Z), h = Mod(a + b), xpy = Mod(p.X + p.Y), e = Mod(h - Mod(xpy * xpy)), g = Mod(a - b), f = Mod(c + g); return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
    private static Pt Add(Pt p, Pt q) { BigInteger a = Mod(Mod(p.Y - p.X) * Mod(q.Y - q.X)), b = Mod(Mod(p.Y + p.X) * Mod(q.Y + q.X)), c = Mod(p.T * 2 * D * q.T), d = Mod(p.Z * 2 * q.Z), e = Mod(b - a), f = Mod(d - c), g = Mod(d + c), h = Mod(b + a); return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
    private static Pt Mult(Pt q, BigInteger k) { Pt r = new Pt(0, 1, 1, 0), c = q; while (k > 0) { if (!k.IsEven) r = Add(r, c); c = Dbl(c); k >>= 1; } return r; }
    private static bool Eq(Pt a, Pt b) { return Mod(a.X * b.Z) == Mod(b.X * a.Z) && Mod(a.Y * b.Z) == Mod(b.Y * a.Z); }
}
'@
if ($PSVersionTable.PSVersion.Major -ge 6) { Add-Type -TypeDefinition $cs -Language CSharp } else { Add-Type -TypeDefinition $cs -Language CSharp -ReferencedAssemblies @("System.Numerics") }

$base = ($env:LA_API_URL).TrimEnd('/')
if ($base.EndsWith('/api/client/v3')) { $base = $base.Substring(0, $base.Length - 14) }
elseif ($base.EndsWith('/api/client')) { $base = $base.Substring(0, $base.Length - 11) }

$baseApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:TEMP }
$storeDir = Join-Path $baseApp "LegitAuth\v3"
$guid = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -ErrorAction SilentlyContinue).MachineGuid
$hwid = [BatEd25519]::StrongHWID([string]$guid, $env:COMPUTERNAME)
$storageKey = "legitauth.v3." + [BatEd25519]::Sha256Hex("$base`n$($env:LA_OWNER_ID)`n$($env:LA_APP_NAME)`n$hwid")
$identKey = "legitauth.v3.identity." + [BatEd25519]::Sha256Hex("$base`n$hwid")
$identPath = Join-Path $storeDir ([BatEd25519]::Sha256Hex($identKey) + ".dat")
$savedSeedB64 = [BatEd25519]::DpapiLoad($identPath, $identKey)
if ($savedSeedB64) { $seed = [Convert]::FromBase64String($savedSeedB64) }
else { $seed = [BatEd25519]::RandBytes(32); [BatEd25519]::DpapiSave($identPath, $identKey, [Convert]::ToBase64String($seed)) }
$pubPem = [BatEd25519]::PubPem($seed)
$installHash = [BatEd25519]::KeyId($pubPem)

$pinnedPem = $env:LA_PINNED_PUBLIC_PEM
$keys = @{}
if ($pinnedPem -and -not $pinnedPem.StartsWith("__LEGITAUTH")) {
    $norm = $pinnedPem -replace "\\n", "`n"
    $keys[[BatEd25519]::KeyId($norm)] = $norm
}

function Ensure-Keys {
    if ($keys.Count -gt 0) { return }
    $sc = 0
    $pkRaw = [BatEd25519]::Get("$base/api/client/v3/public-key", [ref]$sc)
    if ($sc -ne 200) { throw "Cannot reach public-key endpoint" }
    $pkDoc = $pkRaw | ConvertFrom-Json
    $keys[$pkDoc.keyId] = $pkDoc.publicKeyPem
}

function Invoke-V3Post($path, $bodyJson, $token = $null) {
    Ensure-Keys
    $nonce = [BatEd25519]::RandHex(24)
    $sha = [BatEd25519]::Sha256Hex($bodyJson)
    $hk = New-Object System.Collections.Generic.List[string]
    $hv = New-Object System.Collections.Generic.List[string]
    $hk.Add("X-LegitAuth-Nonce"); $hv.Add($nonce)
    if ($token) {
        $ts = [string][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $th = [BatEd25519]::Sha256Hex($token)
        $pf = "{`"type`":`"legitauth.request.v3`",`"method`":`"POST`",`"path`":$(ConvertTo-Json $path -Compress),`"bodySha256`":`"$sha`",`"nonce`":`"$nonce`",`"timestamp`":`"$ts`",`"tokenHash`":`"$th`"}"
        $hk.Add("Authorization"); $hv.Add("Bearer $token")
        $hk.Add("X-LegitAuth-Timestamp"); $hv.Add($ts)
        $hk.Add("X-LegitAuth-Signature"); $hv.Add([BatEd25519]::Sign($seed, $pf))
    }
    $sc = 0
    $raw = [BatEd25519]::Post("$base$path", $bodyJson, $hk.ToArray(), $hv.ToArray(), [ref]$sc)
    if ($sc -eq 0 -or -not $raw) { throw "NETWORK_ERROR" }
    $outer = $raw | ConvertFrom-Json
    $v = $outer.verification
    $pem = $keys[$v.keyId]
    if (-not $pem -or ([BatEd25519]::KeyId($pem) -ne $v.keyId) -or -not ([BatEd25519]::Verify($pem, $v.signedPayload, $v.signature))) {
        throw "Ed25519 signature verification failed!"
    }
    $claims = $v.signedPayload | ConvertFrom-Json
    if ($claims.request.nonce -ne $nonce -or $claims.request.path -ne $path -or $claims.request.bodySha256 -ne $sha -or [int]$claims.httpStatus -ne $sc) {
        throw "Signed response mismatch!"
    }
    return @{ status = $sc; resp = $claims.response }
}

function Do-Auth($kind) {
    try {
        $chBody = @{ owner_id = $env:LA_OWNER_ID; secret = $env:LA_SECRET; app_name = $env:LA_APP_NAME; installationPublicKey = $pubPem } | ConvertTo-Json -Compress
        $chRes = Invoke-V3Post "/api/client/v3/challenge" $chBody
        if (-not $chRes.resp.success) { Write-Host $chRes.resp.message; return $null }
        $opObj = @{
            type = $(if ($kind -eq 'license') { 'license' } else { 'user' })
            owner_id = $env:LA_OWNER_ID; secret = $env:LA_SECRET; app_name = $env:LA_APP_NAME; version = $env:LA_VERSION
            hwid = $hwid; pc_name = $env:COMPUTERNAME; username = "$env:LA_USER"; password = "$env:LA_PASS"; license_key = "$env:LA_KEY"
        }
        $opRaw = $opObj | ConvertTo-Json -Compress
        $proof = "{`"challenge`":$(ConvertTo-Json ([string]$chRes.resp.data.payload) -Compress),`"operation`":$(ConvertTo-Json $opRaw -Compress)}"
        $sig = [BatEd25519]::Sign($seed, $proof)
        $route = if ($kind -eq 'register') { "/api/client/v3/register" } else { "/api/client/v3/login" }
        $authBody = @{ challengeId = $chRes.resp.data.challengeId; operationPayload = $opRaw; signature = $sig } | ConvertTo-Json -Compress
        $authRes = Invoke-V3Post $route $authBody
        Write-Host $authRes.resp.message
        if ($authRes.resp.success -and $authRes.status -lt 400) {
            if ($env:LA_SAVE_CREDS -eq '1') {
                $ck = "$storageKey.credentials"
                [BatEd25519]::DpapiSave((Join-Path $storeDir ([BatEd25519]::Sha256Hex($ck) + ".dat")), $ck, (@{ username = "$env:LA_USER"; password = "$env:LA_PASS" } | ConvertTo-Json -Compress))
            }
            if ($env:LA_SAVE_OFFLINE -eq '1') {
                $tok = [string]$authRes.resp.data.token
                $sid = [string]$authRes.resp.data.sessionId
                $oc = Invoke-V3Post "/api/client/v3/offline/challenge" "{}" $tok
                if ($oc.resp.success) {
                    $oop = "{`"action`":`"offlinePermit`",`"sessionId`":$(ConvertTo-Json $sid -Compress)}"
                    $opf = "{`"challenge`":$(ConvertTo-Json ([string]$oc.resp.data.payload) -Compress),`"operation`":$(ConvertTo-Json $oop -Compress)}"
                    $pm = Invoke-V3Post "/api/client/v3/offline/permit" (@{ challengeId = $oc.resp.data.challengeId; signature = [BatEd25519]::Sign($seed, $opf) } | ConvertTo-Json -Compress) $tok
                    if ($pm.resp.success) {
                        $salt = [Convert]::ToBase64String([BatEd25519]::RandBytes(16))
                        $sec = if ($kind -eq 'license') { "$env:LA_KEY" } else { "$env:LA_PASS" }
                        $norm = if ($kind -eq 'license') { "$env:LA_KEY".Trim() } else { "$env:LA_USER".Trim().ToLowerInvariant() }
                        $ckKind = if ($kind -eq 'license') { "license" } else { "user" }
                        $slot = [BatEd25519]::Sha256Hex("$ckKind`n$norm")
                        $rec = @{ appId = $authRes.resp.data.application; identityId = $authRes.resp.data.identityId; kind = $ckKind; salt = $salt; iterations = 120000; verifier = [BatEd25519]::HashSecret($sec, $salt, 120000); permit = $pm.resp.data; trustedTime = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); localTime = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() } | ConvertTo-Json -Compress -Depth 8
                        $ok = "$storageKey.offline.$slot"
                        [BatEd25519]::DpapiSave((Join-Path $storeDir ([BatEd25519]::Sha256Hex($ok) + ".dat")), $ok, $rec)
                    }
                }
            }
            return $authRes.resp.data
        }
        return $null
    } catch {
        if ($_.Exception.Message -eq "NETWORK_ERROR" -and $kind -ne 'register') {
            $ckKind = if ($kind -eq 'license') { "license" } else { "user" }
            $sec = if ($kind -eq 'license') { "$env:LA_KEY" } else { "$env:LA_PASS" }
            $norm = if ($kind -eq 'license') { "$env:LA_KEY".Trim() } else { "$env:LA_USER".Trim().ToLowerInvariant() }
            $slot = [BatEd25519]::Sha256Hex("$ckKind`n$norm")
            $ok = "$storageKey.offline.$slot"
            $raw = [BatEd25519]::DpapiLoad((Join-Path $storeDir ([BatEd25519]::Sha256Hex($ok) + ".dat")), $ok)
            if ($raw) {
                $rec = $raw | ConvertFrom-Json
                Ensure-Keys
                $claims = $rec.permit.signedPayload | ConvertFrom-Json
                $pem = $keys[[string]$claims.keyId]
                $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                $iters = if ($rec.iterations) { [int]$rec.iterations } else { 60000 }
                if ($pem -and [BatEd25519]::Verify($pem, $rec.permit.signedPayload, $rec.permit.signature) -and
                    $claims.installationKeyHash -eq $installHash -and $nowMs -lt [int64]$claims.expiresAt -and
                    [BatEd25519]::HashSecret($sec, [string]$rec.salt, $iters) -eq [string]$rec.verifier) {
                    Write-Host "Signed in with verified DPAPI offline permit."
                    return @{ token = ""; offline = $true }
                }
            }
        }
        throw
    }
}

$act = $env:LA_ACTION
if ($act -eq 'update') {
    $r = Invoke-V3Post "/api/client/v3/update/check" (@{ owner_id = $env:LA_OWNER_ID; secret = $env:LA_SECRET; app_name = $env:LA_APP_NAME; version = $env:LA_VERSION } | ConvertTo-Json -Compress)
    Write-Host ($r.resp.data | ConvertTo-Json -Compress)
    exit 0
} elseif ($act -eq 'device_start') {
    $r = Invoke-V3Post "/api/client/v3/device/start" (@{ owner_id = $env:LA_OWNER_ID; secret = $env:LA_SECRET; app_name = $env:LA_APP_NAME; hwid = $hwid; installationPublicKey = $pubPem } | ConvertTo-Json -Compress)
    Write-Host ($r.resp.data | ConvertTo-Json -Compress)
    exit 0
} elseif ($act -eq 'device_poll') {
    $pf = "{`"action`":`"devicePoll`",`"deviceCode`":$(ConvertTo-Json "$env:LA_DEVICE_CODE" -Compress)}"
    $r = Invoke-V3Post "/api/client/v3/device/poll" (@{ deviceCode = "$env:LA_DEVICE_CODE"; signature = [BatEd25519]::Sign($seed, $pf) } | ConvertTo-Json -Compress)
    Write-Host ($r.resp.data | ConvertTo-Json -Compress)
    if ($r.resp.success -and $r.resp.data.status -eq 'approved') { exit 0 } else { exit 1 }
} elseif ($act -eq 'load_creds') {
    $ck = "$storageKey.credentials"
    $raw = [BatEd25519]::DpapiLoad((Join-Path $storeDir ([BatEd25519]::Sha256Hex($ck) + ".dat")), $ck)
    if ($raw) { Write-Host $raw; exit 0 } else { exit 1 }
} elseif ($act -eq 'var' -or $act -eq 'metadata' -or $act -eq 'flag' -or $act -eq 'script' -or $act -eq 'passwd') {
    $sess = Do-Auth $(if ($env:LA_KEY) { 'license' } else { 'login' })
    if (-not $sess -or -not $sess.token) { exit 1 }
    $tok = [string]$sess.token
    if ($act -eq 'var') {
        $r = Invoke-V3Post "/api/client/v3/data/get" (@{ name = "$env:LA_VAR" } | ConvertTo-Json -Compress) $tok
        Write-Host $r.resp.data.value; exit $(if ($r.resp.success) { 0 } else { 1 })
    } elseif ($act -eq 'metadata') {
        $r = Invoke-V3Post "/api/client/v3/metadata/get" (@{ key = "$env:LA_VAR" } | ConvertTo-Json -Compress) $tok
        Write-Host $r.resp.data.value; exit $(if ($r.resp.success) { 0 } else { 1 })
    } elseif ($act -eq 'flag') {
        $r = Invoke-V3Post "/api/client/v3/flags/check" (@{ key = "$env:LA_VAR" } | ConvertTo-Json -Compress) $tok
        Write-Host $r.resp.data.enabled; exit $(if ($r.resp.success) { 0 } else { 1 })
    } elseif ($act -eq 'script') {
        $r = Invoke-V3Post "/api/client/v3/scripts/get" (@{ name = "$env:LA_VAR" } | ConvertTo-Json -Compress) $tok
        $sp = [string]$r.resp.data.signedPayload; $sg = [string]$r.resp.data.signature
        $cl = $sp | ConvertFrom-Json; $pem = $keys[[string]$cl.keyId]
        $sha = [BatEd25519]::Sha256Hex([string]$r.resp.data.content)
        if (-not $pem -or -not [BatEd25519]::Verify($pem, $sp, $sg) -or $cl.sha256 -ne $sha -or $cl.type -ne "legitauth.script.v1") { throw "Signed script verification failed" }
        Write-Host $r.resp.data.content; exit 0
    } elseif ($act -eq 'passwd') {
        $r = Invoke-V3Post "/api/client/v3/account/password" (@{ currentPassword = "$env:LA_PASS"; newPassword = "$env:LA_NEW_PASS" } | ConvertTo-Json -Compress) $tok
        Write-Host $r.resp.message; exit $(if ($r.resp.success) { 0 } else { 1 })
    }
} else {
    $sess = Do-Auth $act
    if ($sess) { exit 0 } else { exit 1 }
}
