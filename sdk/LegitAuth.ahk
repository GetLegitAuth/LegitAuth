; ============================================================================
; 🛡️ LegitAuth Official AutoHotkey (AHK) SDK (Ed25519 Enterprise Edition)
; Strong HWID (SID + SMBIOS + GUID) • DPAPI Seed/Credentials/Offline (120k)
; Enterprise API: Metadata, Flags, Signed Scripts, Change Password, Update, Device Login
; Compatible with AutoHotkey v1.1+ (Native Windows .NET Ed25519 + DPAPI Engine)
; ============================================================================

class LegitAuthApp {
    Name := ""
    OwnerID := ""
    Secret := ""
    Version := "1.0.0"
    ApiURL := "https://legitauth.site"
    PinnedKeyID := "__LEGITAUTH_ED25519_KEY_ID__"
    PinnedPublicPem := "__LEGITAUTH_ED25519_PUBLIC_PEM__"
    Username := ""
    ExpiresAt := ""
    HWID := ""
    Token := ""
    SessionID := ""
    OfflineActive := false
    ResponseSuccess := false
    ResponseCode := ""
    ResponseMessage := ""

    __New(name, ownerId, secret, version := "1.0.0", apiUrl := "https://legitauth.site") {
        this.Name := name
        this.OwnerID := ownerId
        this.Secret := secret
        this.Version := version
        clean := RTrim(apiUrl, "/")
        if (SubStr(clean, -13) = "/api/client/v3")
            clean := SubStr(clean, 1, StrLen(clean) - 14)
        else if (SubStr(clean, -10) = "/api/client")
            clean := SubStr(clean, 1, StrLen(clean) - 11)
        this.ApiURL := clean
        this.HWID := this.GetHWID()
        this.ResponseSuccess := true
        this.ResponseCode := "OK"
        this.ResponseMessage := "Initialized Successfully"
    }

    GetHWID() {
        if (this.HWID != "")
            return this.HWID
        raw := this.RunCryptoAction("hwid")
        if (!raw) {
            RegRead, guid, HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography, MachineGuid
            raw := guid ? guid : (A_ComputerName . "_" . A_UserName)
        }
        return raw
    }

    HasAccess() {
        return (this.Token != "" || this.OfflineActive)
    }

    RunCryptoAction(action, username := "", password := "", key := "", varName := "", extra := "") {
        helperPs1 := A_Temp . "\legitauth_ahk_v3_ent.ps1"
        ps := this._BuildHelperScript()
        if (FileExist(helperPs1))
            FileDelete, %helperPs1%
        FileAppend, %ps%, %helperPs1%, UTF-8

        outFile := A_Temp . "\legitauth_ahk_out_" . A_TickCount . ".txt"
        EnvSet, LA_API_URL, % this.ApiURL
        EnvSet, LA_OWNER_ID, % this.OwnerID
        EnvSet, LA_SECRET, % this.Secret
        EnvSet, LA_APP_NAME, % this.Name
        EnvSet, LA_VERSION, % this.Version
        EnvSet, LA_HWID, % this.HWID
        EnvSet, LA_PINNED_PEM, % this.PinnedPublicPem
        EnvSet, LA_ACTION, % action
        EnvSet, LA_USER, % username
        EnvSet, LA_PASS, % password
        EnvSet, LA_KEY, % key
        EnvSet, LA_VAR, % varName
        EnvSet, LA_EXTRA, % extra
        EnvSet, LA_TOKEN, % this.Token
        EnvSet, LA_SESSION_ID, % this.SessionID
        EnvSet, LA_OUT_FILE, % outFile

        RunWait, powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%helperPs1%",, Hide
        FileRead, raw, %outFile%
        FileDelete, %outFile%

        this.ResponseSuccess := false
        retVal := ""
        Loop, Parse, raw, `n, `r
        {
            if (InStr(A_LoopField, "OK=") = 1)
                this.ResponseSuccess := (SubStr(A_LoopField, 4) = "1")
            else if (InStr(A_LoopField, "CODE=") = 1)
                this.ResponseCode := SubStr(A_LoopField, 6)
            else if (InStr(A_LoopField, "MSG=") = 1)
                this.ResponseMessage := SubStr(A_LoopField, 5)
            else if (InStr(A_LoopField, "TOKEN=") = 1)
                this.Token := SubStr(A_LoopField, 7)
            else if (InStr(A_LoopField, "SID=") = 1)
                this.SessionID := SubStr(A_LoopField, 5)
            else if (InStr(A_LoopField, "USER=") = 1)
                this.Username := SubStr(A_LoopField, 6)
            else if (InStr(A_LoopField, "EXP=") = 1)
                this.ExpiresAt := SubStr(A_LoopField, 5)
            else if (InStr(A_LoopField, "OFFLINE=") = 1)
                this.OfflineActive := (SubStr(A_LoopField, 9) = "1")
            else if (InStr(A_LoopField, "VAL_B64=") = 1)
                retVal := SubStr(A_LoopField, 9)
            else if (InStr(A_LoopField, "VAR=") = 1)
                retVal := SubStr(A_LoopField, 5)
        }
        if (action = "hwid" || action = "var" || action = "metadata" || action = "flag" || action = "script" || action = "update" || action = "device_start" || action = "load_creds")
            return retVal
        return this.ResponseSuccess
    }

    Login(username, password) {
        return this.RunCryptoAction("login", username, password)
    }

    License(key) {
        return this.RunCryptoAction("license", "", "", key)
    }

    Register(username, password, key) {
        return this.RunCryptoAction("register", username, password, key)
    }

    CheckSession() {
        return this.RunCryptoAction("check")
    }

    GetVariable(varName) {
        return this.RunCryptoAction("var", "", "", "", varName)
    }

    GetMetadata(key) {
        return this.RunCryptoAction("metadata", "", "", "", key)
    }

    GetFlag(key, defaultVal := false) {
        res := this.RunCryptoAction("flag", "", "", "", key)
        if (!this.ResponseSuccess)
            return defaultVal
        return (res = "1" || res = "true")
    }

    CheckFlag(key, defaultVal := false) {
        return this.GetFlag(key, defaultVal)
    }

    GetSignedScript(scriptName) {
        return this.RunCryptoAction("script", "", "", "", scriptName)
    }

    ChangePassword(currentPassword, newPassword) {
        return this.RunCryptoAction("passwd", "", currentPassword, "", "", newPassword)
    }

    CheckUpdate(showDialog := false) {
        info := this.RunCryptoAction("update")
        if (showDialog && InStr(info, "AVAILABLE=1")) {
            MsgBox, 64, % this.Name . " Update", % "Update available!`n" . info
        }
        return info
    }

    DeviceStart() {
        return this.RunCryptoAction("device_start")
    }

    DevicePoll(deviceCode) {
        return this.RunCryptoAction("device_poll", "", "", "", "", deviceCode)
    }

    SaveOfflineAccess(username, secretVal, isLicense := false) {
        return this.RunCryptoAction("save_offline", username, secretVal, isLicense ? "license" : "user")
    }

    SaveCredentials(username, password := "") {
        return this.RunCryptoAction("save_creds", username, password)
    }

    LoadCredentials() {
        return this.RunCryptoAction("load_creds")
    }

    Log(message) {
        return this.RunCryptoAction("log", "", "", message)
    }

    Logout() {
        res := this.RunCryptoAction("logout")
        this.Token := ""
        this.SessionID := ""
        this.Username := ""
        this.OfflineActive := false
        return res
    }

    _BuildHelperScript() {
        s =
        ( LTrim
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
        public static class AhkEd25519 {
            private static readonly BigInteger P = (BigInteger.One << 255) - 19;
            private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
            private static readonly BigInteger D;
            private static readonly BigInteger I;
            private static readonly Pt B;
            private static readonly byte[] Spki = new byte[] { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };
            private struct Pt { public BigInteger X, Y, Z, T; public Pt(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; } }
            static AhkEd25519() {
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
                if (parts.Count == 0) parts.Add("FALLBACK_AHK_" + (fallbackName ?? ""));
                return Sha256Hex(string.Join("|", parts));
            }
            public static string Http(string method, string url, string body, string[] hk, string[] hv, out int status) {
                status = 0; var req = (HttpWebRequest)WebRequest.Create(url); req.Method = method; req.Timeout = 15000; req.KeepAlive = false;
                for (int i = 0; i < hk.Length; i++) req.Headers[hk[i]] = hv[i];
                if (method != "GET") { req.ContentType = "application/json"; byte[] d = Encoding.UTF8.GetBytes(body); using (var s = req.GetRequestStream()) s.Write(d, 0, d.Length); }
                try { using (var r = (HttpWebResponse)req.GetResponse()) { status = (int)r.StatusCode; using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd(); } }
                catch (WebException ex) { if (ex.Response != null) { using (var hr = (HttpWebResponse)ex.Response) { status = (int)hr.StatusCode; using (var sr = new StreamReader(hr.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd(); } } return ""; }
            }
            private static BigInteger Clamp(byte[] h) { byte[] k = new byte[32]; Buffer.BlockCopy(h, 0, k, 0, 32); k[0] &= 248; k[31] &= 127; k[31] |= 64; return FromLe(k); }
            private static BigInteger FromLe(byte[] d) { byte[] u = new byte[d.Length + 1]; Buffer.BlockCopy(d, 0, u, 0, d.Length); return new BigInteger(u); }
            private static byte[] ToLe(BigInteger v) { byte[] r = v.ToByteArray(), o = new byte[32]; Buffer.BlockCopy(r, 0, o, 0, Math.Min(32, r.Length)); return o; }
            private static BigInteger Mod(BigInteger x) { BigInteger r = x % P; return r.Sign < 0 ? r + P : r; }
            private static BigInteger ModInv(BigInteger a, BigInteger m) { return BigInteger.ModPow(a < 0 ? (a % m) + m : a, m - 2, m); }
            private static BigInteger RecoverX(BigInteger y, int sign) { BigInteger y2 = Mod(y * y), u = Mod(y2 - 1), v = Mod(D * y2 + 1), v3 = Mod(v * v * v), v7 = Mod(v3 * v3 * v); BigInteger c = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), (P - 5) >> 3, P)); BigInteger chk = Mod(v * c * c); if (chk == Mod(-u)) c = Mod(c * I); else if (chk != u) throw new Exception("pt"); if ((c.IsEven ? 0 : 1) != sign) c = P - c; return c; }
            private static byte[] Enc(Pt p) { BigInteger zi = ModInv(p.Z, P), x = Mod(p.X * zi), y = Mod(p.Y * zi); byte[] o = ToLe(y); if (!x.IsEven) o[31] |= 0x80; return o; }
            private static bool Dec(byte[] e, out Pt p) { p = default(Pt); byte[] yc = (byte[])e.Clone(); int sg = (yc[31] >> 7) & 1; yc[31] &= 0x7F; BigInteger y = FromLe(yc); if (y >= P) return false; try { BigInteger x = RecoverX(y, sg); p = new Pt(x, y, 1, Mod(x * y)); return true; } catch { return false; } }
            private static Pt Dbl(Pt p) { BigInteger a = Mod(p.X * p.X), b = Mod(p.Y * p.Y), c = Mod(2 * p.Z * p.Z), h = Mod(a + b), xpy = Mod(p.X + p.Y), e = Mod(h - Mod(xpy * xpy)), g = Mod(a - b), f = Mod(c + g); return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
            private static Pt Add(Pt p, Pt q) { BigInteger a = Mod(Mod(p.Y - p.X) * Mod(q.Y - q.X)), b = Mod(Mod(p.Y + p.X) * Mod(q.Y + q.X)), c = Mod(p.T * 2 * D * q.T), d = Mod(p.Z * 2 * q.Z), e = Mod(b - a), f = Mod(d - c), g = Mod(d + c), h = Mod(b + a); return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
            private static Pt Mult(Pt q, BigInteger k) { Pt r = new Pt(0, 1, 1, 0), c = q; while (k > 0) { if (!k.IsEven) r = Add(r, c); c = Dbl(c); k >>= 1; } return r; }
            private static bool Eq(Pt a, Pt b) { return Mod(a.X * b.Z) == Mod(b.X * a.Z) && Mod(a.Y * b.Z) == Mod(b.Y * a.Z); }
        }
        '@
        if ($PSVersionTable.PSVersion.Major -ge 6) { Add-Type -TypeDefinition $cs -Language CSharp } else { Add-Type -TypeDefinition $cs -Language CSharp -ReferencedAssemblies @("System.Numerics") }
        $act = $env:LA_ACTION
        if ($act -eq 'hwid') {
            $guid = [string](Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -ErrorAction SilentlyContinue).MachineGuid
            "OK=1`nVAR=$([AhkEd25519]::StrongHWID($guid, $env:COMPUTERNAME))" | Set-Content $env:LA_OUT_FILE; exit
        }
        $base = $env:LA_API_URL.TrimEnd('/')
        $baseApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:TEMP }
        $storeDir = Join-Path $baseApp "LegitAuth\v3"
        $storageKey = "legitauth.v3." + [AhkEd25519]::Sha256Hex("$base`n$($env:LA_OWNER_ID)`n$($env:LA_APP_NAME)`n$($env:LA_HWID)")
        $identKey = "legitauth.v3.identity." + [AhkEd25519]::Sha256Hex("$base`n$($env:LA_HWID)")
        $identPath = Join-Path $storeDir ([AhkEd25519]::Sha256Hex($identKey) + ".dat")
        $savedSeed = [AhkEd25519]::DpapiLoad($identPath, $identKey)
        if ($savedSeed) { $seed = [Convert]::FromBase64String($savedSeed) }
        else { $seed = [AhkEd25519]::RandBytes(32); [AhkEd25519]::DpapiSave($identPath, $identKey, [Convert]::ToBase64String($seed)) }
        $pubPem = [AhkEd25519]::PubPem($seed)
        $installHash = [AhkEd25519]::KeyId($pubPem)
        $keys = @{}
        if ($env:LA_PINNED_PEM -and -not $env:LA_PINNED_PEM.StartsWith("__LEGITAUTH")) { $norm = $env:LA_PINNED_PEM -replace "\\n", "`n"; $keys[[AhkEd25519]::KeyId($norm)] = $norm }
        else { $sc = 0; $pk = [AhkEd25519]::Http("GET", "$base/api/client/v3/public-key", "", @(), @(), [ref]$sc) | ConvertFrom-Json; $keys[$pk.keyId] = $pk.publicKeyPem }
        function CallV3($path, $bodyJson, $auth) {
            $nonce = [AhkEd25519]::RandHex(24); $sha = [AhkEd25519]::Sha256Hex($bodyJson); $ts = [string][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            $hk = New-Object System.Collections.Generic.List[string]; $hv = New-Object System.Collections.Generic.List[string]
            $hk.Add("X-LegitAuth-Nonce"); $hv.Add($nonce)
            if ($auth) {
                $th = [AhkEd25519]::Sha256Hex($env:LA_TOKEN)
                $pf = "{`"type`":`"legitauth.request.v3`",`"method`":`"POST`",`"path`":$(ConvertTo-Json $path -Compress),`"bodySha256`":`"$sha`",`"nonce`":`"$nonce`",`"timestamp`":`"$ts`",`"tokenHash`":`"$th`"}"
                $hk.Add("Authorization"); $hv.Add("Bearer $($env:LA_TOKEN)")
                $hk.Add("X-LegitAuth-Timestamp"); $hv.Add($ts)
                $hk.Add("X-LegitAuth-Signature"); $hv.Add([AhkEd25519]::Sign($seed, $pf))
            }
            $sc = 0; $raw = [AhkEd25519]::Http("POST", "$base$path", $bodyJson, $hk.ToArray(), $hv.ToArray(), [ref]$sc)
            if ($sc -eq 0 -or -not $raw) { throw "NETWORK_ERROR" }
            $outer = $raw | ConvertFrom-Json; $v = $outer.verification; $pem = $keys[$v.keyId]
            if (-not $pem -or -not ([AhkEd25519]::Verify($pem, $v.signedPayload, $v.signature))) { throw "Signature invalid" }
            $cl = $v.signedPayload | ConvertFrom-Json
            if ($cl.request.nonce -ne $nonce -or $cl.request.path -ne $path -or $cl.request.bodySha256 -ne $sha) { throw "Claim mismatch" }
            return $cl.response
        }
        try {
            if ($act -eq 'save_creds') {
                $ck = "$storageKey.credentials"
                [AhkEd25519]::DpapiSave((Join-Path $storeDir ([AhkEd25519]::Sha256Hex($ck) + ".dat")), $ck, (@{ username=$env:LA_USER; password=$env:LA_PASS } | ConvertTo-Json -Compress))
                "OK=1`nCODE=OK`nMSG=Saved" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'load_creds') {
                $ck = "$storageKey.credentials"
                $c = [AhkEd25519]::DpapiLoad((Join-Path $storeDir ([AhkEd25519]::Sha256Hex($ck) + ".dat")), $ck)
                if ($c) { "OK=1`nVAR=$c" | Set-Content $env:LA_OUT_FILE } else { "OK=0`nVAR=" | Set-Content $env:LA_OUT_FILE }
            } elseif ($act -eq 'save_offline') {
                $ch = CallV3 "/api/client/v3/offline/challenge" "{}" $true
                if (-not $ch.success) { "OK=0`nCODE=$($ch.code)`nMSG=$($ch.message)" | Set-Content $env:LA_OUT_FILE; exit }
                $oop = "{`"action`":`"offlinePermit`",`"sessionId`":$(ConvertTo-Json $env:LA_SESSION_ID -Compress)}"
                $opf = "{`"challenge`":$(ConvertTo-Json ([string]$ch.data.payload) -Compress),`"operation`":$(ConvertTo-Json $oop -Compress)}"
                $pm = CallV3 "/api/client/v3/offline/permit" (@{ challengeId=$ch.data.challengeId; signature=[AhkEd25519]::Sign($seed, $opf) } | ConvertTo-Json -Compress) $true
                if (-not $pm.success) { "OK=0`nCODE=$($pm.code)`nMSG=$($pm.message)" | Set-Content $env:LA_OUT_FILE; exit }
                $ckKind = if ($env:LA_KEY -eq 'license') { 'license' } else { 'user' }
                $norm = if ($ckKind -eq 'user') { $env:LA_USER.Trim().ToLowerInvariant() } else { $env:LA_PASS.Trim() }
                $slot = [AhkEd25519]::Sha256Hex("$ckKind`n$norm")
                $salt = [Convert]::ToBase64String([AhkEd25519]::RandBytes(16))
                $clm = $pm.data.signedPayload | ConvertFrom-Json
                $rec = @{ appId=$clm.appId; identityId=$clm.subjectId; kind=$ckKind; salt=$salt; iterations=120000; verifier=[AhkEd25519]::HashSecret($env:LA_PASS, $salt, 120000); permit=$pm.data; trustedTime=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); localTime=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() } | ConvertTo-Json -Compress -Depth 8
                $ok = "$storageKey.offline.$slot"
                [AhkEd25519]::DpapiSave((Join-Path $storeDir ([AhkEd25519]::Sha256Hex($ok) + ".dat")), $ok, $rec)
                "OK=1`nCODE=OK`nMSG=Offline permit saved" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'login' -or $act -eq 'license' -or $act -eq 'register') {
                try {
                    $ch = CallV3 "/api/client/v3/challenge" (@{ owner_id=$env:LA_OWNER_ID; secret=$env:LA_SECRET; app_name=$env:LA_APP_NAME; installationPublicKey=$pubPem } | ConvertTo-Json -Compress) $false
                    if (-not $ch.success) { "OK=0`nCODE=$($ch.code)`nMSG=$($ch.message)" | Set-Content $env:LA_OUT_FILE; exit }
                    $op = @{ type=$(if($act -eq 'license'){'license'}else{'user'}); owner_id=$env:LA_OWNER_ID; secret=$env:LA_SECRET; app_name=$env:LA_APP_NAME; version=$env:LA_VERSION; hwid=$env:LA_HWID; pc_name=$env:COMPUTERNAME; username=$env:LA_USER; password=$env:LA_PASS; license_key=$env:LA_KEY } | ConvertTo-Json -Compress
                    $pf = "{`"challenge`":$(ConvertTo-Json ([string]$ch.data.payload) -Compress),`"operation`":$(ConvertTo-Json $op -Compress)}"
                    $route = if ($act -eq 'register') { "/api/client/v3/register" } else { "/api/client/v3/login" }
                    $res = CallV3 $route (@{ challengeId=$ch.data.challengeId; operationPayload=$op; signature=[AhkEd25519]::Sign($seed, $pf) } | ConvertTo-Json -Compress) $false
                    if ($res.success) { "OK=1`nCODE=$($res.code)`nMSG=$($res.message)`nTOKEN=$($res.data.token)`nSID=$($res.data.sessionId)`nUSER=$($res.data.identity.name)`nEXP=$($res.data.identity.expiry)`nOFFLINE=0" | Set-Content $env:LA_OUT_FILE }
                    else { "OK=0`nCODE=$($res.code)`nMSG=$($res.message)" | Set-Content $env:LA_OUT_FILE }
                } catch {
                    if ($_.Exception.Message -eq "NETWORK_ERROR" -and $act -ne 'register') {
                        $ckKind = if ($act -eq 'license') { 'license' } else { 'user' }
                        $norm = if ($ckKind -eq 'user') { $env:LA_USER.Trim().ToLowerInvariant() } else { $env:LA_KEY.Trim() }
                        $sec = if ($ckKind -eq 'user') { $env:LA_PASS } else { $env:LA_KEY }
                        $slot = [AhkEd25519]::Sha256Hex("$ckKind`n$norm")
                        $ok = "$storageKey.offline.$slot"
                        $raw = [AhkEd25519]::DpapiLoad((Join-Path $storeDir ([AhkEd25519]::Sha256Hex($ok) + ".dat")), $ok)
                        if ($raw) {
                            $rec = $raw | ConvertFrom-Json
                            $clm = $rec.permit.signedPayload | ConvertFrom-Json
                            $pem = $keys[[string]$clm.keyId]
                            $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                            $iters = if ($rec.iterations) { [int]$rec.iterations } else { 60000 }
                            if ($pem -and [AhkEd25519]::Verify($pem, $rec.permit.signedPayload, $rec.permit.signature) -and $clm.installationKeyHash -eq $installHash -and $nowMs -lt [int64]$clm.expiresAt -and [AhkEd25519]::HashSecret($sec, [string]$rec.salt, $iters) -eq [string]$rec.verifier) {
                                "OK=1`nCODE=OFFLINE_ACCESS`nMSG=Signed in offline`nOFFLINE=1" | Set-Content $env:LA_OUT_FILE; exit
                            }
                        }
                    }
                    throw
                }
            } elseif ($act -eq 'check') {
                $res = CallV3 "/api/client/v3/session/check" "{}" $true
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'var') {
                $res = CallV3 "/api/client/v3/data/get" (@{ name=$env:LA_VAR } | ConvertTo-Json -Compress) $true
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)`nVAR=$($res.data.value)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'metadata') {
                $res = CallV3 "/api/client/v3/metadata/get" (@{ key=$env:LA_VAR } | ConvertTo-Json -Compress) $true
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)`nVAR=$($res.data.value)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'flag') {
                $res = CallV3 "/api/client/v3/flags/check" (@{ key=$env:LA_VAR } | ConvertTo-Json -Compress) $true
                $en = if ($res.data.enabled) { "1" } else { "0" }
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)`nVAR=$en" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'script') {
                $res = CallV3 "/api/client/v3/scripts/get" (@{ name=$env:LA_VAR } | ConvertTo-Json -Compress) $true
                $sp = [string]$res.data.signedPayload; $sg = [string]$res.data.signature
                $cl = $sp | ConvertFrom-Json; $pem = $keys[[string]$cl.keyId]
                $sha = [AhkEd25519]::Sha256Hex([string]$res.data.content)
                if (-not $pem -or -not [AhkEd25519]::Verify($pem, $sp, $sg) -or $cl.sha256 -ne $sha -or $cl.type -ne "legitauth.script.v1") { throw "Signed script verification failed" }
                "OK=1`nCODE=$($res.code)`nMSG=$($res.message)`nVAR=$($res.data.content)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'passwd') {
                $res = CallV3 "/api/client/v3/account/password" (@{ currentPassword=$env:LA_PASS; newPassword=$env:LA_EXTRA } | ConvertTo-Json -Compress) $true
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'update') {
                $res = CallV3 "/api/client/v3/update/check" (@{ owner_id=$env:LA_OWNER_ID; secret=$env:LA_SECRET; app_name=$env:LA_APP_NAME; version=$env:LA_VERSION } | ConvertTo-Json -Compress) $false
                $av = if ($res.data.updateAvailable) { "1" } else { "0" }
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)`nVAR=AVAILABLE=$av|LATEST=$($res.data.latestVersion)|URL=$($res.data.downloadUrl)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'device_start') {
                $res = CallV3 "/api/client/v3/device/start" (@{ owner_id=$env:LA_OWNER_ID; secret=$env:LA_SECRET; app_name=$env:LA_APP_NAME; hwid=$env:LA_HWID; installationPublicKey=$pubPem } | ConvertTo-Json -Compress) $false
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)`nVAR=DEVICE=$($res.data.deviceCode)|USER_CODE=$($res.data.userCode)|URL=$($res.data.verificationUrl)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'device_poll') {
                $pf = "{`"action`":`"devicePoll`",`"deviceCode`":$(ConvertTo-Json $env:LA_EXTRA -Compress)}"
                $res = CallV3 "/api/client/v3/device/poll" (@{ deviceCode=$env:LA_EXTRA; signature=[AhkEd25519]::Sign($seed, $pf) } | ConvertTo-Json -Compress) $false
                if ($res.success -and $res.data.status -eq 'approved') {
                    "OK=1`nCODE=$($res.code)`nMSG=$($res.message)`nTOKEN=$($res.data.token)`nSID=$($res.data.sessionId)`nUSER=$($res.data.identity.name)" | Set-Content $env:LA_OUT_FILE
                } else {
                    "OK=0`nCODE=$($res.code)`nMSG=$($res.message)" | Set-Content $env:LA_OUT_FILE
                }
            } elseif ($act -eq 'log') {
                $res = CallV3 "/api/client/v3/logs/add" (@{ message=$env:LA_KEY } | ConvertTo-Json -Compress) $true
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)" | Set-Content $env:LA_OUT_FILE
            } elseif ($act -eq 'logout') {
                $res = CallV3 "/api/client/v3/session/logout" "{}" $true
                "OK=$(if($res.success){1}else{0})`nCODE=$($res.code)`nMSG=$($res.message)" | Set-Content $env:LA_OUT_FILE
            }
        } catch {
            "OK=0`nCODE=SECURITY_OR_NET`nMSG=$($_.Exception.Message)" | Set-Content $env:LA_OUT_FILE
        }
        )
        return s
    }
}
