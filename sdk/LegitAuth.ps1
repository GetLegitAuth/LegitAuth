<#
============================================================================
🛡️ LegitAuth Official PowerShell SDK (Ed25519 Cryptographic Edition)
Windows Sysadmin • IT Automation • Cryptographic Licensing & Anti-Replay Engine
Compatible with PowerShell 5.1 (Windows) & PowerShell 7.0+
============================================================================
#>

$script:LegitAuthPinnedKeyId = "__LEGITAUTH_ED25519_KEY_ID__"
$script:LegitAuthPinnedPem   = "__LEGITAUTH_ED25519_PUBLIC_PEM__"

if (-not ("LegitAuthNative.CryptoEngine" -as [type])) {
    $csharp = @"
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace LegitAuthNative
{
    public static class CryptoEngine
    {
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;
        private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger D;
        private static readonly BigInteger I;
        private static readonly Pt B;
        private static readonly byte[] SpkiPrefix = new byte[] { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };

        private struct Pt { public BigInteger X, Y, Z, T; public Pt(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; } }

        static CryptoEngine()
        {
            D = Mod(-121665 * ModInv(121666, P));
            I = BigInteger.ModPow(2, (P - 1) >> 2, P);
            BigInteger by = Mod(4 * ModInv(5, P));
            BigInteger bx = RecoverX(by, 0);
            B = new Pt(bx, by, 1, Mod(bx * by));
            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288 | SecurityProtocolType.Tls12; ServicePointManager.DefaultConnectionLimit = 64; ServicePointManager.Expect100Continue = false; } catch { }
        }

        public static string Sha256Hex(string text)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text ?? ""))).Replace("-", "").ToLowerInvariant();
        }

        public static string RandomHex(int bytesLen)
        {
            byte[] b = new byte[bytesLen];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
        }

        public static byte[] RandomBytes(int bytesLen)
        {
            byte[] b = new byte[bytesLen];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }

        private static byte[] Sha512(byte[] a, byte[] b = null, byte[] c = null)
        {
            using (var sha = SHA512.Create())
            {
                if (a != null && a.Length > 0) sha.TransformBlock(a, 0, a.Length, null, 0);
                if (b != null && b.Length > 0) sha.TransformBlock(b, 0, b.Length, null, 0);
                if (c != null && c.Length > 0) sha.TransformBlock(c, 0, c.Length, null, 0);
                sha.TransformFinalBlock(new byte[0], 0, 0);
                return sha.Hash;
            }
        }

        public static string PublicPemFromSeedB64(string seedB64)
        {
            byte[] seed32 = Convert.FromBase64String(seedB64);
            byte[] h = Sha512(seed32);
            BigInteger a = ClampScalar(h);
            byte[] pub32 = EncodePoint(ScalarMult(B, a));
            byte[] der = new byte[44];
            Buffer.BlockCopy(SpkiPrefix, 0, der, 0, 12);
            Buffer.BlockCopy(pub32, 0, der, 12, 32);
            return "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(der) + "\n-----END PUBLIC KEY-----\n";
        }

        public static string KeyIdFromPem(string pem)
        {
            string body = (pem ?? "").Replace("-----BEGIN PUBLIC KEY-----", "").Replace("-----END PUBLIC KEY-----", "").Replace("\r", "").Replace("\n", "").Trim();
            byte[] der = Convert.FromBase64String(body);
            using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(der)).Replace("-", "").ToLowerInvariant();
        }

        public static string Sign(string seedB64, string message)
        {
            byte[] seed32 = Convert.FromBase64String(seedB64);
            byte[] msg = Encoding.UTF8.GetBytes(message ?? "");
            byte[] h = Sha512(seed32);
            BigInteger a = ClampScalar(h);
            byte[] prefix = new byte[32]; Buffer.BlockCopy(h, 32, prefix, 0, 32);
            byte[] pub32 = EncodePoint(ScalarMult(B, a));
            BigInteger r = FromLe(Sha512(prefix, msg)) % L;
            byte[] rEnc = EncodePoint(ScalarMult(B, r));
            BigInteger k = FromLe(Sha512(rEnc, pub32, msg)) % L;
            BigInteger s = (r + k * a) % L;
            byte[] sig = new byte[64];
            Buffer.BlockCopy(rEnc, 0, sig, 0, 32);
            Buffer.BlockCopy(ToLe32(s), 0, sig, 32, 32);
            return Convert.ToBase64String(sig);
        }

        public static bool Verify(string pem, string message, string sigB64)
        {
            try
            {
                string body = (pem ?? "").Replace("-----BEGIN PUBLIC KEY-----", "").Replace("-----END PUBLIC KEY-----", "").Replace("\r", "").Replace("\n", "").Trim();
                byte[] der = Convert.FromBase64String(body);
                if (der.Length != 44) return false;
                for (int i = 0; i < 12; i++) if (der[i] != SpkiPrefix[i]) return false;
                byte[] pub32 = new byte[32]; Buffer.BlockCopy(der, 12, pub32, 0, 32);
                byte[] sig = Convert.FromBase64String((sigB64 ?? "").Trim());
                if (sig.Length != 64) return false;
                byte[] rBytes = new byte[32], sBytes = new byte[32];
                Buffer.BlockCopy(sig, 0, rBytes, 0, 32); Buffer.BlockCopy(sig, 32, sBytes, 0, 32);
                BigInteger s = FromLe(sBytes);
                if (s >= L) return false;
                Pt A, R;
                if (!DecodePoint(pub32, out A) || !DecodePoint(rBytes, out R)) return false;
                byte[] msg = Encoding.UTF8.GetBytes(message ?? "");
                BigInteger h = FromLe(Sha512(rBytes, pub32, msg)) % L;
                return EqualPoints(ScalarMult(B, s), PointAdd(R, ScalarMult(A, h)));
            }
            catch { return false; }
        }

        public static string HashSecretB64(string secret, string saltB64)
        {
            return HashSecretB64Rounds(secret, saltB64, 120000);
        }

        public static string HashSecretB64Rounds(string secret, string saltB64, int iterations)
        {
            int rounds = iterations > 0 ? iterations : 120000;
            byte[] salt = Convert.FromBase64String(saltB64);
            byte[] pw = Encoding.UTF8.GetBytes(secret ?? "");
            byte[] blk = new byte[salt.Length + 4];
            Buffer.BlockCopy(salt, 0, blk, 0, salt.Length);
            blk[salt.Length + 3] = 1;
            using (var hmac = new HMACSHA256(pw))
            {
                byte[] u = hmac.ComputeHash(blk);
                byte[] acc = (byte[])u.Clone();
                for (int i = 1; i < rounds; i++) { u = hmac.ComputeHash(u); for (int j = 0; j < acc.Length; j++) acc[j] ^= u[j]; }
                return Convert.ToBase64String(acc);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetSystemFirmwareTable(uint provider, uint tableId, byte[] buffer, uint size);

        public static string StrongHWID(string machineGuid, string fallbackName)
        {
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(machineGuid)) parts.Add(machineGuid.Trim());
            try
            {
                var id = WindowsIdentity.GetCurrent();
                if (id != null && id.User != null && !string.IsNullOrEmpty(id.User.Value))
                    parts.Add(id.User.Value);
            }
            catch { }
            try
            {
                uint sig = 0x52534D42;
                uint sz = GetSystemFirmwareTable(sig, 0, null, 0);
                if (sz > 8 && sz <= 65536)
                {
                    byte[] sm = new byte[sz];
                    if (GetSystemFirmwareTable(sig, 0, sm, sz) == sz)
                    {
                        int i = 8, n = sm.Length;
                        while (i + 4 <= n)
                        {
                            byte stype = sm[i], slen = sm[i + 1];
                            if (slen < 4 || i + slen > n) break;
                            int j = i + slen;
                            while (j + 1 < n && !(sm[j] == 0 && sm[j + 1] == 0)) j++;
                            var strs = new List<string>();
                            int cur = i + slen;
                            while (cur < j)
                            {
                                int z = cur;
                                while (z < j && sm[z] != 0) z++;
                                if (z > cur) strs.Add(Encoding.ASCII.GetString(sm, cur, z - cur).Trim());
                                cur = z + 1;
                            }
                            if (stype == 1 && slen >= 0x18)
                            {
                                bool allZ = true, allF = true;
                                for (int k = 0; k < 16; k++) { byte b = sm[i + 8 + k]; if (b != 0) allZ = false; if (b != 0xFF) allF = false; }
                                if (!allZ && !allF) parts.Add("SMBIOS_UUID:" + BitConverter.ToString(sm, i + 8, 16).Replace("-", "").ToLowerInvariant());
                            }
                            else if (stype == 2 && slen >= 8)
                            {
                                if (sm[i + 7] > 0 && sm[i + 7] <= strs.Count) parts.Add("MB_SER:" + strs[sm[i + 7] - 1]);
                                if (sm[i + 5] > 0 && sm[i + 5] <= strs.Count) parts.Add("MB_PROD:" + strs[sm[i + 5] - 1]);
                            }
                            if (stype == 127) break;
                            i = j + 2;
                        }
                    }
                }
            }
            catch { }
            if (parts.Count == 0) parts.Add("FALLBACK_PS_HWID_" + (fallbackName ?? ""));
            return Sha256Hex(string.Join("|", parts));
        }

        private static Thread _hbThread;
        private static ManualResetEvent _hbStop;
        private static readonly object _hbLock = new object();

        public static void StartHeartbeatLoop(string baseUrl, string token, string seedB64, string serverKid, string serverPem, double intervalSec, double jitterSec)
        {
            StopHeartbeatLoop();
            if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(baseUrl)) return;
            lock (_hbLock)
            {
                _hbStop = new ManualResetEvent(false);
                var stopEvt = _hbStop;
                _hbThread = new Thread(() =>
                {
                    var rng = new Random();
                    while (!stopEvt.WaitOne(0))
                    {
                        double frac = rng.NextDouble() * 2.0 - 1.0;
                        double wait = Math.Max(5.0, intervalSec + frac * jitterSec);
                        if (stopEvt.WaitOne((int)(wait * 1000.0))) break;
                        try
                        {
                            string path = "/api/client/v3/session/check";
                            string nonce = RandomHex(24);
                            string ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
                            string body = "{}";
                            string bsha = Sha256Hex(body);
                            string th = Sha256Hex(token);
                            string proof = "{\"type\":\"legitauth.request.v3\",\"method\":\"POST\",\"path\":\"" + path + "\",\"bodySha256\":\"" + bsha + "\",\"nonce\":\"" + nonce + "\",\"timestamp\":\"" + ts + "\",\"tokenHash\":\"" + th + "\"}";
                            string sig = Sign(seedB64, proof);
                            int sc;
                            string raw = HttpCall("POST", baseUrl.TrimEnd('/') + path, body,
                                new[] { "X-LegitAuth-Nonce", "Authorization", "X-LegitAuth-Timestamp", "X-LegitAuth-Signature" },
                                new[] { nonce, "Bearer " + token, ts, sig }, out sc);
                            if (sc == 401 || sc == 403) break;
                        }
                        catch { }
                    }
                });
                _hbThread.IsBackground = true;
                _hbThread.Start();
            }
        }

        public static void StopHeartbeatLoop()
        {
            lock (_hbLock)
            {
                try { if (_hbStop != null) _hbStop.Set(); } catch { }
                try { if (_hbThread != null && _hbThread.IsAlive) _hbThread.Join(1500); } catch { }
                try { if (_hbStop != null) _hbStop.Dispose(); } catch { }
                _hbStop = null;
                _hbThread = null;
            }
        }

        public static string HttpCall(string method, string url, string body, string[] hdrKeys, string[] hdrVals, out int statusCode)
        {
            statusCode = 0;
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = method;
            req.Timeout = 15000;
            req.KeepAlive = false;
            req.UserAgent = "LegitAuth-PowerShell/3.0";
            req.Accept = "application/json";
            for (int i = 0; i < hdrKeys.Length; i++) req.Headers[hdrKeys[i]] = hdrVals[i];
            if (method != "GET")
            {
                req.ContentType = "application/json";
                byte[] data = Encoding.UTF8.GetBytes(body ?? "{}");
                req.ContentLength = data.Length;
                using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
            }
            try
            {
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    statusCode = (int)resp.StatusCode;
                    using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd();
                }
            }
            catch (WebException wex)
            {
                if (wex.Response != null)
                {
                    using (var hr = (HttpWebResponse)wex.Response)
                    {
                        statusCode = (int)hr.StatusCode;
                        using (var sr = new StreamReader(hr.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd();
                    }
                }
                return "";
            }
        }

        [StructLayout(LayoutKind.Sequential)] private struct DATA_BLOB { public int cbData; public IntPtr pbData; }
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)] private static extern bool CryptProtectData(ref DATA_BLOB pIn, string desc, ref DATA_BLOB pEnt, IntPtr pRes, IntPtr pPrm, int flags, ref DATA_BLOB pOut);
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)] private static extern bool CryptUnprotectData(ref DATA_BLOB pIn, IntPtr pDesc, ref DATA_BLOB pEnt, IntPtr pRes, IntPtr pPrm, int flags, ref DATA_BLOB pOut);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr hMem);

        public static void DpapiSave(string path, string keyName, string value)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            byte[] raw = Encoding.UTF8.GetBytes(value);
            byte[] ent = Encoding.UTF8.GetBytes(keyName);
            DATA_BLOB ib = new DATA_BLOB(), eb = new DATA_BLOB(), ob = new DATA_BLOB();
            GCHandle hi = GCHandle.Alloc(raw, GCHandleType.Pinned), he = GCHandle.Alloc(ent, GCHandleType.Pinned);
            try
            {
                ib.cbData = raw.Length; ib.pbData = hi.AddrOfPinnedObject();
                eb.cbData = ent.Length; eb.pbData = he.AddrOfPinnedObject();
                if (!CryptProtectData(ref ib, "LegitAuth", ref eb, IntPtr.Zero, IntPtr.Zero, 1, ref ob)) throw new IOException("DPAPI protect failed");
                byte[] cipher = new byte[ob.cbData]; Marshal.Copy(ob.pbData, cipher, 0, ob.cbData);
                File.WriteAllBytes(path, cipher);
            }
            finally { if (hi.IsAllocated) hi.Free(); if (he.IsAllocated) he.Free(); if (ob.pbData != IntPtr.Zero) LocalFree(ob.pbData); }
        }

        public static string DpapiLoad(string path, string keyName)
        {
            if (!File.Exists(path)) return null;
            byte[] cipher = File.ReadAllBytes(path);
            byte[] ent = Encoding.UTF8.GetBytes(keyName);
            DATA_BLOB ib = new DATA_BLOB(), eb = new DATA_BLOB(), ob = new DATA_BLOB();
            GCHandle hi = GCHandle.Alloc(cipher, GCHandleType.Pinned), he = GCHandle.Alloc(ent, GCHandleType.Pinned);
            try
            {
                ib.cbData = cipher.Length; ib.pbData = hi.AddrOfPinnedObject();
                eb.cbData = ent.Length; eb.pbData = he.AddrOfPinnedObject();
                if (!CryptUnprotectData(ref ib, IntPtr.Zero, ref eb, IntPtr.Zero, IntPtr.Zero, 1, ref ob)) return null;
                byte[] plain = new byte[ob.cbData]; Marshal.Copy(ob.pbData, plain, 0, ob.cbData);
                return Encoding.UTF8.GetString(plain);
            }
            finally { if (hi.IsAllocated) hi.Free(); if (he.IsAllocated) he.Free(); if (ob.pbData != IntPtr.Zero) LocalFree(ob.pbData); }
        }

        public static bool JsonEqual(string aJson, string bJson)
        {
            int ia = 0, ib = 0;
            return DeepEq(ParseVal(aJson ?? "", ref ia), ParseVal(bJson ?? "", ref ib));
        }

        private class JNode { public int T; public string S; public bool B; public Dictionary<string, JNode> O; public List<JNode> A; }
        private static void Skip(string s, ref int i) { while (i < s.Length && char.IsWhiteSpace(s[i])) i++; }
        private static JNode ParseVal(string s, ref int i)
        {
            Skip(s, ref i);
            char c = s[i];
            if (c == '{') {
                i++; var n = new JNode { T = 1, O = new Dictionary<string, JNode>(StringComparer.Ordinal) };
                Skip(s, ref i); if (s[i] == '}') { i++; return n; }
                while (true) { Skip(s, ref i); string k = ReadStr(s, ref i); Skip(s, ref i); i++; n.O[k] = ParseVal(s, ref i); Skip(s, ref i); if (s[i] == ',') { i++; continue; } i++; return n; }
            }
            if (c == '[') {
                i++; var n = new JNode { T = 2, A = new List<JNode>() };
                Skip(s, ref i); if (s[i] == ']') { i++; return n; }
                while (true) { n.A.Add(ParseVal(s, ref i)); Skip(s, ref i); if (s[i] == ',') { i++; continue; } i++; return n; }
            }
            if (c == '"') return new JNode { T = 3, S = ReadStr(s, ref i) };
            if (c == 't') { i += 4; return new JNode { T = 4, B = true }; }
            if (c == 'f') { i += 5; return new JNode { T = 4, B = false }; }
            if (c == 'n') { i += 4; return new JNode { T = 0 }; }
            int st = i; while (i < s.Length && "-0123456789.eE+".IndexOf(s[i]) >= 0) i++;
            return new JNode { T = 5, S = s.Substring(st, i - st) };
        }
        private static string ReadStr(string s, ref int i)
        {
            i++; var sb = new StringBuilder();
            while (i < s.Length) {
                char c = s[i++]; if (c == '"') return sb.ToString();
                if (c == '\\') {
                    char e = s[i++];
                    if (e == 'u') { sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16)); i += 4; }
                    else if (e == 'n') sb.Append('\n'); else if (e == 'r') sb.Append('\r'); else if (e == 't') sb.Append('\t');
                    else if (e == 'b') sb.Append('\b'); else if (e == 'f') sb.Append('\f'); else sb.Append(e);
                } else sb.Append(c);
            }
            return sb.ToString();
        }
        private static bool DeepEq(JNode a, JNode b)
        {
            if (a.T != b.T) return false;
            if (a.T == 0) return true;
            if (a.T == 4) return a.B == b.B;
            if (a.T == 3 || a.T == 5) return a.S == b.S;
            if (a.T == 2) { if (a.A.Count != b.A.Count) return false; for (int i = 0; i < a.A.Count; i++) if (!DeepEq(a.A[i], b.A[i])) return false; return true; }
            if (a.O.Count != b.O.Count) return false;
            foreach (var kv in a.O) { JNode bv; if (!b.O.TryGetValue(kv.Key, out bv) || !DeepEq(kv.Value, bv)) return false; }
            return true;
        }

        private static BigInteger ClampScalar(byte[] h) { byte[] k = new byte[32]; Buffer.BlockCopy(h, 0, k, 0, 32); k[0] &= 248; k[31] &= 127; k[31] |= 64; return FromLe(k); }
        private static BigInteger FromLe(byte[] data) { byte[] u = new byte[data.Length + 1]; Buffer.BlockCopy(data, 0, u, 0, data.Length); return new BigInteger(u); }
        private static byte[] ToLe32(BigInteger v) { byte[] raw = v.ToByteArray(); byte[] res = new byte[32]; Buffer.BlockCopy(raw, 0, res, 0, Math.Min(32, raw.Length)); return res; }
        private static BigInteger Mod(BigInteger x) { BigInteger r = x % P; return r.Sign < 0 ? r + P : r; }
        private static BigInteger ModInv(BigInteger a, BigInteger m) { return BigInteger.ModPow(a < 0 ? (a % m) + m : a, m - 2, m); }
        private static BigInteger RecoverX(BigInteger y, int sign)
        {
            BigInteger y2 = Mod(y * y), u = Mod(y2 - 1), v = Mod(D * y2 + 1), v3 = Mod(v * v * v), v7 = Mod(v3 * v3 * v);
            BigInteger cand = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), (P - 5) >> 3, P));
            BigInteger chk = Mod(v * cand * cand);
            if (chk == Mod(-u)) cand = Mod(cand * I); else if (chk != u) throw new Exception("bad pt");
            if ((cand.IsEven ? 0 : 1) != sign) cand = P - cand;
            return cand;
        }
        private static byte[] EncodePoint(Pt pt) { BigInteger zi = ModInv(pt.Z, P); BigInteger x = Mod(pt.X * zi), y = Mod(pt.Y * zi); byte[] o = ToLe32(y); if (!x.IsEven) o[31] |= 0x80; return o; }
        private static bool DecodePoint(byte[] enc, out Pt pt)
        {
            pt = default(Pt); if (enc.Length != 32) return false;
            byte[] yc = (byte[])enc.Clone(); int sign = (yc[31] >> 7) & 1; yc[31] &= 0x7F;
            BigInteger y = FromLe(yc); if (y >= P) return false;
            try { BigInteger x = RecoverX(y, sign); pt = new Pt(x, y, 1, Mod(x * y)); return true; } catch { return false; }
        }
        private static Pt PointDouble(Pt p1) { BigInteger a = Mod(p1.X * p1.X), b = Mod(p1.Y * p1.Y), c = Mod(2 * p1.Z * p1.Z), h = Mod(a + b), xpy = Mod(p1.X + p1.Y), e = Mod(h - Mod(xpy * xpy)), g = Mod(a - b), f = Mod(c + g); return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
        private static Pt PointAdd(Pt p1, Pt p2) { BigInteger a = Mod(Mod(p1.Y - p1.X) * Mod(p2.Y - p2.X)), b = Mod(Mod(p1.Y + p1.X) * Mod(p2.Y + p2.X)), c = Mod(p1.T * 2 * D * p2.T), d = Mod(p1.Z * 2 * p2.Z), e = Mod(b - a), f = Mod(d - c), g = Mod(d + c), h = Mod(b + a); return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h)); }
        private static Pt ScalarMult(Pt q, BigInteger k) { Pt res = new Pt(0, 1, 1, 0), cur = q; while (k > 0) { if (!k.IsEven) res = PointAdd(res, cur); cur = PointDouble(cur); k >>= 1; } return res; }
        private static bool EqualPoints(Pt a, Pt b) { return Mod(a.X * b.Z) == Mod(b.X * a.Z) && Mod(a.Y * b.Z) == Mod(b.Y * a.Z); }
    }
}
"@
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        Add-Type -TypeDefinition $csharp -Language CSharp
    } else {
        Add-Type -TypeDefinition $csharp -Language CSharp -ReferencedAssemblies @("System.Numerics", "System.Core")
    }
}

class LegitAuthUserData {
    [string]$Username = ""
    [string]$ExpiresAt = ""
    [string]$HWID = ""
    [string]$Rank = "Member"
    [string]$IP = ""
    [string]$LicenseKey = ""
    [string]$IdentityId = ""
    [string]$Plan = "Member"
}

class LegitAuthResponse {
    [bool]$Success = $false
    [string]$Message = ""
    [string]$Code = ""
}

class LegitAuthApp {
    [string]$Name
    [string]$OwnerID
    [string]$Secret
    [string]$Version
    [string]$ApiURL
    [string]$DevMessage = ""
    [string]$ServerVersion = ""
    [LegitAuthUserData]$UserData
    [LegitAuthResponse]$Response

    hidden [hashtable]$_ResponseKeys = @{}
    hidden [string]$_SeedB64
    hidden [string]$_PublicPem
    hidden [string]$_InstallHash
    hidden [string]$_StoreDir
    hidden [string]$_StorageName
    hidden [string]$_Token = ""
    hidden [string]$_SessionId = ""
    hidden [string]$_IdentityId = ""
    hidden [string]$_AppId = ""
    hidden [string]$_Slot = ""
    hidden [string]$_CredKind = ""
    hidden [string]$_CredSalt = ""
    hidden [string]$_CredVerifier = ""
    hidden [object]$_IdentitySnapshot = $null
    hidden [object]$_OfflineRecord = $null
    hidden [bool]$_OfflineSession = $false
    hidden [int64]$_DeadlineMs = 0
    hidden [int64]$_ServerEpochMs = 0
    hidden [int64]$_AnchorTicks = 0
    hidden [int64]$_AnchorWallMs = 0
    hidden [string]$_CachedHwid = ""
    hidden [double]$_HeartbeatSec = 60.0
    hidden [double]$_JitterSec = 5.0
    [bool]$AutoHeartbeat = $true

    LegitAuthApp([string]$name, [string]$ownerID, [string]$secret, [string]$version = "1.0.0", [string]$apiURL = "https://legitauth.site") {
        $this.Name = $name
        $this.OwnerID = $ownerID
        $this.Secret = $secret
        $this.Version = $version
        $clean = $apiURL.Trim().TrimEnd('/')
        if ($clean.EndsWith("/api/client/v3")) { $clean = $clean.Substring(0, $clean.Length - 14) }
        elseif ($clean.EndsWith("/api/client")) { $clean = $clean.Substring(0, $clean.Length - 11) }
        $this.ApiURL = $clean
        $this.UserData = [LegitAuthUserData]::new()
        $this.Response = [LegitAuthResponse]::new()
        $this.Response.Success = $true
        $this.Response.Code = "OK"
        $this.Response.Message = "Initialized Successfully"

        if ($script:LegitAuthPinnedPem -and -not $script:LegitAuthPinnedPem.StartsWith("__LEGITAUTH")) {
            $pem = $script:LegitAuthPinnedPem -replace "\\n", "`n"
            $this._ResponseKeys[([type]'LegitAuthNative.CryptoEngine')::KeyIdFromPem($pem)] = $pem
        }

        $baseApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath("UserProfile") }
        $this._StoreDir = Join-Path $baseApp "LegitAuth\v3"
        $hwid = $this.GetHWID()
        $this._StorageName = "legitauth.v3." + ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex("$($this.ApiURL)`n$($this.OwnerID)`n$($this.Name)`n$hwid")
        $identKey = "legitauth.v3.identity." + ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex("$($this.ApiURL)`n$hwid")
        $identPath = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($identKey) + ".dat")
        $saved = ([type]'LegitAuthNative.CryptoEngine')::DpapiLoad($identPath, $identKey)
        if ($saved) {
            $this._SeedB64 = $saved
        } else {
            $this._SeedB64 = [Convert]::ToBase64String(([type]'LegitAuthNative.CryptoEngine')::RandomBytes(32))
            ([type]'LegitAuthNative.CryptoEngine')::DpapiSave($identPath, $identKey, $this._SeedB64)
        }
        $this._PublicPem = ([type]'LegitAuthNative.CryptoEngine')::PublicPemFromSeedB64($this._SeedB64)
        $this._InstallHash = ([type]'LegitAuthNative.CryptoEngine')::KeyIdFromPem($this._PublicPem)
    }

    [void] PinPublicKeyPem([string]$pem) {
        $this._ResponseKeys[([type]'LegitAuthNative.CryptoEngine')::KeyIdFromPem($pem)] = $pem
    }

    [string] GetHWID() {
        if ($this._CachedHwid) { return $this._CachedHwid }
        $guid = ""
        try {
            $guid = [string](Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -ErrorAction SilentlyContinue).MachineGuid
        } catch {}
        $this._CachedHwid = ([type]'LegitAuthNative.CryptoEngine')::StrongHWID($guid, $env:COMPUTERNAME)
        return $this._CachedHwid
    }

    hidden [int64] _WallMs() { return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
    hidden [int64] _TrustedNowMs() {
        if ($this._ServerEpochMs -eq 0) { return $this._WallMs() }
        return $this._ServerEpochMs + [int64](([System.Diagnostics.Stopwatch]::GetTimestamp() - $this._AnchorTicks) * 1000.0 / [System.Diagnostics.Stopwatch]::Frequency)
    }
    hidden [void] _Anchor([int64]$serverMs) {
        $this._ServerEpochMs = $serverMs
        $this._AnchorTicks = [System.Diagnostics.Stopwatch]::GetTimestamp()
        $this._AnchorWallMs = $this._WallMs()
    }

    hidden [bool] _EnsureServerKey() {
        if ($this._ResponseKeys.Count -gt 0) { return $true }
        $sc = 0
        $raw = ([type]'LegitAuthNative.CryptoEngine')::HttpCall("GET", "$($this.ApiURL)/api/client/v3/public-key", "", @(), @(), [ref]$sc)
        if ($sc -ne 200) {
            $this.Response.Success = $false; $this.Response.Code = "NETWORK_ERROR"; $this.Response.Message = "Unable to contact public-key endpoint."
            return $false
        }
        $doc = $raw | ConvertFrom-Json
        if (([type]'LegitAuthNative.CryptoEngine')::KeyIdFromPem($doc.publicKeyPem) -ne $doc.keyId) { return $false }
        $this._ResponseKeys[$doc.keyId] = $doc.publicKeyPem
        return $true
    }

    hidden [hashtable] _SendSigned([string]$path, [object]$bodyObj, [bool]$authenticated) {
        if (-not $this._EnsureServerKey()) { return @{ ok = $false; data = $null; code = $this.Response.Code } }
        $bodyJson = if ($bodyObj -is [string]) { $bodyObj } elseif ($bodyObj.Count -eq 0) { "{}" } else { $bodyObj | ConvertTo-Json -Compress -Depth 6 }
        $bodySha = ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($bodyJson)
        $nonce = ([type]'LegitAuthNative.CryptoEngine')::RandomHex(24)
        $ts = [string]$this._TrustedNowMs()

        $hk = New-Object System.Collections.Generic.List[string]
        $hv = New-Object System.Collections.Generic.List[string]
        $hk.Add("X-LegitAuth-Nonce"); $hv.Add($nonce)

        if ($authenticated) {
            if (-not $this._Token) {
                $this.Response.Success = $false; $this.Response.Code = "NOT_SIGNED_IN"; $this.Response.Message = "Sign in first."
                return @{ ok = $false; data = $null; code = "NOT_SIGNED_IN" }
            }
            $tokHash = ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($this._Token)
            $proof = (@{
                type = "legitauth.request.v3"; method = "POST"; path = $path; bodySha256 = $bodySha; nonce = $nonce; timestamp = $ts; tokenHash = $tokHash
            } | ConvertTo-Json -Compress)
            # Reorder exact key sequence matching server proof
            $proof = "{`"type`":`"legitauth.request.v3`",`"method`":`"POST`",`"path`":$(ConvertTo-Json $path -Compress),`"bodySha256`":`"$bodySha`",`"nonce`":`"$nonce`",`"timestamp`":`"$ts`",`"tokenHash`":`"$tokHash`"}"
            $sig = ([type]'LegitAuthNative.CryptoEngine')::Sign($this._SeedB64, $proof)
            $hk.Add("Authorization"); $hv.Add("Bearer $($this._Token)")
            $hk.Add("X-LegitAuth-Timestamp"); $hv.Add($ts)
            $hk.Add("X-LegitAuth-Signature"); $hv.Add($sig)
        }

        $sc = 0
        $raw = ([type]'LegitAuthNative.CryptoEngine')::HttpCall("POST", "$($this.ApiURL)$path", $bodyJson, $hk.ToArray(), $hv.ToArray(), [ref]$sc)
        if ($sc -eq 0 -or -not $raw) {
            $this.Response.Success = $false; $this.Response.Code = "NETWORK_ERROR"; $this.Response.Message = "Network connection failed."
            return @{ ok = $false; data = $null; code = "NETWORK_ERROR" }
        }

        try {
            $outer = $raw | ConvertFrom-Json
            $ver = $outer.verification
            $pem = $this._ResponseKeys[$ver.keyId]
            if (-not $pem -or (([type]'LegitAuthNative.CryptoEngine')::KeyIdFromPem($pem) -ne $ver.keyId) -or -not (([type]'LegitAuthNative.CryptoEngine')::Verify($pem, $ver.signedPayload, $ver.signature))) {
                throw "Ed25519 signature invalid"
            }
            $claims = $ver.signedPayload | ConvertFrom-Json
            if ($claims.type -ne "legitauth.response.v3" -or $claims.keyId -ne $ver.keyId -or [int]$claims.httpStatus -ne $sc -or
                $claims.request.method -ne "POST" -or $claims.request.path -ne $path -or $claims.request.nonce -ne $nonce -or $claims.request.bodySha256 -ne $bodySha) {
                throw "Signed claim mismatch"
            }
            $outerNoVer = $outer | Select-Object -Property * -ExcludeProperty verification
            if (-not ([type]'LegitAuthNative.CryptoEngine')::JsonEqual(($claims.response | ConvertTo-Json -Compress -Depth 10), ($outerNoVer | ConvertTo-Json -Compress -Depth 10))) {
                throw "Signed envelope mismatch"
            }
        } catch {
            $this.Response.Success = $false; $this.Response.Code = "RESPONSE_INVALID"; $this.Response.Message = "Server Ed25519 verification failed: $($_.Exception.Message)"
            return @{ ok = $false; data = $null; code = "RESPONSE_INVALID" }
        }

        $this._Anchor([DateTimeOffset]::Parse($claims.serverTime, [Globalization.CultureInfo]::InvariantCulture).ToUnixTimeMilliseconds())
        $v = $claims.response
        if (-not $v.success -or $sc -ge 400) {
            $this.Response.Success = $false; $this.Response.Code = $v.code; $this.Response.Message = $v.message
            return @{ ok = $false; data = $v.data; code = $v.code }
        }
        $this.Response.Success = $true; $this.Response.Code = $v.code; $this.Response.Message = $v.message
        return @{ ok = $true; data = $v.data; code = $v.code }
    }

    hidden [void] _ApplyUser([object]$d) {
        $this._IdentityId = [string]$d.identityId
        $this.UserData.IdentityId = $this._IdentityId
        if ($d.identity) {
            $id = $d.identity
            $this.UserData.Username = if ($id.type -eq "user") { [string]$id.name } elseif ($id.licenseKey) { [string]$id.licenseKey } else { [string]$id.name }
            $this.UserData.LicenseKey = if ($id.licenseKey) { [string]$id.licenseKey } elseif ($id.type -eq "license") { [string]$id.name } else { "" }
            $this.UserData.HWID = [string]$id.hwid
            $this.UserData.IP = [string]$id.ipAddress
            $this.UserData.Plan = [string]$id.plan
            $this.UserData.Rank = if ($id.plan) { [string]$id.plan } else { "Member" }
            $this.UserData.ExpiresAt = if ($id.expiry) { [string]$id.expiry } else { "Lifetime" }
        }
    }

    [bool] Init() {
        $res = $this._SendSigned("/api/client/v3/initialize", @{ owner_id = $this.OwnerID; secret = $this.Secret; app_name = $this.Name; version = $this.Version }, $false)
        if ($res.ok -and $res.data) {
            $this._AppId = [string]$res.data.appId
            $this.DevMessage = [string]$res.data.devMessage
            $this.ServerVersion = [string]$res.data.version
        }
        return $res.ok
    }

    hidden [bool] _AuthCore([string]$kind, [string]$username, [string]$password, [string]$key) {
        if ($this._Token -or $this._OfflineSession) { $this._Logout($false) }
        $ch = $this._SendSigned("/api/client/v3/challenge", @{ owner_id = $this.OwnerID; secret = $this.Secret; app_name = $this.Name; installationPublicKey = $this._PublicPem }, $false)
        if (-not $ch.ok) {
            if ($ch.code -eq "NETWORK_ERROR" -and $kind -ne "register") { return $this._TryOfflineLogin($kind, $username, $password, $key) }
            return $false
        }
        $opRaw = @{
            type = if ($kind -eq "license") { "license" } else { "user" }
            owner_id = $this.OwnerID; secret = $this.Secret; app_name = $this.Name; version = $this.Version
            hwid = $this.GetHWID(); pc_name = $env:COMPUTERNAME
            username = $username; password = $password; license_key = $key
        } | ConvertTo-Json -Compress
        $proof = "{`"challenge`":$(ConvertTo-Json ([string]$ch.data.payload) -Compress),`"operation`":$(ConvertTo-Json $opRaw -Compress)}"
        $sig = ([type]'LegitAuthNative.CryptoEngine')::Sign($this._SeedB64, $proof)
        $route = if ($kind -eq "register") { "/api/client/v3/register" } else { "/api/client/v3/login" }
        $res = $this._SendSigned($route, @{ challengeId = $ch.data.challengeId; operationPayload = $opRaw; signature = $sig }, $false)
        if (-not $res.ok) { return $false }

        $d = $res.data
        $this._Token = [string]$d.token
        $this._SessionId = [string]$d.sessionId
        $this._AppId = [string]$d.application
        $this.DevMessage = [string]$d.devMessage
        $this.ServerVersion = [string]$d.appVersion
        $this._DeadlineMs = [DateTimeOffset]::Parse([string]$d.accessDeadline, [Globalization.CultureInfo]::InvariantCulture).ToUnixTimeMilliseconds()
        if ($d.heartbeatSeconds) { $this._HeartbeatSec = [Math]::Max(5.0, [Math]::Min(3600.0, [double]$d.heartbeatSeconds)) }
        if ($null -ne $d.jitterSeconds) { $this._JitterSec = [Math]::Max(0.0, [Math]::Min(15.0, [double]$d.jitterSeconds)) }
        $this._ApplyUser($d)
        $this._IdentitySnapshot = @{ identityId = $this._IdentityId; identity = $d.identity }

        $ck = if ($kind -eq "license") { "license" } else { "user" }
        $sec = if ($ck -eq "user") { $password } else { $key }
        $salt = [Convert]::ToBase64String(([type]'LegitAuthNative.CryptoEngine')::RandomBytes(16))
        $this._CredKind = $ck
        $this._CredSalt = $salt
        $this._CredVerifier = ([type]'LegitAuthNative.CryptoEngine')::HashSecretB64Rounds($sec, $salt, 120000)
        $norm = if ($ck -eq "user") { $username.Trim().ToLowerInvariant() } else { $key.Trim() }
        $this._Slot = ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex("$ck`n$norm")
        $this._OfflineSession = $false
        if ($this.AutoHeartbeat) {
            ([type]'LegitAuthNative.CryptoEngine')::StartHeartbeatLoop($this.ApiURL, $this._Token, $this._SeedB64, "", "", $this._HeartbeatSec, $this._JitterSec)
        }
        return $true
    }

    [bool] Login([string]$username, [string]$password) { return $this._AuthCore("user", $username, $password, "") }
    [bool] License([string]$key) { return $this._AuthCore("license", "", "", $key) }
    [bool] Register([string]$username, [string]$password, [string]$key) { return $this._AuthCore("register", $username, $password, $key) }

    [bool] CheckSession() {
        $res = $this._SendSigned("/api/client/v3/session/check", @{}, $true)
        if ($res.ok -and $res.data) {
            $this._DeadlineMs = [DateTimeOffset]::Parse([string]$res.data.accessDeadline, [Globalization.CultureInfo]::InvariantCulture).ToUnixTimeMilliseconds()
            $this._ApplyUser($res.data)
        }
        return $res.ok
    }

    [string] GetVariable([string]$varName) {
        $res = $this._SendSigned("/api/client/v3/data/get", @{ name = $varName }, $true)
        if ($res.ok -and $res.data) { return [string]$res.data.value }
        return ""
    }

    [string] GetMetadata([string]$key) {
        $res = $this._SendSigned("/api/client/v3/metadata/get", @{ key = $key }, $true)
        if ($res.ok -and $res.data) { return [string]$res.data.value }
        return ""
    }

    [bool] GetFlag([string]$key, [bool]$defaultVal) {
        $res = $this._SendSigned("/api/client/v3/flags/check", @{ key = $key }, $true)
        if ($res.ok -and $null -ne $res.data) { return [bool]$res.data.enabled }
        return $defaultVal
    }

    [bool] CheckFlag([string]$key) { return $this.GetFlag($key, $false) }

    [hashtable] GetSignedScript([string]$scriptName) {
        $res = $this._SendSigned("/api/client/v3/scripts/get", @{ name = $scriptName }, $true)
        if (-not $res.ok -or -not $res.data) { return $null }
        try {
            $sp = [string]$res.data.signedPayload
            $sig = [string]$res.data.signature
            $claims = $sp | ConvertFrom-Json
            $kid = [string]$claims.keyId
            $pem = $this._ResponseKeys[$kid]
            if (-not $pem -or (([type]'LegitAuthNative.CryptoEngine')::KeyIdFromPem($pem) -ne $kid) -or -not (([type]'LegitAuthNative.CryptoEngine')::Verify($pem, $sp, $sig))) {
                $this.Response.Success = $false; $this.Response.Code = "SCRIPT_INVALID"; $this.Response.Message = "Signed script verification failed."
                return $null
            }
            $content = [string]$res.data.content
            $sha = ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($content)
            if ($claims.type -ne "legitauth.script.v1" -or $claims.name -ne $scriptName -or $claims.sha256 -ne $sha -or ($this._AppId -and $claims.appId -ne $this._AppId)) {
                $this.Response.Success = $false; $this.Response.Code = "SCRIPT_INVALID"; $this.Response.Message = "Signed script claim mismatch."
                return $null
            }
            return @{ name = [string]$claims.name; runtime = [string]$claims.runtime; content = $content; sha256 = $sha }
        } catch {
            $this.Response.Success = $false; $this.Response.Code = "SCRIPT_INVALID"; $this.Response.Message = $_.Exception.Message
            return $null
        }
    }

    [bool] ChangePassword([string]$currentPassword, [string]$newPassword) {
        $res = $this._SendSigned("/api/client/v3/account/password", @{ currentPassword = $currentPassword; newPassword = $newPassword }, $true)
        if ($res.ok -and $this._CredKind -eq "user") {
            $salt = [Convert]::ToBase64String(([type]'LegitAuthNative.CryptoEngine')::RandomBytes(16))
            $this._CredSalt = $salt
            $this._CredVerifier = ([type]'LegitAuthNative.CryptoEngine')::HashSecretB64Rounds($newPassword, $salt, 120000)
        }
        return $res.ok
    }

    [object] CheckUpdate([bool]$showDialog) {
        $res = $this._SendSigned("/api/client/v3/update/check", @{
            owner_id = $this.OwnerID; secret = $this.Secret; app_name = $this.Name; version = $this.Version
        }, $false)
        if (-not $res.ok -or -not $res.data) { return $null }
        if ($showDialog -and $res.data.updateAvailable) {
            try {
                Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
                ([type]'System.Windows.Forms.MessageBox')::Show("Update v$($res.data.latestVersion) available (current v$($this.Version)).`nDownload: $($res.data.downloadUrl)", "$($this.Name) Update") | Out-Null
            } catch {}
        }
        return $res.data
    }

    [object] StartDeviceLogin() {
        $res = $this._SendSigned("/api/client/v3/device/start", @{
            owner_id = $this.OwnerID; secret = $this.Secret; app_name = $this.Name
            hwid = $this.GetHWID(); installationPublicKey = $this._PublicPem
        }, $false)
        if ($res.ok -and $res.data) { return $res.data }
        return $null
    }

    [bool] PollDeviceLogin([string]$deviceCode) {
        $proof = "{`"action`":`"devicePoll`",`"deviceCode`":$(ConvertTo-Json $deviceCode -Compress)}"
        $sig = ([type]'LegitAuthNative.CryptoEngine')::Sign($this._SeedB64, $proof)
        $res = $this._SendSigned("/api/client/v3/device/poll", @{ deviceCode = $deviceCode; signature = $sig }, $false)
        if ($res.ok -and $res.data -and $res.data.status -eq "approved" -and $res.data.token) {
            $d = $res.data
            $this._Token = [string]$d.token
            $this._SessionId = [string]$d.sessionId
            $this._AppId = [string]$d.application
            $this.DevMessage = [string]$d.devMessage
            $this.ServerVersion = [string]$d.appVersion
            $this._DeadlineMs = [DateTimeOffset]::Parse([string]$d.accessDeadline, [Globalization.CultureInfo]::InvariantCulture).ToUnixTimeMilliseconds()
            if ($d.heartbeatSeconds) { $this._HeartbeatSec = [Math]::Max(5.0, [Math]::Min(3600.0, [double]$d.heartbeatSeconds)) }
            $this._ApplyUser($d)
            $this._IdentitySnapshot = @{ identityId = $this._IdentityId; identity = $d.identity }
            $this._OfflineSession = $false
            if ($this.AutoHeartbeat) {
                ([type]'LegitAuthNative.CryptoEngine')::StartHeartbeatLoop($this.ApiURL, $this._Token, $this._SeedB64, "", "", $this._HeartbeatSec, $this._JitterSec)
            }
            return $true
        }
        return $false
    }

    [bool] SaveCredentials([string]$username, [string]$password) {
        try {
            $k = "$($this._StorageName).credentials"
            $p = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($k) + ".dat")
            $json = (@{ username = $username; password = $password } | ConvertTo-Json -Compress)
            ([type]'LegitAuthNative.CryptoEngine')::DpapiSave($p, $k, $json)
            return $true
        } catch { return $false }
    }

    [hashtable] LoadCredentials() {
        try {
            $k = "$($this._StorageName).credentials"
            $p = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($k) + ".dat")
            $raw = ([type]'LegitAuthNative.CryptoEngine')::DpapiLoad($p, $k)
            if (-not $raw) { return $null }
            $doc = $raw | ConvertFrom-Json
            return @{ username = [string]$doc.username; password = [string]$doc.password }
        } catch { return $null }
    }

    [bool] ClearCredentials() {
        try {
            $k = "$($this._StorageName).credentials"
            $p = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($k) + ".dat")
            if (Test-Path $p) { Remove-Item $p -Force -ErrorAction SilentlyContinue }
            return $true
        } catch { return $false }
    }

    [bool] SaveOfflineAccess() {
        if (-not $this._Token) { $this.Response.Success = $false; $this.Response.Code = "NOT_SIGNED_IN"; $this.Response.Message = "Sign in online first."; return $false }
        $ch = $this._SendSigned("/api/client/v3/offline/challenge", @{}, $true)
        if (-not $ch.ok) { return $false }
        $op = "{`"action`":`"offlinePermit`",`"sessionId`":$(ConvertTo-Json $this._SessionId -Compress)}"
        $proof = "{`"challenge`":$(ConvertTo-Json ([string]$ch.data.payload) -Compress),`"operation`":$(ConvertTo-Json $op -Compress)}"
        $sig = ([type]'LegitAuthNative.CryptoEngine')::Sign($this._SeedB64, $proof)
        $perm = $this._SendSigned("/api/client/v3/offline/permit", @{ challengeId = $ch.data.challengeId; signature = $sig }, $true)
        if (-not $perm.ok) { return $false }

        $rec = @{
            appId = $this._AppId; identityId = $this._IdentityId; kind = $this._CredKind
            salt = $this._CredSalt; verifier = $this._CredVerifier; iterations = 120000; permit = $perm.data
            trustedTime = $this._TrustedNowMs(); localTime = $this._WallMs(); user = $this._IdentitySnapshot
        }
        $recJson = $rec | ConvertTo-Json -Compress -Depth 8
        $k = "$($this._StorageName).offline.$($this._Slot)"
        $p = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($k) + ".dat")
        ([type]'LegitAuthNative.CryptoEngine')::DpapiSave($p, $k, $recJson)
        return $true
    }

    hidden [bool] _ValidOfflineRecord([object]$rec) {
        try {
            if ($this._WallMs() -lt $this._AnchorWallMs -or $this._WallMs() -lt [int64]$rec.localTime) { return $false }
            $payload = [string]$rec.permit.signedPayload
            $sig = [string]$rec.permit.signature
            $claims = $payload | ConvertFrom-Json
            $pem = $this._ResponseKeys[[string]$claims.keyId]
            if (-not $pem -or -not (([type]'LegitAuthNative.CryptoEngine')::Verify($pem, $payload, $sig))) { return $false }
            $recNow = if ($this._ServerEpochMs -ne 0) { $this._TrustedNowMs() } else { [int64]$rec.trustedTime + $this._WallMs() - [int64]$rec.localTime }
            return ($claims.type -eq "legitauth.offline.v1" -and $claims.appId -eq $rec.appId -and $claims.subjectId -eq $rec.identityId -and
                    $claims.installationKeyHash -eq $this._InstallHash -and ($recNow + 5000) -ge [int64]$claims.issuedAt -and $recNow -lt [int64]$claims.expiresAt)
        } catch { return $false }
    }

    hidden [bool] _TryOfflineLogin([string]$kind, [string]$username, [string]$password, [string]$key) {
        $norm = if ($kind -eq "user") { $username.Trim().ToLowerInvariant() } else { $key.Trim() }
        $s = ([type]'LegitAuthNative.CryptoEngine')::Sha256Hex("$kind`n$norm")
        $k = "$($this._StorageName).offline.$s"
        $p = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($k) + ".dat")
        $raw = ([type]'LegitAuthNative.CryptoEngine')::DpapiLoad($p, $k)
        if (-not $raw) { return $false }
        $rec = $raw | ConvertFrom-Json
        if (-not $this._ValidOfflineRecord($rec)) { return $false }
        $iters = if ($rec.iterations) { [int]$rec.iterations } else { 60000 }
        $actual = ([type]'LegitAuthNative.CryptoEngine')::HashSecretB64Rounds($(if ($kind -eq "user") { $password } else { $key }), [string]$rec.salt, $iters)
        if ($actual -ne [string]$rec.verifier) {
            $this.Response.Success = $false; $this.Response.Code = "INVALID_CREDENTIALS"; $this.Response.Message = "Incorrect offline credentials."
            return $false
        }
        if ($this._ServerEpochMs -eq 0) { $this._Anchor([int64]$rec.trustedTime + $this._WallMs() - [int64]$rec.localTime) }
        $this._AppId = [string]$rec.appId; $this._IdentityId = [string]$rec.identityId; $this._Slot = $s
        $this._OfflineRecord = $rec; $this._OfflineSession = $true
        $this._ApplyUser($rec.user)
        $this.Response.Success = $true; $this.Response.Code = "OFFLINE_ACCESS"; $this.Response.Message = "Signed in with verified offline permit."
        return $true
    }

    [bool] HasAccess() {
        return ($this._Token -and $this._DeadlineMs -gt $this._TrustedNowMs()) -or ($this._OfflineSession -and $this._ValidOfflineRecord($this._OfflineRecord))
    }

    [void] Log([string]$message) {
        $null = $this._SendSigned("/api/client/v3/logs/add", @{ message = $message }, $true)
    }

    [void] Logout() { $this._Logout($true) }

    hidden [void] _Logout([bool]$clearOffline) {
        ([type]'LegitAuthNative.CryptoEngine')::StopHeartbeatLoop()
        if ($this._Token) { $null = $this._SendSigned("/api/client/v3/session/logout", @{}, $true) }
        $this._Token = ""; $this._SessionId = ""; $this._DeadlineMs = 0; $this._OfflineSession = $false
        $this.UserData = [LegitAuthUserData]::new()
        if ($clearOffline -and $this._Slot) {
            $k = "$($this._StorageName).offline.$($this._Slot)"
            $p = Join-Path $this._StoreDir (([type]'LegitAuthNative.CryptoEngine')::Sha256Hex($k) + ".dat")
            if (Test-Path $p) { Remove-Item $p -Force -ErrorAction SilentlyContinue }
            $this._Slot = ""
        }
    }
}
