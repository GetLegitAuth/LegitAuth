// LegitAuth Official C# SDK (Ed25519 Cryptographic Edition)
// Features: Pure C# RFC 8032 Ed25519 Request/Response Signing (Zero NuGet), Anti-Replay Nonces,
// Windows DPAPI Storage, SMBIOS+SID Strong HWID, Server-Anchored Clock, Auto-Heartbeat,
// Signed Offline Permits, Remote Variables, Active Anti-Tamper Watchdog, and 100% LegitAuthApp Compatibility.
// Compatible with .NET Framework 4.5+ (csc.exe) through .NET 9 & Native AOT (Zero Reflection JSON).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace LegitAuth
{
    public enum FailureKind
    {
        Server,
        Network,
        Security,
        Cancelled,
        Storage
    }

    public enum ConnectionState
    {
        Disconnected,
        Online,
        Untrusted,
        Disposed
    }

    public sealed class LegitAuthException : Exception
    {
        public string Code { get; private set; }
        public string RequestId { get; private set; }
        public int Status { get; private set; }
        public FailureKind Kind { get; private set; }
        public LJsonNode PayloadData { get; private set; }

        public LegitAuthException(string code, string message, FailureKind kind, int status = 0, string requestId = "", LJsonNode data = null)
            : base(message)
        {
            Code = code ?? "ERROR";
            Kind = kind;
            Status = status;
            RequestId = requestId ?? "";
            PayloadData = data;
        }
    }

    public sealed class Result<T>
    {
        public bool Success { get; internal set; }
        public string Code { get; internal set; }
        public string Message { get; internal set; }
        public string RequestId { get; internal set; }
        public T Data { get; internal set; }

        public Result()
        {
            Code = "";
            Message = "";
            RequestId = "";
        }
    }

    public class Response
    {
        public bool success { get; set; }
        public string message { get; set; }
        public string code { get; set; }

        public Response()
        {
            success = false;
            message = string.Empty;
            code = string.Empty;
        }
    }

    public class AppData
    {
        public string app_name { get; set; }
        public string version { get; set; }
        public string dev_message { get; set; }
        public bool status_enabled { get; set; }

        public AppData()
        {
            app_name = string.Empty;
            version = string.Empty;
            dev_message = string.Empty;
            status_enabled = true;
        }
    }

    public class UserData
    {
        internal static readonly UserData Empty = new UserData();
        public string IdentityId { get; set; }
        public string LoginType { get; set; }
        public string Username { get; set; }
        public string LicenseKey { get; set; }
        public string HWID { get; set; }
        public string IpAddress { get; set; }
        public string Plan { get; set; }
        public DateTimeOffset? ExpiryDate { get; set; }
        public DateTimeOffset? RegisteredAt { get; set; }
        public DateTimeOffset? LastLogin { get; set; }
        public bool IsLifetime { get; set; }

        // Backward-compatible property aliases
        public string username { get { return Username; } set { Username = value ?? ""; } }
        public string hwid { get { return HWID; } set { HWID = value ?? ""; } }
        public string ip { get { return IpAddress; } set { IpAddress = value ?? ""; } }
        public string rank { get; set; }
        public string expires_at { get; set; }
        public string created_at { get; set; }

        public UserData()
        {
            IdentityId = "";
            LoginType = "";
            Username = "";
            LicenseKey = "";
            HWID = "";
            IpAddress = "";
            Plan = "";
            rank = "Member";
            expires_at = "";
            created_at = "";
        }

        internal static UserData From(LJsonNode data)
        {
            var identity = data != null ? data["identity"] : null;
            string type = identity != null ? identity.Str("type") : "";
            string expRaw = identity != null && identity["expiry"] != null && !identity["expiry"].IsNull ? identity.Str("expiry") : "";
            string regRaw = identity != null ? identity.Str("registeredAt") : "";
            string uname = type == "user" && identity != null ? identity.Str("name") : "";
            string lkey = identity != null ? (!string.IsNullOrEmpty(identity.Str("licenseKey")) ? identity.Str("licenseKey") : (type == "license" ? identity.Str("name") : "")) : "";
            string plan = identity != null ? identity.Str("plan") : "";
            return new UserData
            {
                IdentityId = data != null ? data.Str("identityId") : "",
                LoginType = type,
                Username = !string.IsNullOrEmpty(uname) ? uname : lkey,
                LicenseKey = lkey,
                HWID = identity != null ? identity.Str("hwid") : "",
                IpAddress = identity != null ? identity.Str("ipAddress") : "",
                Plan = plan,
                rank = !string.IsNullOrEmpty(plan) ? plan : "Member",
                ExpiryDate = ParseDate(expRaw),
                RegisteredAt = ParseDate(regRaw),
                LastLogin = identity != null ? ParseDate(identity.Str("lastLogin")) : null,
                IsLifetime = string.IsNullOrEmpty(expRaw),
                expires_at = string.IsNullOrEmpty(expRaw) ? "Lifetime" : expRaw,
                created_at = regRaw
            };
        }

        private static DateTimeOffset? ParseDate(string raw)
        {
            DateTimeOffset dt;
            if (!string.IsNullOrEmpty(raw) && DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt))
                return dt;
            return null;
        }
    }

    public sealed class SessionInfo
    {
        public string SessionId { get; internal set; }
        public string IdentityId { get; internal set; }
        public string Application { get; internal set; }
        public DateTimeOffset AccessDeadline { get; internal set; }
        public UserData User { get; internal set; }
    }

    public interface IProtectedStore
    {
        string Load(string name);
        void Save(string name, string value);
        void Delete(string name);
    }

    public sealed class WindowsDpapiStore : IProtectedStore
    {
        private readonly string _directory;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct DATA_BLOB
        {
            public int cbData;
            public IntPtr pbData;
        }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool CryptProtectData(ref DATA_BLOB pPlainText, string szDescription, ref DATA_BLOB pEntropy, IntPtr pReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pCipherText);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool CryptUnprotectData(ref DATA_BLOB pCipherText, IntPtr ppszDataDescr, ref DATA_BLOB pEntropy, IntPtr pReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pPlainText);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr hMem);

        public WindowsDpapiStore(string directory)
        {
            _directory = Path.GetFullPath(directory);
            Directory.CreateDirectory(_directory);
        }

        private string FilePath(string name)
        {
            return Path.Combine(_directory, CryptoV3.Sha256Hex(name) + ".dat");
        }

        public string Load(string name)
        {
            string path = FilePath(name);
            if (!File.Exists(path)) return null;
            byte[] cipher = File.ReadAllBytes(path);
            if (cipher.Length > 1048576) throw new IOException("Protected state too large.");
            byte[] plain = DpapiUnprotect(cipher, Encoding.UTF8.GetBytes(name));
            return Encoding.UTF8.GetString(plain);
        }

        public void Save(string name, string value)
        {
            string path = FilePath(name);
            string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                byte[] cipher = DpapiProtect(Encoding.UTF8.GetBytes(value), Encoding.UTF8.GetBytes(name));
                using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(cipher, 0, cipher.Length);
                    fs.Flush(true);
                }
                if (File.Exists(path)) File.Replace(temp, path, null);
                else File.Move(temp, path);
            }
            finally
            {
                if (File.Exists(temp)) File.Delete(temp);
            }
        }

        public void Delete(string name)
        {
            string path = FilePath(name);
            if (File.Exists(path)) File.Delete(path);
        }

        private static byte[] DpapiProtect(byte[] data, byte[] entropy)
        {
            var inBlob = new DATA_BLOB();
            var entBlob = new DATA_BLOB();
            var outBlob = new DATA_BLOB();
            GCHandle hIn = GCHandle.Alloc(data, GCHandleType.Pinned);
            GCHandle hEnt = GCHandle.Alloc(entropy, GCHandleType.Pinned);
            try
            {
                inBlob.cbData = data.Length;
                inBlob.pbData = hIn.AddrOfPinnedObject();
                entBlob.cbData = entropy.Length;
                entBlob.pbData = hEnt.AddrOfPinnedObject();
                if (!CryptProtectData(ref inBlob, "LegitAuth", ref entBlob, IntPtr.Zero, IntPtr.Zero, 0x01, ref outBlob))
                    throw new CryptographicException(Marshal.GetLastWin32Error());
                byte[] res = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
                return res;
            }
            finally
            {
                if (hIn.IsAllocated) hIn.Free();
                if (hEnt.IsAllocated) hEnt.Free();
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }

        private static byte[] DpapiUnprotect(byte[] cipher, byte[] entropy)
        {
            var inBlob = new DATA_BLOB();
            var entBlob = new DATA_BLOB();
            var outBlob = new DATA_BLOB();
            GCHandle hIn = GCHandle.Alloc(cipher, GCHandleType.Pinned);
            GCHandle hEnt = GCHandle.Alloc(entropy, GCHandleType.Pinned);
            try
            {
                inBlob.cbData = cipher.Length;
                inBlob.pbData = hIn.AddrOfPinnedObject();
                entBlob.cbData = entropy.Length;
                entBlob.pbData = hEnt.AddrOfPinnedObject();
                if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, 0x01, ref outBlob))
                    throw new CryptographicException(Marshal.GetLastWin32Error());
                byte[] res = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
                return res;
            }
            finally
            {
                if (hIn.IsAllocated) hIn.Free();
                if (hEnt.IsAllocated) hEnt.Free();
                if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
            }
        }
    }

    public sealed class MemoryStore : IProtectedStore
    {
        private readonly Dictionary<string, string> _values = new Dictionary<string, string>();
        public string Load(string name) { lock (_values) { string v; return _values.TryGetValue(name, out v) ? v : null; } }
        public void Save(string name, string value) { lock (_values) { _values[name] = value; } }
        public void Delete(string name) { lock (_values) { _values.Remove(name); } }
    }

    public sealed class ClientOptions
    {
        public string AppName { get; set; }
        public string OwnerId { get; set; }
        public string Secret { get; set; }
        public string Version { get; set; }
        public string HardwareId { get; set; }
        public Uri Endpoint { get; set; }
        public IReadOnlyDictionary<string, string> ResponseKeys { get; set; }
        public IProtectedStore Storage { get; set; }
        public TimeSpan RequestBudget { get; set; }
        public bool AutomaticHeartbeat { get; set; }
        public bool AutoProtect { get; set; }
        public int RetryLimit { get; set; }
        public bool AllowLocalHttp { get; set; }
        public bool AllowPublicKeyBootstrap { get; set; }
        public HttpMessageHandler CustomHttpHandler { get; set; }

        public ClientOptions()
        {
            Version = "1.0";
            Endpoint = new Uri("https://legitauth.site");
            ResponseKeys = new Dictionary<string, string>();
            RequestBudget = TimeSpan.FromSeconds(15);
            AutomaticHeartbeat = true;
            AutoProtect = true;
            RetryLimit = 2;
        }
    }

    public sealed class LegitAuthClient : IDisposable
    {
        internal const string PinnedKeyId = "__LEGITAUTH_ED25519_KEY_ID__";
        internal const string PinnedPublicPem = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
        private const string ApiPrefix = "/api/client/v3";

        private readonly ClientOptions _options;
        private readonly Dictionary<string, string> _responseKeys;
        private readonly HttpClient _http;
        private readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
        private readonly CancellationTokenSource _lifetime = new CancellationTokenSource();
        private CancellationTokenSource _heartbeatCts;
        private CancellationTokenSource _tamperCts;

        private readonly byte[] _seed = new byte[32];
        private readonly bool _storageOk;
        private readonly LegitAuthException _storageError;
        private readonly string _storageName, _identityName, _publicPem, _installationHash;

        private string _token, _sessionId, _appId, _identityId, _slot;
        private LJsonNode _offlineRecord, _credential, _identitySnapshot;
        private bool _offlineSession, _disposed, _loggingOut;
        private long _serverEpoch, _anchorTicks, _anchorWall, _deadline;
        private double _heartbeatSeconds = 60, _jitterSeconds = 5;
        private UserData _currentUser = UserData.Empty;

        public event Action<ConnectionState> ConnectionChanged;
        public event Action<LegitAuthException> SessionInvalidated;
        public ConnectionState Connection { get; private set; }
        public UserData User { get { return HasAccess ? _currentUser : UserData.Empty; } }
        public string DevMessage { get; private set; }
        public string ServerVersion { get; private set; }

        public static ClientOptions DefaultOptions(string appName, string ownerId, string secret, string version = "1.0")
        {
            var keys = new Dictionary<string, string>();
            bool hasPinned = !string.IsNullOrEmpty(PinnedPublicPem) && !PinnedPublicPem.StartsWith("__LEGITAUTH", StringComparison.Ordinal);
            if (hasPinned)
                keys[CryptoV3.KeyIdFromPem(PinnedPublicPem)] = PinnedPublicPem;

            IProtectedStore store;
            try
            {
                store = new WindowsDpapiStore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LegitAuth", "v3"));
            }
            catch
            {
                store = new MemoryStore();
            }

            return new ClientOptions
            {
                AppName = appName,
                OwnerId = ownerId,
                Secret = secret,
                Version = version,
                HardwareId = GetStrongHWID(),
                Endpoint = new Uri("https://legitauth.site"),
                Storage = store,
                ResponseKeys = keys,
                AllowLocalHttp = true,
                AllowPublicKeyBootstrap = !hasPinned
            };
        }

        public LegitAuthClient(string appName, string ownerId, string secret, string version = "1.0", bool autoProtect = true, string apiBase = null)
            : this(Configure(appName, ownerId, secret, version, autoProtect, apiBase))
        {
        }

        private static ClientOptions Configure(string appName, string ownerId, string secret, string version, bool autoProtect, string apiBase)
        {
            var opt = DefaultOptions(appName, ownerId, secret, version);
            opt.AutoProtect = autoProtect;
            if (!string.IsNullOrEmpty(apiBase))
            {
                string clean = apiBase.Trim().TrimEnd('/');
                if (clean.EndsWith("/api/client/v3", StringComparison.OrdinalIgnoreCase))
                    clean = clean.Substring(0, clean.Length - "/api/client/v3".Length);
                else if (clean.EndsWith("/api/client", StringComparison.OrdinalIgnoreCase))
                    clean = clean.Substring(0, clean.Length - "/api/client".Length);
                opt.Endpoint = new Uri(clean);
            }
            return opt;
        }

        public LegitAuthClient(ClientOptions options)
        {
            if (options == null || options.Storage == null ||
                string.IsNullOrEmpty(options.OwnerId) || string.IsNullOrEmpty(options.Secret) || string.IsNullOrEmpty(options.AppName))
            {
                throw new ArgumentException("Provide AppName, OwnerId, Secret and Storage.");
            }
            bool hasKeys = options.ResponseKeys != null && options.ResponseKeys.Count > 0;
            if (!hasKeys && !options.AllowPublicKeyBootstrap)
                throw new ArgumentException("Provide pinned ResponseKeys (download SDK from legitauth.site/download/auth).");

            if (options.Endpoint.Scheme != "https" && !(options.AllowLocalHttp && options.Endpoint.Scheme == "http" && options.Endpoint.IsLoopback))
                throw new ArgumentException("Use HTTPS API endpoint (HTTP allowed only for loopback testing).");

            try
            {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288 | SecurityProtocolType.Tls12;
                ServicePointManager.DefaultConnectionLimit = 64;
                ServicePointManager.Expect100Continue = false;
            }
            catch { }

            _options = options;
            _responseKeys = hasKeys ? new Dictionary<string, string>((IDictionary<string, string>)options.ResponseKeys) : new Dictionary<string, string>();
            if (string.IsNullOrEmpty(_options.HardwareId)) _options.HardwareId = GetStrongHWID();
            Connection = ConnectionState.Disconnected;
            DevMessage = "";
            ServerVersion = "";

            string baseKey = options.Endpoint.AbsoluteUri + "\n" + options.OwnerId + "\n" + options.AppName + "\n" + options.HardwareId;
            _storageName = "legitauth.v3." + CryptoV3.Sha256Hex(baseKey);
            _identityName = "legitauth.v3.identity." + CryptoV3.Sha256Hex(options.Endpoint.AbsoluteUri + "\n" + options.HardwareId);

            try
            {
                string saved = options.Storage.Load(_identityName);
                byte[] loaded = saved == null ? CryptoV3.RandomBytes(32) : Convert.FromBase64String(saved);
                if (loaded.Length != 32) throw new Exception("Invalid seed");
                Buffer.BlockCopy(loaded, 0, _seed, 0, 32);
                if (saved == null) options.Storage.Save(_identityName, Convert.ToBase64String(_seed));
                _publicPem = CryptoV3.PublicPemFromSeed(_seed);
                _installationHash = CryptoV3.KeyIdFromPem(_publicPem);
                _storageOk = true;
            }
            catch
            {
                Array.Clear(_seed, 0, _seed.Length);
                _publicPem = "";
                _installationHash = "";
                _storageError = new LegitAuthException("STORAGE_INVALID", "Protected DPAPI SDK state could not be read or saved.", FailureKind.Storage);
            }

            var handler = options.CustomHttpHandler ?? new HttpClientHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate };
            _http = new HttpClient(handler, options.CustomHttpHandler == null) { Timeout = Timeout.InfiniteTimeSpan };
            _http.DefaultRequestHeaders.Add("User-Agent", "LegitAuth-CSharp/3.0");

            if (_options.AutoProtect) StartAntiTamperWatchdog();
        }

        private async Task EnsureResponseKeyAsync(CancellationToken cancel)
        {
            if (_responseKeys.Count > 0) return;
            if (!_options.AllowPublicKeyBootstrap)
                throw new LegitAuthException("KEY_MISSING", "No pinned Ed25519 response key configured.", FailureKind.Security);
            try
            {
                using (var resp = await _http.GetAsync(new Uri(_options.Endpoint, ApiPrefix + "/public-key"), cancel).ConfigureAwait(false))
                {
                    string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                    var doc = LJsonNode.Parse(text);
                    string pem = doc.Str("publicKeyPem");
                    string kid = doc.Str("keyId");
                    if (string.IsNullOrEmpty(pem) || string.IsNullOrEmpty(kid) || CryptoV3.KeyIdFromPem(pem) != kid)
                        throw new Exception("Invalid public-key payload");
                    _responseKeys[kid] = pem;
                }
            }
            catch
            {
                throw new LegitAuthException("NETWORK_ERROR", "Unable to fetch Ed25519 public key from server.", FailureKind.Network);
            }
        }

        private static long WallNow()
        {
            return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds;
        }

        private void Anchor(long serverMs)
        {
            _serverEpoch = serverMs;
            _anchorTicks = Stopwatch.GetTimestamp();
            _anchorWall = WallNow();
        }

        private long TrustedNow()
        {
            return _serverEpoch == 0
                ? WallNow()
                : _serverEpoch + (long)((Stopwatch.GetTimestamp() - _anchorTicks) * 1000.0 / Stopwatch.Frequency);
        }

        private void SetConnection(ConnectionState st)
        {
            if (Connection == st) return;
            Connection = st;
            try { var h = ConnectionChanged; if (h != null) h(st); } catch { }
        }

        public bool HasAccess
        {
            get { return !_disposed && !_loggingOut && ((_token != null && _deadline > TrustedNow()) || ValidOffline(true)); }
        }

        public async Task<Result<LJsonNode>> InitializeAsync(CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var body = LJsonNode.Obj()
                    .Set("owner_id", _options.OwnerId)
                    .Set("secret", _options.Secret)
                    .Set("app_name", _options.AppName)
                    .Set("version", _options.Version);
                var val = await ExecuteAsync(ApiPrefix + "/initialize", body, false, true, cancel).ConfigureAwait(false);
                var data = val["data"];
                if (data != null)
                {
                    _appId = data.Str("appId");
                    DevMessage = data.Str("devMessage");
                    ServerVersion = data.Str("version");
                }
                return ToResult<LJsonNode>(val, data);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
        }

        public Result<LJsonNode> InitializeSync()
        {
            return Task.Run(() => InitializeAsync()).GetAwaiter().GetResult();
        }

        public Task<Result<SessionInfo>> LicenseAsync(string licenseKey, CancellationToken cancel = default(CancellationToken))
        {
            return LoginCoreAsync("license", "", "", licenseKey, cancel);
        }

        public Result<SessionInfo> LicenseSync(string licenseKey)
        {
            return Task.Run(() => LicenseAsync(licenseKey)).GetAwaiter().GetResult();
        }

        public Task<Result<SessionInfo>> LoginAsync(string username, string password, CancellationToken cancel = default(CancellationToken))
        {
            return LoginCoreAsync("user", username, password, "", cancel);
        }

        public Result<SessionInfo> LoginSync(string username, string password)
        {
            return Task.Run(() => LoginAsync(username, password)).GetAwaiter().GetResult();
        }

        public Task<Result<SessionInfo>> RegisterAsync(string username, string password, string licenseKey, CancellationToken cancel = default(CancellationToken))
        {
            return LoginCoreAsync("register", username, password, licenseKey, cancel);
        }

        public Result<SessionInfo> RegisterSync(string username, string password, string licenseKey)
        {
            return Task.Run(() => RegisterAsync(username, password, licenseKey)).GetAwaiter().GetResult();
        }

        private async Task<Result<SessionInfo>> LoginCoreAsync(string kind, string username, string password, string licenseKey, CancellationToken cancel)
        {
            if (_disposed) return FailResult<SessionInfo>(new LegitAuthException("CLIENT_DISPOSED", "SDK disposed.", FailureKind.Cancelled));
            await _gate.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                if (_token != null || _offlineSession)
                    return FailResult<SessionInfo>(new LegitAuthException("ALREADY_SIGNED_IN", "Sign out before starting another session.", FailureKind.Server));

                _loggingOut = false;
                LJsonNode chData;
                try
                {
                    var chReq = LJsonNode.Obj()
                        .Set("owner_id", _options.OwnerId)
                        .Set("secret", _options.Secret)
                        .Set("app_name", _options.AppName)
                        .Set("installationPublicKey", _publicPem);
                    var chResp = await SendAsync(ApiPrefix + "/challenge", chReq, false, true, cancel).ConfigureAwait(false);
                    chData = chResp["data"];
                }
                catch (LegitAuthException ex)
                {
                    if (ex.Kind == FailureKind.Network && kind != "register")
                    {
                        var off = TryOfflineLogin(kind, username, password, licenseKey);
                        if (off != null) return off;
                    }
                    return FailResult<SessionInfo>(ex);
                }

                var opObj = LJsonNode.Obj()
                    .Set("type", kind == "license" ? "license" : "user")
                    .Set("owner_id", _options.OwnerId)
                    .Set("secret", _options.Secret)
                    .Set("app_name", _options.AppName)
                    .Set("version", _options.Version)
                    .Set("hwid", _options.HardwareId)
                    .Set("pc_name", Environment.MachineName)
                    .Set("username", username ?? "")
                    .Set("password", password ?? "")
                    .Set("license_key", licenseKey ?? "");

                string opRaw = opObj.ToJson();
                string challengePayload = chData.Str("payload");
                string proofJson = LJsonNode.Obj().Set("challenge", challengePayload).Set("operation", opRaw).ToJson();
                string sig = CryptoV3.Sign(_seed, Encoding.UTF8.GetBytes(proofJson));

                var authReq = LJsonNode.Obj()
                    .Set("challengeId", chData.Str("challengeId"))
                    .Set("operationPayload", opRaw)
                    .Set("signature", sig);

                string route = kind == "register" ? (ApiPrefix + "/register") : (ApiPrefix + "/login");
                var resp = await SendAsync(route, authReq, false, false, cancel).ConfigureAwait(false);
                var data = resp["data"];

                _token = data.Str("token");
                _sessionId = data.Str("sessionId");
                _identityId = data.Str("identityId");
                _appId = data.Str("application");
                DevMessage = data.Str("devMessage");
                ServerVersion = data.Str("appVersion");

                string credKind = kind == "license" ? "license" : "user";
                _slot = SlotOf(credKind, username, licenseKey);
                byte[] salt = CryptoV3.RandomBytes(16);
                _credential = LJsonNode.Obj()
                    .Set("kind", credKind)
                    .Set("salt", Convert.ToBase64String(salt))
                    .Set("verifier", HashSecret(credKind == "user" ? password : licenseKey, salt));

                AcceptLease(data);
                _currentUser = UserData.From(data);
                _identitySnapshot = LJsonNode.Obj()
                    .Set("identityId", _identityId)
                    .Set("identity", data["identity"]);

                StartHeartbeat();

                return ToResult(resp, new SessionInfo
                {
                    SessionId = _sessionId,
                    IdentityId = _identityId,
                    Application = _appId,
                    AccessDeadline = DateTimeOffset.FromUnixTimeMilliseconds(_deadline),
                    User = _currentUser
                });
            }
            catch (LegitAuthException ex)
            {
                return FailResult<SessionInfo>(ex);
            }
            finally
            {
                _gate.Release();
            }
        }

        public async Task<Result<LJsonNode>> CheckSessionAsync(CancellationToken cancel = default(CancellationToken))
        {
            await _gate.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                var resp = await SendAsync(ApiPrefix + "/session/check", LJsonNode.Obj(), true, true, cancel).ConfigureAwait(false);
                AcceptLease(resp["data"]);
                _currentUser = UserData.From(resp["data"]);
                return ToResult<LJsonNode>(resp, resp["data"]);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
            finally
            {
                _gate.Release();
            }
        }

        public async Task<Result<string>> GetVariableAsync(string name, CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/data/get", LJsonNode.Obj().Set("name", name ?? ""), true, true, cancel).ConfigureAwait(false);
                var data = resp["data"];
                return ToResult<string>(resp, data != null ? data.Str("value") : "");
            }
            catch (LegitAuthException ex)
            {
                return FailResult<string>(ex);
            }
        }

        public async Task<Result<LJsonNode>> LogAsync(string message, CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/logs/add", LJsonNode.Obj().Set("message", message ?? ""), true, false, cancel).ConfigureAwait(false);
                return ToResult<LJsonNode>(resp, resp["data"]);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
        }

        public async Task<Result<string>> GetMetadataAsync(string key, CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/metadata/get", LJsonNode.Obj().Set("key", key ?? ""), true, true, cancel).ConfigureAwait(false);
                var data = resp["data"];
                return ToResult<string>(resp, data != null ? data.Str("value") : "");
            }
            catch (LegitAuthException ex)
            {
                return FailResult<string>(ex);
            }
        }

        public async Task<Result<bool>> CheckFlagAsync(string key, CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/flags/check", LJsonNode.Obj().Set("key", key ?? ""), true, true, cancel).ConfigureAwait(false);
                var data = resp["data"];
                return ToResult<bool>(resp, data != null && data.Bool("enabled"));
            }
            catch (LegitAuthException ex)
            {
                return FailResult<bool>(ex);
            }
        }

        public async Task<Result<string>> GetSignedScriptAsync(string name, CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/scripts/get", LJsonNode.Obj().Set("name", name ?? ""), true, true, cancel).ConfigureAwait(false);
                var data = resp["data"];
                string sp = data != null ? data.Str("signedPayload") : "";
                string sig = data != null ? data.Str("signature") : "";
                var claims = LJsonNode.Parse(sp);
                string kid = claims.Str("keyId");
                string pem;
                if (!_responseKeys.TryGetValue(kid, out pem) || CryptoV3.KeyIdFromPem(pem) != kid ||
                    !CryptoV3.Verify(pem, Encoding.UTF8.GetBytes(sp), sig) ||
                    claims.Str("type") != "legitauth.script.v1" || claims.Str("appId") != _appId ||
                    claims.Str("sha256") != CryptoV3.Sha256Hex(claims.Str("content")))
                {
                    throw new LegitAuthException("SCRIPT_INVALID", "Remote script Ed25519 signature verification failed.", FailureKind.Security);
                }
                return ToResult<string>(resp, claims.Str("content"));
            }
            catch (LegitAuthException ex)
            {
                return FailResult<string>(ex);
            }
        }

        public async Task<Result<LJsonNode>> ChangePasswordAsync(string currentPassword, string newPassword, CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/account/password", LJsonNode.Obj().Set("currentPassword", currentPassword ?? "").Set("newPassword", newPassword ?? ""), true, false, cancel).ConfigureAwait(false);
                return ToResult<LJsonNode>(resp, resp["data"]);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
        }

        public async Task<Result<LJsonNode>> CheckUpdateAsync(CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/update/check", LJsonNode.Obj().Set("owner_id", _options.OwnerId).Set("secret", _options.Secret).Set("app_name", _options.AppName).Set("version", _options.Version), false, true, cancel).ConfigureAwait(false);
                return ToResult<LJsonNode>(resp, resp["data"]);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
        }

        public async Task<Result<LJsonNode>> StartDeviceLoginAsync(CancellationToken cancel = default(CancellationToken))
        {
            try
            {
                var resp = await ExecuteAsync(ApiPrefix + "/device/start", LJsonNode.Obj()
                    .Set("owner_id", _options.OwnerId).Set("secret", _options.Secret).Set("app_name", _options.AppName)
                    .Set("hwid", _options.HardwareId).Set("installationPublicKey", _publicPem), false, true, cancel).ConfigureAwait(false);
                return ToResult<LJsonNode>(resp, resp["data"]);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
        }

        public async Task<Result<SessionInfo>> PollDeviceLoginAsync(string deviceCode, CancellationToken cancel = default(CancellationToken))
        {
            await _gate.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                string proof = LJsonNode.Obj().Set("action", "devicePoll").Set("deviceCode", deviceCode ?? "").ToJson();
                string sig = CryptoV3.Sign(_seed, Encoding.UTF8.GetBytes(proof));
                var resp = await SendAsync(ApiPrefix + "/device/poll", LJsonNode.Obj().Set("deviceCode", deviceCode ?? "").Set("signature", sig), false, true, cancel).ConfigureAwait(false);
                var data = resp["data"];
                if (data == null || data.Str("status") == "pending")
                    return ToResult<SessionInfo>(resp, null);

                _token = data.Str("token");
                _sessionId = data.Str("sessionId");
                _identityId = data.Str("identityId");
                _appId = data.Str("application");
                DevMessage = data.Str("devMessage");
                ServerVersion = data.Str("appVersion");
                AcceptLease(data);
                _currentUser = UserData.From(data);
                _identitySnapshot = LJsonNode.Obj().Set("identityId", _identityId).Set("identity", data["identity"]);
                StartHeartbeat();
                return ToResult(resp, new SessionInfo { SessionId = _sessionId, IdentityId = _identityId, Application = _appId, AccessDeadline = DateTimeOffset.FromUnixTimeMilliseconds(_deadline), User = _currentUser });
            }
            catch (LegitAuthException ex)
            {
                return FailResult<SessionInfo>(ex);
            }
            finally
            {
                _gate.Release();
            }
        }

        public async Task<Result<LJsonNode>> SaveOfflineAccessAsync(CancellationToken cancel = default(CancellationToken))
        {
            await _gate.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                if (_token == null || _credential == null)
                    throw new LegitAuthException("NOT_SIGNED_IN", "Sign in online before saving offline access.", FailureKind.Server);

                var chResp = await SendAsync(ApiPrefix + "/offline/challenge", LJsonNode.Obj(), true, false, cancel).ConfigureAwait(false);
                var chData = chResp["data"];
                string opJson = LJsonNode.Obj().Set("action", "offlinePermit").Set("sessionId", _sessionId).ToJson();
                string proof = LJsonNode.Obj().Set("challenge", chData.Str("payload")).Set("operation", opJson).ToJson();
                string sig = CryptoV3.Sign(_seed, Encoding.UTF8.GetBytes(proof));

                var permitResp = await SendAsync(ApiPrefix + "/offline/permit", LJsonNode.Obj().Set("challengeId", chData.Str("challengeId")).Set("signature", sig), true, false, cancel).ConfigureAwait(false);
                var record = LJsonNode.Obj()
                    .Set("appId", _appId)
                    .Set("identityId", _identityId)
                    .Set("kind", _credential.Str("kind"))
                    .Set("salt", _credential.Str("salt"))
                    .Set("verifier", _credential.Str("verifier"))
                    .Set("permit", permitResp["data"])
                    .Set("trustedTime", TrustedNow())
                    .Set("localTime", WallNow())
                    .Set("user", _identitySnapshot);

                if (!ValidOfflineRecord(record))
                    throw new LegitAuthException("OFFLINE_INVALID", "Offline permit failed verification.", FailureKind.Security);

                _options.Storage.Save(_storageName + ".offline." + _slot, record.ToJson());
                return ToResult<LJsonNode>(permitResp, permitResp["data"]);
            }
            catch (LegitAuthException ex)
            {
                return FailResult<LJsonNode>(ex);
            }
            finally
            {
                _gate.Release();
            }
        }

        public Task LogoutAsync(CancellationToken cancel = default(CancellationToken))
        {
            return LogoutInternalAsync(true, cancel);
        }

        public Task LogoutSessionAsync(bool clearOffline, CancellationToken cancel = default(CancellationToken))
        {
            return LogoutInternalAsync(clearOffline, cancel);
        }

        private async Task LogoutInternalAsync(bool clearOffline, CancellationToken cancel)
        {
            _loggingOut = true;
            StopHeartbeat();
            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (_token != null)
                {
                    try { await SendAsync(ApiPrefix + "/session/logout", LJsonNode.Obj(), true, false, cancel).ConfigureAwait(false); } catch { }
                }
            }
            finally
            {
                _token = null;
                _currentUser = UserData.Empty;
                _deadline = 0;
                _offlineRecord = null;
                _offlineSession = false;
                if (clearOffline && !string.IsNullOrEmpty(_slot))
                {
                    try { _options.Storage.Delete(_storageName + ".offline." + _slot); } catch { }
                }
                if (clearOffline)
                {
                    _slot = null;
                    _credential = null;
                }
                _gate.Release();
            }
        }

        private Result<SessionInfo> TryOfflineLogin(string kind, string username, string password, string licenseKey)
        {
            string s = SlotOf(kind, username, licenseKey);
            LJsonNode rec = null;
            try
            {
                string raw = _options.Storage.Load(_storageName + ".offline." + s);
                if (!string.IsNullOrEmpty(raw)) rec = LJsonNode.Parse(raw);
            }
            catch { }
            if (rec == null || !ValidOfflineRecord(rec)) return null;

            string expected = rec.Str("verifier");
            string actual = HashSecret(kind == "user" ? password : licenseKey, Convert.FromBase64String(rec.Str("salt")));
            if (!ConstantTimeEquals(expected, actual))
                return FailResult<SessionInfo>(new LegitAuthException("INVALID_CREDENTIALS", "Incorrect offline credentials.", FailureKind.Server));

            if (_serverEpoch == 0) Anchor(rec.Int64("trustedTime") + WallNow() - rec.Int64("localTime"));
            _appId = rec.Str("appId");
            _identityId = rec.Str("identityId");
            _slot = s;
            _offlineRecord = rec;
            _offlineSession = true;
            _identitySnapshot = rec["user"];
            _currentUser = UserData.From(_identitySnapshot);
            ValidOffline(true);

            return new Result<SessionInfo>
            {
                Success = true,
                Code = "OFFLINE_ACCESS",
                Message = "Signed in with verified offline permit.",
                Data = new SessionInfo
                {
                    SessionId = "offline",
                    IdentityId = _identityId,
                    Application = _appId,
                    AccessDeadline = DateTimeOffset.UtcNow,
                    User = _currentUser
                }
            };
        }

        private bool ValidOffline(bool persist)
        {
            if (!_offlineSession || _offlineRecord == null || !ValidOfflineRecord(_offlineRecord)) return false;
            if (persist)
            {
                try
                {
                    long recNow = _serverEpoch != 0 ? TrustedNow() : (_offlineRecord.Int64("trustedTime") + WallNow() - _offlineRecord.Int64("localTime"));
                    _offlineRecord.Set("trustedTime", recNow).Set("localTime", WallNow());
                    _options.Storage.Save(_storageName + ".offline." + _slot, _offlineRecord.ToJson());
                }
                catch { return false; }
            }
            return true;
        }

        private bool ValidOfflineRecord(LJsonNode rec)
        {
            try
            {
                if (WallNow() < _anchorWall || WallNow() < rec.Int64("localTime")) return false;
                var permit = rec["permit"];
                if (permit == null) return false;
                string payload = permit.Str("signedPayload");
                string sig = permit.Str("signature");
                var claims = LJsonNode.Parse(payload);
                string keyId = claims.Str("keyId");
                string pem;
                if (!_responseKeys.TryGetValue(keyId, out pem) || CryptoV3.KeyIdFromPem(pem) != keyId || !CryptoV3.Verify(pem, Encoding.UTF8.GetBytes(payload), sig))
                    return false;

                long recNow = _serverEpoch != 0 ? TrustedNow() : (rec.Int64("trustedTime") + WallNow() - rec.Int64("localTime"));
                long issued = claims.Int64("issuedAt"), expires = claims.Int64("expiresAt");
                return claims.Str("type") == "legitauth.offline.v1" &&
                       claims.Str("appId") == rec.Str("appId") &&
                       claims.Str("subjectId") == rec.Str("identityId") &&
                       claims.Str("installationKeyHash") == _installationHash &&
                       recNow + 5000 >= issued && recNow < expires && expires > issued && (expires - issued) <= 2592000000L &&
                       recNow + 1000 >= rec.Int64("trustedTime");
            }
            catch { return false; }
        }

        private void AcceptLease(LJsonNode data)
        {
            DateTimeOffset parsed;
            if (data == null || !DateTimeOffset.TryParse(data.Str("accessDeadline"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsed) ||
                parsed.ToUnixTimeMilliseconds() > TrustedNow() + 7200500 || parsed.ToUnixTimeMilliseconds() <= 0)
            {
                var err = new LegitAuthException("LEASE_INVALID", "Session lease deadline invalid.", FailureKind.Security);
                Invalidate(err);
                throw err;
            }
            _deadline = parsed.ToUnixTimeMilliseconds();
            double hb = data.Double("heartbeatSeconds", 60);
            _heartbeatSeconds = Math.Max(5, Math.Min(3600, hb > 0 ? hb : 600));
            _jitterSeconds = Math.Max(0, Math.Min(15, data.Double("jitterSeconds", 5)));
        }

        private async Task<LJsonNode> ExecuteAsync(string path, LJsonNode data, bool authenticated, bool retryable, CancellationToken cancel)
        {
            if (_disposed) throw new ObjectDisposedException("LegitAuthClient");
            await _gate.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                if (authenticated && _deadline <= TrustedNow())
                {
                    var chk = await SendAsync(ApiPrefix + "/session/check", LJsonNode.Obj(), true, true, cancel).ConfigureAwait(false);
                    AcceptLease(chk["data"]);
                }
                return await SendAsync(path, data, authenticated, retryable, cancel).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }

        private async Task<LJsonNode> SendAsync(string path, LJsonNode bodyObj, bool authenticated, bool retryable, CancellationToken cancel)
        {
            if (!_storageOk) throw _storageError;
            if (authenticated && _token == null)
                throw new LegitAuthException("NOT_SIGNED_IN", "Sign in before calling this method.", FailureKind.Server);

            await EnsureResponseKeyAsync(cancel).ConfigureAwait(false);

            string bodyJson = (bodyObj ?? LJsonNode.Obj()).ToJson();
            byte[] bodyBytes = Encoding.UTF8.GetBytes(bodyJson);
            string bodySha = CryptoV3.Sha256Hex(bodyBytes);

            using (var budget = CancellationTokenSource.CreateLinkedTokenSource(cancel, _lifetime.Token))
            {
                budget.CancelAfter(_options.RequestBudget);
                for (int attempt = 0; ; attempt++)
                {
                    bool retryHttp = false;
                    string nonce = CryptoV3.Hex(CryptoV3.RandomBytes(24));
                    string ts = TrustedNow().ToString(CultureInfo.InvariantCulture);
                    try
                    {
                        using (var req = new HttpRequestMessage(HttpMethod.Post, new Uri(_options.Endpoint, path)))
                        {
                            req.Content = new StringContent(bodyJson, Encoding.UTF8, "application/json");
                            req.Headers.Add("X-LegitAuth-Nonce", nonce);
                            if (authenticated)
                            {
                                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
                                req.Headers.Add("X-LegitAuth-Timestamp", ts);
                                string reqProof = LJsonNode.Obj()
                                    .Set("type", "legitauth.request.v3")
                                    .Set("method", "POST")
                                    .Set("path", path)
                                    .Set("bodySha256", bodySha)
                                    .Set("nonce", nonce)
                                    .Set("timestamp", ts)
                                    .Set("tokenHash", CryptoV3.Sha256Hex(_token))
                                    .ToJson();
                                req.Headers.Add("X-LegitAuth-Signature", CryptoV3.Sign(_seed, Encoding.UTF8.GetBytes(reqProof)));
                            }

                            using (var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseContentRead, budget.Token).ConfigureAwait(false))
                            {
                                string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                                LJsonNode outer;
                                try { outer = LJsonNode.Parse(text); }
                                catch
                                {
                                    throw new LegitAuthException("RESPONSE_INVALID", "Server returned non-JSON response.", FailureKind.Security, (int)resp.StatusCode);
                                }

                                DateTimeOffset serverTime;
                                var verified = VerifyServerEnvelope(outer, (int)resp.StatusCode, path, bodySha, nonce, out serverTime);
                                Anchor(serverTime.ToUnixTimeMilliseconds());
                                SetConnection(ConnectionState.Online);

                                if (!verified.Bool("success") || !resp.IsSuccessStatusCode)
                                {
                                    string errCode = verified.Str("code");
                                    int status = (int)resp.StatusCode;
                                    var kind = (status == 429 || status >= 500) ? FailureKind.Network : FailureKind.Server;
                                    if (retryable && attempt < _options.RetryLimit && (kind == FailureKind.Network || errCode == "REQUEST_TIME_INVALID"))
                                    {
                                        await Task.Delay(150 * (attempt + 1), budget.Token).ConfigureAwait(false);
                                        continue;
                                    }
                                    throw new LegitAuthException(errCode, verified.Str("message"), kind, status, verified.Str("requestId"), verified["data"]);
                                }
                                return verified;
                            }
                        }
                    }
                    catch (LegitAuthException ex)
                    {
                        if (ex.Kind == FailureKind.Security)
                        {
                            SetConnection(ConnectionState.Untrusted);
                            Invalidate(ex);
                        }
                        else if (ex.Kind == FailureKind.Network)
                        {
                            SetConnection(ConnectionState.Disconnected);
                        }
                        else if (authenticated && IsRevokedCode(ex.Code))
                        {
                            Invalidate(ex);
                        }
                        throw;
                    }
                    catch (OperationCanceledException)
                    {
                        if (cancel.IsCancellationRequested || _lifetime.IsCancellationRequested) throw;
                        SetConnection(ConnectionState.Disconnected);
                        throw new LegitAuthException("NETWORK_TIMEOUT", "Request timed out.", FailureKind.Network);
                    }
                    catch (HttpRequestException)
                    {
                        SetConnection(ConnectionState.Disconnected);
                        if (retryable && attempt < _options.RetryLimit)
                        {
                            retryHttp = true;
                        }
                        else
                        {
                            throw new LegitAuthException("NETWORK_ERROR", "Could not reach LegitAuth server.", FailureKind.Network);
                        }
                    }
                    if (retryHttp)
                    {
                        await Task.Delay(150 * (attempt + 1), budget.Token).ConfigureAwait(false);
                        continue;
                    }
                }
            }
        }

        private LJsonNode VerifyServerEnvelope(LJsonNode outer, int status, string path, string bodySha, string nonce, out DateTimeOffset serverTime)
        {
            serverTime = DateTimeOffset.MinValue;
            try
            {
                var proof = outer["verification"];
                if (proof == null) throw new Exception("Missing verification block");
                string keyId = proof.Str("keyId");
                string signedPayload = proof.Str("signedPayload");
                string signature = proof.Str("signature");

                string pem;
                if (string.IsNullOrEmpty(signedPayload) || signedPayload.Length > 2000000 ||
                    !_responseKeys.TryGetValue(keyId, out pem) || CryptoV3.KeyIdFromPem(pem) != keyId ||
                    !CryptoV3.Verify(pem, Encoding.UTF8.GetBytes(signedPayload), signature))
                {
                    throw new Exception("Ed25519 signature invalid");
                }

                var signed = LJsonNode.Parse(signedPayload);
                var reqMeta = signed["request"];
                var signedResp = signed["response"];
                var outerCopy = outer.CloneWithout("verification");

                if (signed.Str("type") != "legitauth.response.v3" ||
                    signed.Str("keyId") != keyId ||
                    signed.Int64("httpStatus") != status ||
                    reqMeta == null || reqMeta.Str("method") != "POST" ||
                    reqMeta.Str("path") != path || reqMeta.Str("nonce") != nonce ||
                    reqMeta.Str("bodySha256") != bodySha ||
                    !LJsonNode.DeepEquals(signedResp, outerCopy) ||
                    !DateTimeOffset.TryParse(signed.Str("serverTime"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out serverTime))
                {
                    throw new Exception("Signed claim mismatch");
                }
                return signedResp;
            }
            catch
            {
                throw new LegitAuthException("RESPONSE_INVALID", "Server response signature verification failed (possible tampering/spoof).", FailureKind.Security);
            }
        }

        private void Invalidate(LegitAuthException err)
        {
            _token = null;
            _currentUser = UserData.Empty;
            _deadline = 0;
            StopHeartbeat();
            try { var h = SessionInvalidated; if (h != null) h(err); } catch { }
        }

        private static bool IsRevokedCode(string code)
        {
            return code == "SESSION_EXPIRED" || code == "ACCESS_REVOKED" || code == "ACCESS_EXPIRED" ||
                   code == "ACCESS_DENIED" || code == "APP_PAUSED" || code == "DEVICE_NOT_ALLOWED" ||
                   code == "USER_BANNED" || code == "USER_EXPIRED" || code == "LICENSE_BANNED" ||
                   code == "LICENSE_EXPIRED" || code == "VPN_BLOCKED" || code == "VERSION_MISMATCH";
        }

        private void StartHeartbeat()
        {
            StopHeartbeat();
            if (!_options.AutomaticHeartbeat) return;
            var cts = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            _heartbeatCts = cts;
            Task.Run(async () =>
            {
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        double rnd = BitConverter.ToUInt32(CryptoV3.RandomBytes(4), 0) / (double)uint.MaxValue;
                        double waitSec = Math.Max(5, _heartbeatSeconds + (rnd * 2.0 - 1.0) * _jitterSeconds);
                        await Task.Delay(TimeSpan.FromSeconds(waitSec), cts.Token).ConfigureAwait(false);
                        await CheckSessionAsync(cts.Token).ConfigureAwait(false);
                    }
                }
                catch { }
            });
        }

        private void StopHeartbeat()
        {
            var old = _heartbeatCts;
            _heartbeatCts = null;
            if (old != null) { try { old.Cancel(); old.Dispose(); } catch { } }
        }

        private static string SlotOf(string kind, string user, string key)
        {
            string val = kind == "user" ? (user ?? "").Trim().ToLowerInvariant() : (key ?? "").Trim();
            return CryptoV3.Sha256Hex(kind + "\n" + val);
        }

        private static string HashSecret(string secret, byte[] salt)
        {
            byte[] pw = Encoding.UTF8.GetBytes(secret ?? "");
            byte[] block = new byte[salt.Length + 4];
            Buffer.BlockCopy(salt, 0, block, 0, salt.Length);
            block[salt.Length + 3] = 1;
            using (var hmac = new HMACSHA256(pw))
            {
                byte[] u = hmac.ComputeHash(block);
                byte[] acc = (byte[])u.Clone();
                for (int i = 1; i < 120000; i++)
                {
                    u = hmac.ComputeHash(u);
                    for (int j = 0; j < acc.Length; j++) acc[j] ^= u[j];
                }
                return Convert.ToBase64String(acc);
            }
        }

        private static bool ConstantTimeEquals(string a, string b)
        {
            byte[] x = Encoding.UTF8.GetBytes(a ?? "");
            byte[] y = Encoding.UTF8.GetBytes(b ?? "");
            int diff = x.Length ^ y.Length;
            for (int i = 0; i < Math.Min(x.Length, y.Length); i++) diff |= x[i] ^ y[i];
            return diff == 0;
        }

        private static Result<T> ToResult<T>(LJsonNode resp, T data)
        {
            return new Result<T>
            {
                Success = resp.Bool("success"),
                Code = resp.Str("code"),
                Message = resp.Str("message"),
                RequestId = resp.Str("requestId"),
                Data = data
            };
        }

        private static Result<T> FailResult<T>(LegitAuthException ex)
        {
            return new Result<T>
            {
                Success = false,
                Code = ex.Code,
                Message = ex.Message,
                RequestId = ex.RequestId
            };
        }

        [DllImport("kernel32.dll")]
        private static extern uint GetSystemFirmwareTable(uint provider, uint id, byte[] buffer, uint size);

        public static string GetStrongHWID()
        {
            try
            {
                string sid = "";
                try
                {
                    var id = WindowsIdentity.GetCurrent();
                    if (id != null && id.User != null) sid = id.User.Value ?? "";
                }
                catch { }

                string smbios = ReadSmbiosFingerprint();
                string regGuid = "";
                try
                {
                    using (var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                    {
                        if (key != null && key.GetValue("MachineGuid") != null)
                            regGuid = key.GetValue("MachineGuid").ToString().Trim();
                    }
                }
                catch { }

                string combined = sid + "|" + smbios + "|" + regGuid;
                if (combined == "||") combined = Environment.MachineName + "|" + Environment.ProcessorCount;
                return CryptoV3.Sha256Hex(combined);
            }
            catch
            {
                return CryptoV3.Sha256Hex(Environment.MachineName + "|FALLBACK");
            }
        }

        private static string ReadSmbiosFingerprint()
        {
            try
            {
                uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
                if (size <= 8) return "";
                byte[] raw = new byte[size];
                if (GetSystemFirmwareTable(0x52534D42, 0, raw, size) != size) return "";
                int end = (int)Math.Min(raw.Length, 8 + (long)BitConverter.ToUInt32(raw, 4));
                string uuid = "", board = "";
                for (int p = 8; p + 4 <= end;)
                {
                    byte table = raw[p];
                    int hdr = raw[p + 1];
                    if (hdr < 4 || p + hdr > end) break;
                    int sEnd = p + hdr;
                    while (sEnd + 1 < end && !(raw[sEnd] == 0 && raw[sEnd + 1] == 0)) sEnd++;
                    string[] parts = Encoding.ASCII.GetString(raw, p + hdr, sEnd - p - hdr).Split('\0');
                    if (table == 1 && hdr >= 0x18 && uuid == "")
                    {
                        int u = p + 8;
                        uuid = string.Format(CultureInfo.InvariantCulture, "{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
                            raw[u + 3], raw[u + 2], raw[u + 1], raw[u], raw[u + 5], raw[u + 4], raw[u + 7], raw[u + 6],
                            raw[u + 8], raw[u + 9], raw[u + 10], raw[u + 11], raw[u + 12], raw[u + 13], raw[u + 14], raw[u + 15]);
                    }
                    else if (table == 2 && hdr >= 8 && board == "")
                    {
                        byte idx = raw[p + 7];
                        board = (idx > 0 && idx <= parts.Length) ? parts[idx - 1] : "";
                    }
                    p = sEnd + 2;
                    if (table == 127) break;
                }
                return uuid + ":" + board;
            }
            catch { return ""; }
        }

        private static readonly string[] BadProcesses = new[]
        {
            "x64dbg", "x32dbg", "x96dbg", "cheatengine", "httpdebugger", "dnspy", "processhacker",
            "ida", "ida64", "wireshark", "fiddler", "ollydbg", "scylla", "de4dot", "ilspy", "ghidra", "titanhide"
        };

        private static readonly string[] BadWindowClasses = new[]
        {
            "Qt5QWindowIcon", "OLLYDBG", "PROC_EXPLORER", "CheatEngine", "IDA_QT_WINDOW", "WinDbgFrameClass", "ProcessHacker"
        };

        [DllImport("kernel32.dll", ExactSpelling = true)] private static extern bool IsDebuggerPresent();
        [DllImport("kernel32.dll", ExactSpelling = true)] private static extern bool CheckRemoteDebuggerPresent(IntPtr hProcess, ref bool present);
        [DllImport("user32.dll", CharSet = CharSet.Ansi)] private static extern IntPtr FindWindowA(string lpClassName, string lpWindowName);

        private void StartAntiTamperWatchdog()
        {
            _tamperCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
            var ct = _tamperCts.Token;
            Task.Run(async () =>
            {
                while (!ct.IsCancellationRequested)
                {
                    try { ScanAntiTamper(); } catch { }
                    try { await Task.Delay(2500, ct).ConfigureAwait(false); } catch { break; }
                }
            });
        }

        public void ScanAntiTamper()
        {
            if (!_options.AutoProtect || _disposed) return;
            if (!Debugger.IsAttached)
            {
                if (IsDebuggerPresent()) TerminateTamper("IsDebuggerPresent");
                bool remote = false;
                try { CheckRemoteDebuggerPresent(Process.GetCurrentProcess().Handle, ref remote); } catch { }
                if (remote) TerminateTamper("CheckRemoteDebuggerPresent");
            }
            foreach (string wc in BadWindowClasses)
            {
                try { if (FindWindowA(wc, null) != IntPtr.Zero) TerminateTamper("Window:" + wc); } catch { }
            }
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    string pn = p.ProcessName.ToLowerInvariant();
                    foreach (string bad in BadProcesses)
                    {
                        if (pn.Contains(bad)) TerminateTamper("Process:" + p.ProcessName);
                    }
                }
            }
            catch { }
        }

        private void TerminateTamper(string threat)
        {
            try
            {
                string payload = LJsonNode.Obj()
                    .Set("owner_id", _options.OwnerId)
                    .Set("secret", _options.Secret)
                    .Set("app_name", _options.AppName)
                    .Set("threat_tool", threat)
                    .Set("file_type", "C# SDK")
                    .Set("hwid", _options.HardwareId)
                    .Set("username_or_key", _currentUser.Username != "" ? _currentUser.Username : (_currentUser.LicenseKey != "" ? _currentUser.LicenseKey : "Pre-Auth"))
                    .Set("details", "LegitAuth Ed25519 anti-tamper triggered.")
                    .ToJson();
                var req = _http.PostAsync(new Uri(_options.Endpoint, "/api/client/tamper-alert"), new StringContent(payload, Encoding.UTF8, "application/json"));
                req.Wait(900);
            }
            catch { }
            try { Process.GetCurrentProcess().Kill(); } catch { }
            Environment.Exit(0);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            StopHeartbeat();
            if (_tamperCts != null) { try { _tamperCts.Cancel(); _tamperCts.Dispose(); } catch { } }
            _lifetime.Cancel();
            _lifetime.Dispose();
            _token = null;
            _currentUser = UserData.Empty;
            _deadline = 0;
            Array.Clear(_seed, 0, _seed.Length);
            _http.Dispose();
            SetConnection(ConnectionState.Disposed);
        }
    }

    // ==========================================
    // --- Unified Backward-Compatible Static Facade (Runs Ed25519 Under the Hood!) ---
    // ==========================================
    public static class LegitAuthApp
    {
        public static string name { get; set; }
        public static string ownerid { get; set; }
        public static string secret { get; set; }
        public static string version { get; set; }

        public static Response response { get; set; }
        public static UserData user_data { get; set; }
        public static AppData app_data { get; set; }
        public static string dev_message { get; set; }
        public static string server_version { get; set; }

        private static string _apiUrl = "https://legitauth.site";
        public static string apiUrl
        {
            get { return _apiUrl; }
            set
            {
                string raw = (value ?? "https://legitauth.site").Trim().TrimEnd('/');
                if (raw.EndsWith("/api/client/v3", StringComparison.OrdinalIgnoreCase))
                    raw = raw.Substring(0, raw.Length - "/api/client/v3".Length);
                else if (raw.EndsWith("/api/client", StringComparison.OrdinalIgnoreCase))
                    raw = raw.Substring(0, raw.Length - "/api/client".Length);
                _apiUrl = raw;
            }
        }

        private static LegitAuthClient _client;
        private static readonly string CredentialFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "legitauth_creds.dat");

        [DllImport("user32.dll", EntryPoint = "MessageBoxW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int NativeMessageBox(IntPtr hWnd, string text, string caption, uint type);

        static LegitAuthApp()
        {
            name = "";
            ownerid = "";
            secret = "";
            version = "1.0.0";
            response = new Response();
            user_data = new UserData();
            app_data = new AppData();
            dev_message = "";
            server_version = "";
        }

        public static LegitAuthClient Client { get { return _client; } }

        public static void init(string _name, string _ownerid, string _secret, string _version = "auto", bool autoProtect = true)
        {
            name = _name ?? "";
            ownerid = _ownerid ?? "";
            secret = _secret ?? "";
            version = string.IsNullOrEmpty(_version) || _version.Equals("auto", StringComparison.OrdinalIgnoreCase) ? "1.0.0" : _version;

            if (_client != null) { try { _client.Dispose(); } catch { } }
            _client = new LegitAuthClient(name, ownerid, secret, version, autoProtect, _apiUrl);
            var res = _client.InitializeSync();
            response.success = res.Success;
            response.code = res.Code;
            response.message = res.Message;
            if (res.Data != null)
            {
                dev_message = res.Data.Str("devMessage");
                server_version = res.Data.Str("version");
                app_data.app_name = res.Data.Str("appName");
                app_data.version = server_version;
                app_data.dev_message = dev_message;
                app_data.status_enabled = true;
            }
            if (!res.Success && (res.Code == "APP_PAUSED" || res.Message.ToLowerInvariant().Contains("maintenance")))
            {
                app_data.status_enabled = false;
                try { NativeMessageBox(IntPtr.Zero, res.Message, name + " - Maintenance Notice", 0x30); } catch { }
            }
        }

        private static bool EnsureInit()
        {
            if (_client != null) return true;
            response.success = false;
            response.code = "NOT_INITIALIZED";
            response.message = "LegitAuth has not been initialized. Please call LegitAuthApp.init(...) first.";
            return false;
        }

        private static void ApplyAuthResult(Result<SessionInfo> res)
        {
            response.success = res.Success;
            response.code = res.Code;
            response.message = res.Message;
            if (res.Success && res.Data != null && res.Data.User != null)
            {
                user_data = res.Data.User;
                dev_message = _client.DevMessage;
                server_version = _client.ServerVersion;
            }
            else if (!res.Success && (res.Code == "APP_PAUSED" || res.Message.ToLowerInvariant().Contains("maintenance")))
            {
                try { NativeMessageBox(IntPtr.Zero, res.Message, name + " - Maintenance Notice", 0x30); } catch { }
            }
        }

        public static async Task login(string username, string password)
        {
            if (!EnsureInit()) return;
            if (_client.HasAccess) await _client.LogoutSessionAsync(false).ConfigureAwait(false);
            var res = await _client.LoginAsync(username, password).ConfigureAwait(false);
            ApplyAuthResult(res);
        }

        public static bool login_sync(string username, string password)
        {
            Task.Run(() => login(username, password)).GetAwaiter().GetResult();
            return response.success;
        }

        public static async Task license(string key)
        {
            if (!EnsureInit()) return;
            if (_client.HasAccess) await _client.LogoutSessionAsync(false).ConfigureAwait(false);
            var res = await _client.LicenseAsync(key).ConfigureAwait(false);
            ApplyAuthResult(res);
        }

        public static bool license_sync(string key)
        {
            Task.Run(() => license(key)).GetAwaiter().GetResult();
            return response.success;
        }

        public static async Task register(string username, string password, string key)
        {
            if (!EnsureInit()) return;
            if (_client.HasAccess) await _client.LogoutSessionAsync(false).ConfigureAwait(false);
            var res = await _client.RegisterAsync(username, password, key).ConfigureAwait(false);
            ApplyAuthResult(res);
        }

        public static bool register_sync(string username, string password, string key)
        {
            Task.Run(() => register(username, password, key)).GetAwaiter().GetResult();
            return response.success;
        }

        public static async Task check_session()
        {
            if (!EnsureInit()) return;
            var res = await _client.CheckSessionAsync().ConfigureAwait(false);
            response.success = res.Success;
            response.code = res.Code;
            response.message = res.Message;
            if (res.Success) user_data = _client.User;
        }

        public static async Task<string> get_var(string varName)
        {
            if (!EnsureInit()) return "";
            var res = await _client.GetVariableAsync(varName).ConfigureAwait(false);
            response.success = res.Success;
            response.code = res.Code;
            response.message = res.Message;
            return res.Data ?? "";
        }

        public static async Task<bool> save_offline()
        {
            if (!EnsureInit()) return false;
            var res = await _client.SaveOfflineAccessAsync().ConfigureAwait(false);
            response.success = res.Success;
            response.code = res.Code;
            response.message = res.Message;
            return res.Success;
        }

        public static async Task logout()
        {
            if (_client == null) return;
            await _client.LogoutAsync().ConfigureAwait(false);
            user_data = new UserData();
            response.success = true;
            response.code = "SESSION_ENDED";
            response.message = "You have signed out.";
        }

        public static async Task log(string message)
        {
            if (!EnsureInit()) return;
            await _client.LogAsync(message).ConfigureAwait(false);
        }

        public static async Task<string> get_metadata(string key)
        {
            if (!EnsureInit()) return "";
            var res = await _client.GetMetadataAsync(key).ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            return res.Data ?? "";
        }

        public static async Task<bool> get_flag(string key)
        {
            if (!EnsureInit()) return false;
            var res = await _client.CheckFlagAsync(key).ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            return res.Data;
        }

        public static async Task<string> get_script(string scriptName)
        {
            if (!EnsureInit()) return "";
            var res = await _client.GetSignedScriptAsync(scriptName).ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            return res.Data ?? "";
        }

        public static async Task<bool> change_password(string currentPassword, string newPassword)
        {
            if (!EnsureInit()) return false;
            var res = await _client.ChangePasswordAsync(currentPassword, newPassword).ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            return res.Success;
        }

        public static async Task<LJsonNode> check_update(bool showDialog = true)
        {
            if (!EnsureInit()) return null;
            var res = await _client.CheckUpdateAsync().ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            if (res.Success && res.Data != null && res.Data.Bool("updateAvailable") && showDialog)
            {
                try
                {
                    string ver = res.Data.Str("latestVersion");
                    string chg = res.Data.Str("changelog");
                    NativeMessageBox(IntPtr.Zero, "Version " + ver + " is available!\n\n" + chg, name + " - Update Available", 0x40);
                }
                catch { }
            }
            return res.Data;
        }

        public static async Task<LJsonNode> device_start()
        {
            if (!EnsureInit()) return null;
            var res = await _client.StartDeviceLoginAsync().ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            return res.Data;
        }

        public static async Task<bool> device_poll(string deviceCode)
        {
            if (!EnsureInit()) return false;
            var res = await _client.PollDeviceLoginAsync(deviceCode).ConfigureAwait(false);
            response.success = res.Success; response.code = res.Code; response.message = res.Message;
            if (res.Success && res.Data != null && res.Data.User != null)
            {
                user_data = res.Data.User;
                return true;
            }
            return false;
        }

        public static string GetHWID() { return LegitAuthClient.GetStrongHWID(); }
        public static void ScanAntiTamper() { if (_client != null) _client.ScanAntiTamper(); }

        public static void SaveCredentials(string username, string password)
        {
            try
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LegitAuth", "v3");
                var store = new WindowsDpapiStore(dir);
                string payload = LJsonNode.Obj().Set("username", username ?? "").Set("password", password ?? "").ToJson();
                store.Save("legitauth.v3.saved_creds." + name, payload);
            }
            catch { }
        }

        public static void LoadCredentials(out string username, out string password)
        {
            username = ""; password = "";
            try
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LegitAuth", "v3");
                var store = new WindowsDpapiStore(dir);
                string raw = store.Load("legitauth.v3.saved_creds." + name);
                if (!string.IsNullOrEmpty(raw))
                {
                    var doc = LJsonNode.Parse(raw);
                    username = doc.Str("username");
                    password = doc.Str("password");
                    return;
                }
                if (File.Exists(CredentialFile))
                {
                    string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(File.ReadAllText(CredentialFile).Trim()));
                    string[] lines = decoded.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length >= 2) { username = lines[0].Trim(); password = lines[1].Trim(); }
                }
            }
            catch { }
        }
    }

    public static class AXCAuthApp
    {
        public static void init(string _name, string _ownerid, string _secret, string _version = "auto", bool autoProtect = true) { LegitAuthApp.init(_name, _ownerid, _secret, _version, autoProtect); }
        public static Response response { get { return LegitAuthApp.response; } set { LegitAuthApp.response = value; } }
        public static UserData user_data { get { return LegitAuthApp.user_data; } set { LegitAuthApp.user_data = value; } }
        public static string dev_message { get { return LegitAuthApp.dev_message; } set { LegitAuthApp.dev_message = value; } }
        public static string server_version { get { return LegitAuthApp.server_version; } set { LegitAuthApp.server_version = value; } }
        public static Task login(string username, string password) { return LegitAuthApp.login(username, password); }
        public static Task license(string key) { return LegitAuthApp.license(key); }
        public static Task register(string username, string password, string key) { return LegitAuthApp.register(username, password, key); }
        public static Task check_session() { return LegitAuthApp.check_session(); }
    }

    // ==========================================
    // --- Pure C# RFC 8032 Ed25519 + Hashing (Zero NuGet) ---
    // ==========================================
    internal static class CryptoV3
    {
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;
        private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger D;
        private static readonly BigInteger I;
        private static readonly Pt B;
        private static readonly byte[] SpkiPrefix = new byte[] { 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00 };

        private struct Pt
        {
            public BigInteger X, Y, Z, T;
            public Pt(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { X = x; Y = y; Z = z; T = t; }
        }

        static CryptoV3()
        {
            D = Mod((-121665 * ModInv(121666, P)));
            I = BigInteger.ModPow(2, (P - 1) >> 2, P);
            BigInteger by = Mod(4 * ModInv(5, P));
            BigInteger bx = RecoverX(by, 0);
            B = new Pt(bx, by, 1, Mod(bx * by));
        }

        public static byte[] RandomBytes(int len)
        {
            byte[] buf = new byte[len];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(buf);
            return buf;
        }

        public static string Hex(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        public static string Sha256Hex(string text)
        {
            return Sha256Hex(Encoding.UTF8.GetBytes(text ?? ""));
        }

        public static string Sha256Hex(byte[] bytes)
        {
            using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(bytes));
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

        public static string PublicPemFromSeed(byte[] seed32)
        {
            byte[] h = Sha512(seed32);
            BigInteger a = ClampScalar(h);
            byte[] pub32 = EncodePoint(ScalarMult(B, a));
            byte[] der = new byte[SpkiPrefix.Length + 32];
            Buffer.BlockCopy(SpkiPrefix, 0, der, 0, SpkiPrefix.Length);
            Buffer.BlockCopy(pub32, 0, der, SpkiPrefix.Length, 32);
            return "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(der) + "\n-----END PUBLIC KEY-----\n";
        }

        public static byte[] PublicDerFromPem(string pem)
        {
            string body = (pem ?? "")
                .Replace("-----BEGIN PUBLIC KEY-----", "")
                .Replace("-----END PUBLIC KEY-----", "")
                .Replace("\r", "").Replace("\n", "").Trim();
            return Convert.FromBase64String(body);
        }

        public static string KeyIdFromPem(string pem)
        {
            return Sha256Hex(PublicDerFromPem(pem));
        }

        public static string Sign(byte[] seed32, byte[] msg)
        {
            byte[] h = Sha512(seed32);
            BigInteger a = ClampScalar(h);
            byte[] prefix = new byte[32];
            Buffer.BlockCopy(h, 32, prefix, 0, 32);
            byte[] pub32 = EncodePoint(ScalarMult(B, a));

            BigInteger r = FromLe(Sha512(prefix, msg)) % L;
            byte[] rEnc = EncodePoint(ScalarMult(B, r));
            BigInteger hram = FromLe(Sha512(rEnc, pub32, msg)) % L;
            BigInteger s = (r + hram * a) % L;

            byte[] sig = new byte[64];
            Buffer.BlockCopy(rEnc, 0, sig, 0, 32);
            Buffer.BlockCopy(ToLe32(s), 0, sig, 32, 32);
            return Convert.ToBase64String(sig);
        }

        public static bool Verify(string pem, byte[] msg, string sigB64)
        {
            try
            {
                byte[] der = PublicDerFromPem(pem);
                if (der.Length != 44) return false;
                for (int i = 0; i < SpkiPrefix.Length; i++) if (der[i] != SpkiPrefix[i]) return false;
                byte[] pub32 = new byte[32];
                Buffer.BlockCopy(der, 12, pub32, 0, 32);

                byte[] sig = Convert.FromBase64String((sigB64 ?? "").Trim());
                if (sig.Length != 64) return false;

                byte[] rBytes = new byte[32], sBytes = new byte[32];
                Buffer.BlockCopy(sig, 0, rBytes, 0, 32);
                Buffer.BlockCopy(sig, 32, sBytes, 0, 32);

                BigInteger s = FromLe(sBytes);
                if (s >= L) return false;

                Pt A, R;
                if (!DecodePoint(pub32, out A) || !DecodePoint(rBytes, out R)) return false;

                BigInteger h = FromLe(Sha512(rBytes, pub32, msg)) % L;
                Pt sB = ScalarMult(B, s);
                Pt RplusHA = PointAdd(R, ScalarMult(A, h));
                return EqualPoints(sB, RplusHA);
            }
            catch { return false; }
        }

        private static BigInteger ClampScalar(byte[] h)
        {
            byte[] k = new byte[32];
            Buffer.BlockCopy(h, 0, k, 0, 32);
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;
            return FromLe(k);
        }

        private static BigInteger FromLe(byte[] data)
        {
            byte[] u = new byte[data.Length + 1];
            Buffer.BlockCopy(data, 0, u, 0, data.Length);
            return new BigInteger(u);
        }

        private static byte[] ToLe32(BigInteger v)
        {
            byte[] raw = v.ToByteArray();
            byte[] res = new byte[32];
            Buffer.BlockCopy(raw, 0, res, 0, Math.Min(32, raw.Length));
            return res;
        }

        private static BigInteger Mod(BigInteger x)
        {
            BigInteger r = x % P;
            return r.Sign < 0 ? r + P : r;
        }

        private static BigInteger ModInv(BigInteger a, BigInteger m)
        {
            return BigInteger.ModPow(a < 0 ? (a % m) + m : a, m - 2, m);
        }

        private static BigInteger RecoverX(BigInteger y, int sign)
        {
            BigInteger y2 = Mod(y * y);
            BigInteger u = Mod(y2 - 1);
            BigInteger v = Mod(D * y2 + 1);
            BigInteger v3 = Mod(v * v * v);
            BigInteger v7 = Mod(v3 * v3 * v);
            BigInteger cand = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), (P - 5) >> 3, P));
            BigInteger chk = Mod(v * cand * cand);
            if (chk == Mod(-u)) cand = Mod(cand * I);
            else if (chk != u) throw new Exception("Invalid point");
            if (cand.IsZero && sign != 0) throw new Exception("Invalid point sign");
            if ((cand.IsEven ? 0 : 1) != sign) cand = P - cand;
            return cand;
        }

        private static byte[] EncodePoint(Pt pt)
        {
            BigInteger zi = ModInv(pt.Z, P);
            BigInteger x = Mod(pt.X * zi);
            BigInteger y = Mod(pt.Y * zi);
            byte[] outBytes = ToLe32(y);
            if (!x.IsEven) outBytes[31] |= 0x80;
            return outBytes;
        }

        private static bool DecodePoint(byte[] enc, out Pt pt)
        {
            pt = default(Pt);
            if (enc.Length != 32) return false;
            byte[] yc = (byte[])enc.Clone();
            int sign = (yc[31] >> 7) & 1;
            yc[31] &= 0x7F;
            BigInteger y = FromLe(yc);
            if (y >= P) return false;
            try
            {
                BigInteger x = RecoverX(y, sign);
                pt = new Pt(x, y, 1, Mod(x * y));
                return true;
            }
            catch { return false; }
        }

        private static Pt PointDouble(Pt p1)
        {
            BigInteger a = Mod(p1.X * p1.X);
            BigInteger b = Mod(p1.Y * p1.Y);
            BigInteger c = Mod(2 * p1.Z * p1.Z);
            BigInteger h = Mod(a + b);
            BigInteger xpy = Mod(p1.X + p1.Y);
            BigInteger e = Mod(h - Mod(xpy * xpy));
            BigInteger g = Mod(a - b);
            BigInteger f = Mod(c + g);
            return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        private static Pt PointAdd(Pt p1, Pt p2)
        {
            BigInteger a = Mod(Mod(p1.Y - p1.X) * Mod(p2.Y - p2.X));
            BigInteger b = Mod(Mod(p1.Y + p1.X) * Mod(p2.Y + p2.X));
            BigInteger c = Mod(p1.T * 2 * D * p2.T);
            BigInteger d = Mod(p1.Z * 2 * p2.Z);
            BigInteger e = Mod(b - a);
            BigInteger f = Mod(d - c);
            BigInteger g = Mod(d + c);
            BigInteger h = Mod(b + a);
            return new Pt(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        private static Pt ScalarMult(Pt q, BigInteger k)
        {
            Pt res = new Pt(0, 1, 1, 0);
            Pt cur = q;
            while (k > 0)
            {
                if (!k.IsEven) res = PointAdd(res, cur);
                cur = PointDouble(cur);
                k >>= 1;
            }
            return res;
        }

        private static bool EqualPoints(Pt a, Pt b)
        {
            return Mod(a.X * b.Z) == Mod(b.X * a.Z) && Mod(a.Y * b.Z) == Mod(b.Y * a.Z);
        }
    }

    // ==========================================
    // --- Zero-Reflection Recursive JSON AST (Native AOT Safe) ---
    // ==========================================
    public sealed class LJsonNode
    {
        public enum KindType { Object, Array, String, Number, Bool, Null }
        public KindType Kind { get; private set; }
        public bool IsNull { get { return Kind == KindType.Null; } }
        private readonly Dictionary<string, LJsonNode> _obj;
        private readonly List<LJsonNode> _arr;
        private readonly string _raw;
        private readonly bool _bool;

        private LJsonNode(KindType kind, Dictionary<string, LJsonNode> obj = null, List<LJsonNode> arr = null, string raw = "", bool b = false)
        {
            Kind = kind; _obj = obj; _arr = arr; _raw = raw ?? ""; _bool = b;
        }

        public static LJsonNode Obj() { return new LJsonNode(KindType.Object, new Dictionary<string, LJsonNode>(StringComparer.Ordinal)); }
        public static LJsonNode Arr() { return new LJsonNode(KindType.Array, null, new List<LJsonNode>()); }
        public static LJsonNode FromStr(string s) { return s == null ? NullNode() : new LJsonNode(KindType.String, null, null, s); }
        public static LJsonNode FromNum(long n) { return new LJsonNode(KindType.Number, null, null, n.ToString(CultureInfo.InvariantCulture)); }
        public static LJsonNode FromBool(bool b) { return new LJsonNode(KindType.Bool, null, null, b ? "true" : "false", b); }
        public static LJsonNode NullNode() { return new LJsonNode(KindType.Null); }

        public LJsonNode Set(string k, string v) { _obj[k] = FromStr(v); return this; }
        public LJsonNode Set(string k, long v) { _obj[k] = FromNum(v); return this; }
        public LJsonNode Set(string k, bool v) { _obj[k] = FromBool(v); return this; }
        public LJsonNode Set(string k, LJsonNode v) { _obj[k] = v ?? NullNode(); return this; }

        public LJsonNode this[string key]
        {
            get { if (Kind != KindType.Object) return null; LJsonNode v; return _obj.TryGetValue(key, out v) ? v : null; }
        }

        public string Str(string key) { var n = this[key]; return n != null && n.Kind == KindType.String ? n._raw : ""; }
        public bool Bool(string key) { var n = this[key]; return n != null && n.Kind == KindType.Bool && n._bool; }
        public long Int64(string key) { var n = this[key]; long v; return n != null && long.TryParse(n._raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : 0; }
        public double Double(string key, double fallback = 0) { var n = this[key]; double v; return n != null && double.TryParse(n._raw, NumberStyles.Float, CultureInfo.InvariantCulture, out v) ? v : fallback; }

        public LJsonNode CloneWithout(string skipKey)
        {
            if (Kind != KindType.Object) return this;
            var copy = Obj();
            foreach (var kv in _obj) if (kv.Key != skipKey) copy._obj[kv.Key] = kv.Value;
            return copy;
        }

        public static bool DeepEquals(LJsonNode a, LJsonNode b)
        {
            if (a == null && b == null) return true;
            if (a == null || b == null || a.Kind != b.Kind) return false;
            switch (a.Kind)
            {
                case KindType.Null: return true;
                case KindType.Bool: return a._bool == b._bool;
                case KindType.String: return a._raw == b._raw;
                case KindType.Number:
                    double da, db;
                    if (a._raw == b._raw) return true;
                    return double.TryParse(a._raw, NumberStyles.Float, CultureInfo.InvariantCulture, out da) &&
                           double.TryParse(b._raw, NumberStyles.Float, CultureInfo.InvariantCulture, out db) &&
                           da.Equals(db);
                case KindType.Array:
                    if (a._arr.Count != b._arr.Count) return false;
                    for (int i = 0; i < a._arr.Count; i++) if (!DeepEquals(a._arr[i], b._arr[i])) return false;
                    return true;
                case KindType.Object:
                    if (a._obj.Count != b._obj.Count) return false;
                    foreach (var kv in a._obj)
                    {
                        LJsonNode bv;
                        if (!b._obj.TryGetValue(kv.Key, out bv) || !DeepEquals(kv.Value, bv)) return false;
                    }
                    return true;
            }
            return false;
        }

        public string ToJson()
        {
            var sb = new StringBuilder();
            WriteTo(sb);
            return sb.ToString();
        }

        private void WriteTo(StringBuilder sb)
        {
            switch (Kind)
            {
                case KindType.Null: sb.Append("null"); break;
                case KindType.Bool: sb.Append(_bool ? "true" : "false"); break;
                case KindType.Number: sb.Append(_raw); break;
                case KindType.String: WriteStr(sb, _raw); break;
                case KindType.Array:
                    sb.Append('[');
                    for (int i = 0; i < _arr.Count; i++) { if (i > 0) sb.Append(','); _arr[i].WriteTo(sb); }
                    sb.Append(']');
                    break;
                case KindType.Object:
                    sb.Append('{');
                    bool first = true;
                    foreach (var kv in _obj)
                    {
                        if (!first) sb.Append(',');
                        first = false;
                        WriteStr(sb, kv.Key);
                        sb.Append(':');
                        kv.Value.WriteTo(sb);
                    }
                    sb.Append('}');
                    break;
            }
        }

        private static void WriteStr(StringBuilder sb, string s)
        {
            sb.Append('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        public static LJsonNode Parse(string json)
        {
            int idx = 0;
            return ParseVal(json ?? "", ref idx);
        }

        private static void SkipWs(string s, ref int i) { while (i < s.Length && char.IsWhiteSpace(s[i])) i++; }

        private static LJsonNode ParseVal(string s, ref int i)
        {
            SkipWs(s, ref i);
            if (i >= s.Length) throw new FormatException("Unexpected end of JSON");
            char c = s[i];
            if (c == '{') return ParseObj(s, ref i);
            if (c == '[') return ParseArr(s, ref i);
            if (c == '"') return FromStr(ReadStr(s, ref i));
            if (c == 't') { Expect(s, ref i, "true"); return FromBool(true); }
            if (c == 'f') { Expect(s, ref i, "false"); return FromBool(false); }
            if (c == 'n') { Expect(s, ref i, "null"); return NullNode(); }
            int start = i;
            while (i < s.Length && "-0123456789.eE+".IndexOf(s[i]) >= 0) i++;
            if (i == start) throw new FormatException("Invalid JSON token");
            return new LJsonNode(KindType.Number, null, null, s.Substring(start, i - start));
        }

        private static void Expect(string s, ref int i, string kw)
        {
            if (i + kw.Length > s.Length || s.Substring(i, kw.Length) != kw) throw new FormatException("Invalid JSON keyword");
            i += kw.Length;
        }

        private static LJsonNode ParseObj(string s, ref int i)
        {
            i++;
            var o = Obj();
            SkipWs(s, ref i);
            if (i < s.Length && s[i] == '}') { i++; return o; }
            while (true)
            {
                SkipWs(s, ref i);
                string key = ReadStr(s, ref i);
                SkipWs(s, ref i);
                if (i >= s.Length || s[i] != ':') throw new FormatException("Expected ':'");
                i++;
                o._obj[key] = ParseVal(s, ref i);
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') { i++; continue; }
                if (i < s.Length && s[i] == '}') { i++; return o; }
                throw new FormatException("Expected ',' or '}'");
            }
        }

        private static LJsonNode ParseArr(string s, ref int i)
        {
            i++;
            var a = Arr();
            SkipWs(s, ref i);
            if (i < s.Length && s[i] == ']') { i++; return a; }
            while (true)
            {
                a._arr.Add(ParseVal(s, ref i));
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') { i++; continue; }
                if (i < s.Length && s[i] == ']') { i++; return a; }
                throw new FormatException("Expected ',' or ']'");
            }
        }

        private static string ReadStr(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw new FormatException("Expected '\"'");
            i++;
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c == '\\')
                {
                    if (i >= s.Length) throw new FormatException("Unterminated escape");
                    char esc = s[i++];
                    switch (esc)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (i + 4 > s.Length) throw new FormatException("Invalid unicode escape");
                            sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16));
                            i += 4;
                            break;
                        default: sb.Append(esc); break;
                    }
                }
                else sb.Append(c);
            }
            throw new FormatException("Unterminated string");
        }
    }
}
