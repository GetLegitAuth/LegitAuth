package client;

import java.io.*;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;

/**
 * LegitAuth Official Java Client SDK (Ed25519 Cryptographic Edition)
 * Zero Dependencies • Pure Java RFC 8032 Ed25519 (Java 8 to 23+) • Replay-Safe Nonces
 * Signed Offline Permits • Remote Variables • Rolling Leases
 */
public class LegitAuth {

    static {
        try {
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, null, null);
            HttpsURLConnection.setDefaultSSLSocketFactory(sslContext.getSocketFactory());
        } catch (Exception ignored) {}
    }

    public static class Response {
        public boolean success = false;
        public String message = "";
        public String code = "";
        public Response() {}
        public Response(boolean success, String message) { this(success, message, ""); }
        public Response(boolean success, String message, String code) {
            this.success = success;
            this.message = message != null ? message : "";
            this.code = code != null ? code : "";
        }
    }

    public static class UserData {
        public String username = "";
        public String expires_at = "";
        public String hwid = "";
        public String rank = "Member";
        public String ip = "";
        public String license_key = "";
        public String identity_id = "";
        public String plan = "Member";
        public UserData() {}
        public UserData(String username, String expires_at) {
            this.username = username != null ? username : "";
            this.expires_at = expires_at != null ? expires_at : "";
        }
    }

    public static class LegitAuthApp {
        private static final String PINNED_KEY_ID = "__LEGITAUTH_ED25519_KEY_ID__";
        private static final String PINNED_PUBLIC_PEM = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
        private static final String API_PREFIX = "/api/client/v3";

        public String name = "";
        public String ownerid = "";
        public String secret = "";
        public String version = "1.0.0";
        public String apiUrl = "https://legitauth.site";
        public UserData user_data = new UserData();
        public String dev_message = "";
        public String server_version = "";
        public Response response = new Response(true, "Initialized Successfully", "OK");

        private boolean initialized = false;
        private static final ExecutorService executor = Executors.newCachedThreadPool();
        private final Map<String, String> responseKeys = new HashMap<>();
        private byte[] seed = new byte[32];
        private String publicPem = "";
        private String token = "";
        private String sessionId = "";
        private String identityId = "";
        private String appId = "";
        private String slot = "";
        private String credKind = "";
        private String credSalt = "";
        private String credVerifier = "";
        private JNode identitySnapshot = null;
        private JNode offlineRecord = null;
        private boolean offlineSession = false;
        private long deadlineMs = 0;
        private long serverEpochMs = 0;
        private long anchorNano = 0;
        private long anchorWallMs = 0;
        private double heartbeatSec = 60.0;
        private double jitterSec = 5.0;
        public boolean autoHeartbeat = true;
        private ScheduledExecutorService hbScheduler = null;
        private ScheduledFuture<?> hbTask = null;
        private String installHash = "";
        private String storageDir = "";
        private String storageName = "";
        private String cachedHwid = "";

        public LegitAuthApp(String name, String ownerid, String secret, String version) {
            this(name, ownerid, secret, version, "https://legitauth.site", true);
        }

        public LegitAuthApp(String name, String ownerid, String secret, String version, String apiUrl, boolean autoProtect) {
            init(name, ownerid, secret, version, apiUrl, autoProtect);
        }

        public void init(String name, String ownerid, String secret, String version) {
            init(name, ownerid, secret, version, "https://legitauth.site", true);
        }

        public void init(String name, String ownerid, String secret, String version, String apiUrl, boolean autoProtect) {
            this.name = name != null ? name : "";
            this.ownerid = ownerid != null ? ownerid : "";
            this.secret = secret != null ? secret : "";
            this.version = version != null ? version : "1.0.0";
            String clean = (apiUrl != null && !apiUrl.isEmpty()) ? apiUrl.trim().replaceAll("/+$", "") : "https://legitauth.site";
            if (clean.endsWith("/api/client/v3")) clean = clean.substring(0, clean.length() - 14);
            else if (clean.endsWith("/api/client")) clean = clean.substring(0, clean.length() - 11);
            this.apiUrl = clean;
            this.initialized = true;

            if (!PINNED_PUBLIC_PEM.startsWith("__LEGITAUTH") && !PINNED_PUBLIC_PEM.trim().isEmpty()) {
                pinPublicKeyPem(PINNED_PUBLIC_PEM.replace("\\n", "\n"));
            }

            try {
                String la = System.getenv("LOCALAPPDATA");
                File dir = new File(la != null && !la.isEmpty() ? la : System.getProperty("user.home"), ".legitauth/v3");
                if (!dir.exists()) dir.mkdirs();
                this.storageDir = dir.getAbsolutePath();
                String hwid = getHwid();
                this.storageName = "legitauth.v3." + Crypto.sha256Hex(this.apiUrl + "\n" + this.ownerid + "\n" + this.name + "\n" + hwid);
                File seedFile = new File(dir, Crypto.sha256Hex(this.apiUrl + "\n" + hwid) + ".seed");
                if (seedFile.exists()) {
                    String b64 = new String(java.nio.file.Files.readAllBytes(seedFile.toPath()), StandardCharsets.UTF_8).trim();
                    byte[] dec = Base64.getDecoder().decode(b64);
                    if (dec.length == 32) this.seed = dec;
                }
                if (Arrays.equals(this.seed, new byte[32])) {
                    new SecureRandom().nextBytes(this.seed);
                    java.nio.file.Files.write(seedFile.toPath(), Base64.getEncoder().encodeToString(this.seed).getBytes(StandardCharsets.UTF_8));
                }
                this.publicPem = Crypto.publicPemFromSeed(this.seed);
                this.installHash = Crypto.keyIdFromPem(this.publicPem);
            } catch (Exception ignored) {
                new SecureRandom().nextBytes(this.seed);
                this.publicPem = Crypto.publicPemFromSeed(this.seed);
                try { this.installHash = Crypto.keyIdFromPem(this.publicPem); } catch (Exception ignored2) {}
            }

            this.response = new Response(true, "Initialized Successfully", "OK");
            if (autoProtect) scanAntiTamper();
        }

        public void pinPublicKeyPem(String pem) {
            try { responseKeys.put(Crypto.keyIdFromPem(pem), pem); } catch (Exception ignored) {}
        }

        public void scanAntiTamper() {
            try {
                if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
                    Process p = Runtime.getRuntime().exec("tasklist.exe");
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                        String line;
                        String[] bad = {"x64dbg", "x32dbg", "cheatengine", "httpdebugger", "dnspy", "processhacker", "ida", "ollydbg"};
                        while ((line = br.readLine()) != null) {
                            String lo = line.toLowerCase();
                            for (String b : bad) if (lo.contains(b)) System.exit(1);
                        }
                    }
                }
            } catch (Exception ignored) {}
        }

        public String getHwid() {
            if (!cachedHwid.isEmpty()) return cachedHwid;
            try {
                List<String> parts = new ArrayList<>();
                String os = System.getProperty("os.name", "").toLowerCase();
                if (os.contains("win")) {
                    try {
                        Process p1 = Runtime.getRuntime().exec(new String[]{"reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"});
                        try (BufferedReader r = new BufferedReader(new InputStreamReader(p1.getInputStream()))) {
                            String line;
                            while ((line = r.readLine()) != null) {
                                if (line.contains("MachineGuid")) {
                                    String[] ps = line.trim().split("\\s+");
                                    if (ps.length >= 3) { parts.add(ps[ps.length - 1]); break; }
                                }
                            }
                        }
                    } catch (Exception ignored) {}
                    try {
                        Process p2 = Runtime.getRuntime().exec(new String[]{"whoami", "/user"});
                        try (BufferedReader r = new BufferedReader(new InputStreamReader(p2.getInputStream()))) {
                            String line;
                            while ((line = r.readLine()) != null) {
                                if (line.contains("S-1-")) {
                                    String[] ps = line.trim().split("\\s+");
                                    if (ps.length > 0) { parts.add(ps[ps.length - 1]); break; }
                                }
                            }
                        }
                    } catch (Exception ignored) {}
                    try {
                        Process p3 = Runtime.getRuntime().exec(new String[]{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; \"$u|$b\""});
                        try (BufferedReader r = new BufferedReader(new InputStreamReader(p3.getInputStream()))) {
                            String line = r.readLine();
                            if (line != null && !line.trim().isEmpty() && !"|".equals(line.trim())) parts.add(line.trim());
                        }
                    } catch (Exception ignored) {}
                } else {
                    File mid = new File("/etc/machine-id");
                    if (mid.exists()) {
                        String s = new String(java.nio.file.Files.readAllBytes(mid.toPath()), StandardCharsets.UTF_8).trim();
                        if (!s.isEmpty()) parts.add(s);
                    }
                }
                String raw = parts.isEmpty() ? (System.getProperty("user.name", "USER") + "_" + Runtime.getRuntime().availableProcessors()) : String.join("|", parts);
                cachedHwid = Crypto.sha256Hex(raw);
                return cachedHwid;
            } catch (Exception e) { return "LEGIT_DEFAULT_HWID_FALLBACK"; }
        }

        private long trustedNowMs() {
            return serverEpochMs == 0 ? System.currentTimeMillis() : serverEpochMs + ((System.nanoTime() - anchorNano) / 1_000_000L);
        }

        private boolean ensureServerKey() {
            if (!responseKeys.isEmpty()) return true;
            try {
                URL url = new URL(apiUrl + API_PREFIX + "/public-key");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(10000);
                if (conn.getResponseCode() != 200) return false;
                String raw = readAll(conn.getInputStream());
                JNode doc = JNode.parse(raw);
                String pem = doc.str("publicKeyPem"), kid = doc.str("keyId");
                if (!Crypto.keyIdFromPem(pem).equals(kid)) return false;
                responseKeys.put(kid, pem);
                return true;
            } catch (Exception e) {
                response = new Response(false, "Unable to contact public-key endpoint.", "NETWORK_ERROR");
                return false;
            }
        }

        private static String readAll(InputStream is) throws IOException {
            if (is == null) return "";
            try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
                return sb.toString();
            }
        }

        private JNode sendSigned(String path, JNode bodyObj, boolean authenticated) {
            if (!ensureServerKey()) return null;
            try {
                String bodyJson = bodyObj.toJson();
                String bodySha = Crypto.sha256Hex(bodyJson);
                byte[] nb = new byte[24];
                new SecureRandom().nextBytes(nb);
                String nonce = Crypto.toHex(nb);
                String ts = String.valueOf(trustedNowMs());

                URL url = new URL(apiUrl + path);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                conn.setRequestProperty("X-LegitAuth-Nonce", nonce);
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(15000);
                conn.setDoOutput(true);

                if (authenticated) {
                    if (token.isEmpty()) {
                        response = new Response(false, "Sign in first.", "NOT_SIGNED_IN");
                        return null;
                    }
                    String proof = JNode.obj()
                        .set("type", "legitauth.request.v3").set("method", "POST").set("path", path)
                        .set("bodySha256", bodySha).set("nonce", nonce).set("timestamp", ts)
                        .set("tokenHash", Crypto.sha256Hex(token)).toJson();
                    conn.setRequestProperty("Authorization", "Bearer " + token);
                    conn.setRequestProperty("X-LegitAuth-Timestamp", ts);
                    conn.setRequestProperty("X-LegitAuth-Signature", Crypto.sign(seed, proof.getBytes(StandardCharsets.UTF_8)));
                }

                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bodyJson.getBytes(StandardCharsets.UTF_8));
                }

                int status = conn.getResponseCode();
                String text = readAll(status >= 200 && status < 300 ? conn.getInputStream() : conn.getErrorStream());
                JNode outer = JNode.parse(text);
                JNode ver = outer.get("verification");
                if (ver == null) throw new SecurityException("Missing verification");
                String kid = ver.str("keyId"), sp = ver.str("signedPayload"), sig = ver.str("signature");
                String pem = responseKeys.get(kid);
                if (pem == null || !Crypto.keyIdFromPem(pem).equals(kid) || !Crypto.verify(pem, sp.getBytes(StandardCharsets.UTF_8), sig)) {
                    throw new SecurityException("Ed25519 verification failed");
                }
                JNode claims = JNode.parse(sp);
                JNode reqMeta = claims.get("request"), sResp = claims.get("response");
                if (!"legitauth.response.v3".equals(claims.str("type")) || !kid.equals(claims.str("keyId")) ||
                    claims.i64("httpStatus") != status || reqMeta == null || !"POST".equals(reqMeta.str("method")) ||
                    !path.equals(reqMeta.str("path")) || !nonce.equals(reqMeta.str("nonce")) ||
                    !bodySha.equals(reqMeta.str("bodySha256")) || !JNode.equals(sResp, outer.without("verification"))) {
                    throw new SecurityException("Signed claim mismatch");
                }

                serverEpochMs = Instant.parse(claims.str("serverTime")).toEpochMilli();
                anchorNano = System.nanoTime();
                anchorWallMs = System.currentTimeMillis();
                boolean ok = sResp.boolVal("success") && status < 400;
                response = new Response(ok, sResp.str("message"), sResp.str("code"));
                return ok ? sResp.get("data") : null;
            } catch (IOException ioe) {
                response = new Response(false, ioe.getMessage(), "NETWORK_ERROR");
                return null;
            } catch (Exception e) {
                response = new Response(false, e.getMessage(), "RESPONSE_INVALID");
                return null;
            }
        }

        private void applyUser(JNode d) {
            if (d == null) return;
            identityId = d.str("identityId");
            user_data.identity_id = identityId;
            JNode id = d.get("identity");
            if (id != null) {
                String t = id.str("type");
                String uname = "user".equals(t) ? id.str("name") : "";
                String lkey = id.str("licenseKey");
                if (lkey.isEmpty() && "license".equals(t)) lkey = id.str("name");
                user_data.username = !uname.isEmpty() ? uname : lkey;
                user_data.license_key = lkey;
                user_data.hwid = id.str("hwid");
                user_data.ip = id.str("ipAddress");
                user_data.plan = id.str("plan");
                user_data.rank = user_data.plan.isEmpty() ? "Member" : user_data.plan;
                user_data.expires_at = id.str("expiry").isEmpty() ? "Lifetime" : id.str("expiry");
            }
        }

        private static String pbkdf2Sha256B64(String secret, byte[] salt, int iterations) throws Exception {
            int rounds = iterations > 0 ? iterations : 120000;
            PBEKeySpec spec = new PBEKeySpec((secret != null ? secret : "").toCharArray(), salt, rounds, 256);
            byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(hash);
        }

        private static String slotOf(String kind, String val) throws Exception {
            String norm = "user".equals(kind) ? val.trim().toLowerCase(Locale.ROOT) : val.trim();
            return Crypto.sha256Hex(kind + "\n" + norm);
        }

        private void startHeartbeat() {
            if (!autoHeartbeat || token.isEmpty()) return;
            stopHeartbeat();
            hbScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "LegitAuth-HB");
                t.setDaemon(true);
                return t;
            });
            scheduleNextBeat();
        }

        private void scheduleNextBeat() {
            if (hbScheduler == null || token.isEmpty()) return;
            double frac = ThreadLocalRandom.current().nextDouble(-1.0, 1.0);
            long waitMs = Math.max(5000L, (long) ((heartbeatSec + frac * jitterSec) * 1000.0));
            hbTask = hbScheduler.schedule(() -> {
                if (!token.isEmpty() && checkSession()) scheduleNextBeat();
            }, waitMs, TimeUnit.MILLISECONDS);
        }

        private void stopHeartbeat() {
            if (hbTask != null) { hbTask.cancel(false); hbTask = null; }
            if (hbScheduler != null) { hbScheduler.shutdownNow(); hbScheduler = null; }
        }

        public boolean hasAccess() {
            return (!token.isEmpty() && deadlineMs > trustedNowMs()) || (offlineSession && validOfflineRecord(offlineRecord));
        }

        private synchronized boolean authCore(String kind, String username, String password, String key) {
            if (!initialized) { response = new Response(false, "Call init() first."); return false; }
            if (!token.isEmpty() || offlineSession) logout();
            JNode ch = sendSigned(API_PREFIX + "/challenge", JNode.obj()
                .set("owner_id", ownerid).set("secret", secret).set("app_name", name)
                .set("installationPublicKey", publicPem), false);
            if (ch == null) {
                if ("NETWORK_ERROR".equals(response.code) && !"register".equals(kind)) {
                    return tryOfflineLogin(kind, username, password, key);
                }
                return false;
            }

            String opRaw = JNode.obj()
                .set("type", "license".equals(kind) ? "license" : "user")
                .set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("version", version)
                .set("hwid", getHwid()).set("pc_name", "JavaClient")
                .set("username", username).set("password", password).set("license_key", key).toJson();
            String proof = JNode.obj().set("challenge", ch.str("payload")).set("operation", opRaw).toJson();
            String sig;
            try { sig = Crypto.sign(seed, proof.getBytes(StandardCharsets.UTF_8)); }
            catch (Exception e) { response = new Response(false, e.getMessage()); return false; }
            String route = "register".equals(kind) ? (API_PREFIX + "/register") : (API_PREFIX + "/login");
            JNode d = sendSigned(route, JNode.obj()
                .set("challengeId", ch.str("challengeId")).set("operationPayload", opRaw).set("signature", sig), false);
            if (d == null) return false;

            token = d.str("token");
            sessionId = d.str("sessionId");
            appId = d.str("application");
            dev_message = d.str("devMessage");
            server_version = d.str("appVersion");
            try { deadlineMs = Instant.parse(d.str("accessDeadline")).toEpochMilli(); } catch (Exception ignored) {}
            if (d.i64("heartbeatSeconds") > 0) heartbeatSec = Math.max(5.0, Math.min(3600.0, d.i64("heartbeatSeconds")));
            if (d.i64("jitterSeconds") >= 0) jitterSec = Math.min(15.0, d.i64("jitterSeconds"));
            applyUser(d);
            identitySnapshot = JNode.obj().set("identityId", identityId).setNode("identity", d.get("identity"));
            try {
                credKind = "license".equals(kind) ? "license" : "user";
                String sec = "user".equals(credKind) ? password : key;
                byte[] salt = new byte[16];
                new SecureRandom().nextBytes(salt);
                credSalt = Base64.getEncoder().encodeToString(salt);
                credVerifier = pbkdf2Sha256B64(sec, salt, 120000);
                slot = slotOf(credKind, "user".equals(credKind) ? username : key);
            } catch (Exception ignored) {}
            offlineSession = false;
            startHeartbeat();
            return true;
        }

        public boolean login(String username, String password) { return authCore("user", username, password, ""); }
        public CompletableFuture<Boolean> loginAsync(String u, String p) { return CompletableFuture.supplyAsync(() -> login(u, p), executor); }
        public boolean license(String key) { return authCore("license", "", "", key); }
        public CompletableFuture<Boolean> licenseAsync(String key) { return CompletableFuture.supplyAsync(() -> license(key), executor); }
        public boolean register(String u, String p, String key) { return authCore("register", u, p, key); }
        public CompletableFuture<Boolean> registerAsync(String u, String p, String key) { return CompletableFuture.supplyAsync(() -> register(u, p, key), executor); }
        public synchronized boolean checkSession() {
            JNode d = sendSigned(API_PREFIX + "/session/check", JNode.obj(), true);
            if (d != null) {
                try { deadlineMs = Instant.parse(d.str("accessDeadline")).toEpochMilli(); } catch (Exception ignored) {}
                applyUser(d);
            }
            return d != null;
        }
        public String getVariable(String name) { JNode d = sendSigned(API_PREFIX + "/data/get", JNode.obj().set("name", name), true); return d != null ? d.str("value") : ""; }
        public String getMetadata(String key) { JNode d = sendSigned(API_PREFIX + "/metadata/get", JNode.obj().set("key", key), true); return d != null ? d.str("value") : ""; }
        public boolean getFlag(String key, boolean defaultVal) { JNode d = sendSigned(API_PREFIX + "/flags/check", JNode.obj().set("key", key), true); return d != null ? d.boolVal("enabled") : defaultVal; }
        public boolean checkFlag(String key, boolean defaultVal) { return getFlag(key, defaultVal); }
        public String[] getSignedScript(String scriptName) {
            JNode d = sendSigned(API_PREFIX + "/scripts/get", JNode.obj().set("name", scriptName), true);
            if (d == null) return null;
            try {
                String sp = d.str("signedPayload"), sig = d.str("signature");
                JNode claims = JNode.parse(sp);
                String kid = claims.str("keyId"), pem = responseKeys.get(kid);
                if (pem == null || !Crypto.keyIdFromPem(pem).equals(kid) || !Crypto.verify(pem, sp.getBytes(StandardCharsets.UTF_8), sig)) {
                    response = new Response(false, "Signed script verification failed.", "SCRIPT_INVALID"); return null;
                }
                String content = d.str("content"), csha = Crypto.sha256Hex(content);
                if (!"legitauth.script.v1".equals(claims.str("type")) || !scriptName.equals(claims.str("name")) || !csha.equals(claims.str("sha256")) || (!appId.isEmpty() && !appId.equals(claims.str("appId")))) {
                    response = new Response(false, "Signed script claim mismatch.", "SCRIPT_INVALID"); return null;
                }
                String rt = claims.str("runtime").isEmpty() ? d.str("runtime") : claims.str("runtime");
                return new String[]{rt, content};
            } catch (Exception e) { response = new Response(false, e.getMessage(), "SCRIPT_INVALID"); return null; }
        }
        public boolean changePassword(String currentPassword, String newPassword) {
            JNode d = sendSigned(API_PREFIX + "/account/password", JNode.obj().set("currentPassword", currentPassword).set("newPassword", newPassword), true);
            boolean ok = d != null || response.success;
            if (ok && "user".equals(credKind)) {
                try {
                    byte[] salt = new byte[16]; new SecureRandom().nextBytes(salt);
                    credSalt = Base64.getEncoder().encodeToString(salt);
                    credVerifier = pbkdf2Sha256B64(newPassword, salt, 120000);
                } catch (Exception ignored) {}
            }
            return ok;
        }
        public JNode checkUpdate() {
            return sendSigned(API_PREFIX + "/update/check", JNode.obj().set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("version", version), false);
        }
        public JNode deviceStart() {
            return sendSigned(API_PREFIX + "/device/start", JNode.obj().set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("hwid", getHwid()).set("installationPublicKey", publicPem), false);
        }
        public boolean devicePoll(String deviceCode) {
            try {
                String proof = JNode.obj().set("action", "devicePoll").set("deviceCode", deviceCode).toJson();
                String sig = Crypto.sign(seed, proof.getBytes(StandardCharsets.UTF_8));
                JNode d = sendSigned(API_PREFIX + "/device/poll", JNode.obj().set("deviceCode", deviceCode).set("signature", sig), false);
                if (d != null && "approved".equals(d.str("status")) && !d.str("token").isEmpty()) {
                    token = d.str("token"); sessionId = d.str("sessionId"); appId = d.str("application");
                    dev_message = d.str("devMessage"); server_version = d.str("appVersion");
                    try { deadlineMs = Instant.parse(d.str("accessDeadline")).toEpochMilli(); } catch (Exception ignored) {}
                    applyUser(d);
                    identitySnapshot = JNode.obj().set("identityId", identityId).setNode("identity", d.get("identity"));
                    offlineSession = false;
                    startHeartbeat();
                    return true;
                }
            } catch (Exception ignored) {}
            return false;
        }
        private boolean storeSave(String key, String val) {
            try {
                File f = new File(storageDir, Crypto.sha256Hex(key) + ".dat");
                String out = val;
                if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
                    String b64 = Base64.getEncoder().encodeToString(val.getBytes(StandardCharsets.UTF_8));
                    ProcessBuilder pb = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'))");
                    pb.environment().put("LA_IN", b64);
                    Process p = pb.start();
                    String enc = readAll(p.getInputStream()).trim();
                    if (p.waitFor() == 0 && !enc.isEmpty()) out = "DPAPI1:" + enc;
                }
                java.nio.file.Files.write(f.toPath(), out.getBytes(StandardCharsets.UTF_8));
                return true;
            } catch (Exception e) { return false; }
        }
        private String storeLoad(String key) {
            try {
                File f = new File(storageDir, Crypto.sha256Hex(key) + ".dat");
                if (!f.exists()) return null;
                String raw = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
                if (raw.startsWith("DPAPI1:")) {
                    ProcessBuilder pb = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))");
                    pb.environment().put("LA_IN", raw.substring(7).trim());
                    Process p = pb.start();
                    String dec = readAll(p.getInputStream());
                    return p.waitFor() == 0 ? dec : null;
                }
                return raw;
            } catch (Exception e) { return null; }
        }
        public boolean saveCredentials(String username, String password) {
            return storeSave(storageName + ".credentials", JNode.obj().set("username", username).set("password", password).toJson());
        }
        public String[] loadCredentials() {
            String raw = storeLoad(storageName + ".credentials");
            if (raw == null) return null;
            JNode doc = JNode.parse(raw);
            String u = doc.str("username");
            return u.isEmpty() ? null : new String[]{u, doc.str("password")};
        }
        public boolean saveOffline() {
            if (token.isEmpty() || credKind.isEmpty()) return false;
            try {
                JNode ch = sendSigned(API_PREFIX + "/offline/challenge", JNode.obj(), true);
                if (ch == null) return false;
                String op = JNode.obj().set("action", "offlinePermit").set("sessionId", sessionId).toJson();
                String proof = JNode.obj().set("challenge", ch.str("payload")).set("operation", op).toJson();
                String sig = Crypto.sign(seed, proof.getBytes(StandardCharsets.UTF_8));
                JNode perm = sendSigned(API_PREFIX + "/offline/permit", JNode.obj().set("challengeId", ch.str("challengeId")).set("signature", sig), true);
                if (perm == null) return false;
                JNode rec = JNode.obj().set("appId", appId).set("identityId", identityId).set("kind", credKind)
                    .set("salt", credSalt).set("verifier", credVerifier).setNum("iterations", 120000L).setNode("permit", perm)
                    .setNum("trustedTime", trustedNowMs()).setNum("localTime", System.currentTimeMillis()).setNode("user", identitySnapshot);
                return validOfflineRecord(rec) && storeSave(storageName + ".offline." + slot, rec.toJson());
            } catch (Exception e) { return false; }
        }
        private boolean validOfflineRecord(JNode rec) {
            if (rec == null) return false;
            try {
                long wall = System.currentTimeMillis();
                if (wall < anchorWallMs || wall < rec.i64("localTime")) return false;
                JNode permit = rec.get("permit");
                if (permit == null) return false;
                String sp = permit.str("signedPayload"), sig = permit.str("signature");
                JNode claims = JNode.parse(sp);
                String kid = claims.str("keyId"), pem = responseKeys.get(kid);
                if (pem == null || !Crypto.keyIdFromPem(pem).equals(kid) || !Crypto.verify(pem, sp.getBytes(StandardCharsets.UTF_8), sig)) return false;
                long recNow = serverEpochMs == 0 ? (rec.i64("trustedTime") + wall - rec.i64("localTime")) : trustedNowMs();
                return "legitauth.offline.v1".equals(claims.str("type")) && rec.str("appId").equals(claims.str("appId")) &&
                       rec.str("identityId").equals(claims.str("subjectId")) && installHash.equals(claims.str("installationKeyHash")) &&
                       recNow + 5000 >= claims.i64("issuedAt") && recNow < claims.i64("expiresAt");
            } catch (Exception e) { return false; }
        }
        private boolean tryOfflineLogin(String kind, String username, String password, String key) {
            try {
                String s = slotOf(kind, "user".equals(kind) ? username : key);
                String raw = storeLoad(storageName + ".offline." + s);
                if (raw == null) return false;
                JNode rec = JNode.parse(raw);
                if (!validOfflineRecord(rec)) return false;
                byte[] salt = Base64.getDecoder().decode(rec.str("salt"));
                int iters = rec.i64("iterations") > 0 ? (int) rec.i64("iterations") : 60000;
                String actual = pbkdf2Sha256B64("user".equals(kind) ? password : key, salt, iters);
                if (!actual.equals(rec.str("verifier"))) {
                    response = new Response(false, "Incorrect offline credentials.", "INVALID_CREDENTIALS");
                    return false;
                }
                slot = s; offlineRecord = rec; offlineSession = true;
                applyUser(rec.get("user"));
                response = new Response(true, "Signed in offline.", "OFFLINE_ACCESS");
                return true;
            } catch (Exception e) { return false; }
        }
        public void log(String message) { sendSigned(API_PREFIX + "/logs/add", JNode.obj().set("message", message), true); }
        public void logout() { stopHeartbeat(); if (!token.isEmpty()) sendSigned(API_PREFIX + "/session/logout", JNode.obj(), true); token = ""; sessionId = ""; deadlineMs = 0; offlineSession = false; user_data = new UserData(); }
    }

    public static class AXCAuthApp extends LegitAuthApp {
        public AXCAuthApp(String name, String ownerid, String secret, String version) { super(name, ownerid, secret, version); }
    }

    // --- Pure Java RFC 8032 Ed25519 + SHA-256/512 ---
    static class Crypto {
        private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
        private static final BigInteger L = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
        private static final BigInteger D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
        private static final BigInteger I = BigInteger.valueOf(2).modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
        private static final Pt B;
        private static final byte[] SPKI = new byte[]{0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00};
        static class Pt { final BigInteger x, y, z, t; Pt(BigInteger x, BigInteger y, BigInteger z, BigInteger t) { this.x=x; this.y=y; this.z=z; this.t=t; } }
        static {
            BigInteger by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
            BigInteger bx = recoverX(by, 0);
            B = new Pt(bx, by, BigInteger.ONE, bx.multiply(by).mod(P));
        }
        static String toHex(byte[] b) { StringBuilder sb = new StringBuilder(); for (byte v : b) sb.append(String.format("%02x", v & 0xff)); return sb.toString(); }
        static String sha256Hex(String s) throws Exception { return toHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8))); }
        static String sha256HexBytes(byte[] b) throws Exception { return toHex(MessageDigest.getInstance("SHA-256").digest(b)); }
        static byte[] sha512(byte[]... parts) throws Exception { MessageDigest md = MessageDigest.getInstance("SHA-512"); for (byte[] p : parts) if (p != null) md.update(p); return md.digest(); }
        static String publicPemFromSeed(byte[] seed) {
            try {
                byte[] h = sha512(seed); byte[] pub = encode(mult(B, clamp(h)));
                byte[] der = new byte[44]; System.arraycopy(SPKI, 0, der, 0, 12); System.arraycopy(pub, 0, der, 12, 32);
                return "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(der) + "\n-----END PUBLIC KEY-----\n";
            } catch (Exception e) { return ""; }
        }
        static String keyIdFromPem(String pem) throws Exception {
            String b = pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replaceAll("\\s+", "");
            return sha256HexBytes(Base64.getDecoder().decode(b));
        }
        static String sign(byte[] seed, byte[] msg) throws Exception {
            byte[] h = sha512(seed); BigInteger a = clamp(h); byte[] pf = Arrays.copyOfRange(h, 32, 64); byte[] pub = encode(mult(B, a));
            BigInteger r = fromLe(sha512(pf, msg)).mod(L); byte[] rEnc = encode(mult(B, r));
            BigInteger k = fromLe(sha512(rEnc, pub, msg)).mod(L); BigInteger s = r.add(k.multiply(a)).mod(L);
            byte[] sig = new byte[64]; System.arraycopy(rEnc, 0, sig, 0, 32); System.arraycopy(toLe32(s), 0, sig, 32, 32);
            return Base64.getEncoder().encodeToString(sig);
        }
        static boolean verify(String pem, byte[] msg, String sigB64) {
            try {
                byte[] der = Base64.getDecoder().decode(pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replaceAll("\\s+", ""));
                if (der.length != 44) return false;
                byte[] pub = Arrays.copyOfRange(der, 12, 44), sig = Base64.getDecoder().decode(sigB64.trim());
                if (sig.length != 64) return false;
                byte[] rB = Arrays.copyOfRange(sig, 0, 32), sB = Arrays.copyOfRange(sig, 32, 64);
                BigInteger s = fromLe(sB); if (s.compareTo(L) >= 0) return false;
                Pt A = decode(pub), R = decode(rB);
                BigInteger h = fromLe(sha512(rB, pub, msg)).mod(L);
                return eq(mult(B, s), add(R, mult(A, h)));
            } catch (Exception e) { return false; }
        }
        static BigInteger clamp(byte[] h) { byte[] k = Arrays.copyOf(h, 32); k[0] &= 248; k[31] &= 127; k[31] |= 64; return fromLe(k); }
        static BigInteger fromLe(byte[] le) { byte[] be = new byte[le.length]; for (int i = 0; i < le.length; i++) be[i] = le[le.length - 1 - i]; return new BigInteger(1, be); }
        static byte[] toLe32(BigInteger v) { byte[] be = v.toByteArray(); byte[] out = new byte[32]; for (int i = 0; i < Math.min(32, be.length); i++) out[i] = be[be.length - 1 - i]; return out; }
        static BigInteger recoverX(BigInteger y, int sign) {
            BigInteger y2 = y.multiply(y).mod(P), u = y2.subtract(BigInteger.ONE).mod(P), v = D.multiply(y2).add(BigInteger.ONE).mod(P);
            BigInteger v3 = v.pow(3).mod(P), v7 = v3.pow(2).multiply(v).mod(P);
            BigInteger c = u.multiply(v3).multiply(u.multiply(v7).mod(P).modPow(P.subtract(BigInteger.valueOf(5)).shiftRight(3), P)).mod(P);
            BigInteger chk = v.multiply(c).multiply(c).mod(P);
            if (chk.equals(u.negate().mod(P))) c = c.multiply(I).mod(P); else if (!chk.equals(u)) throw new IllegalArgumentException();
            if ((c.testBit(0) ? 1 : 0) != sign) c = P.subtract(c); return c;
        }
        static byte[] encode(Pt pt) { BigInteger zi = pt.z.modInverse(P), x = pt.x.multiply(zi).mod(P), y = pt.y.multiply(zi).mod(P); byte[] o = toLe32(y); if (x.testBit(0)) o[31] |= (byte)0x80; return o; }
        static Pt decode(byte[] e) { byte[] yc = Arrays.copyOf(e, 32); int s = (yc[31] >> 7) & 1; yc[31] &= 0x7F; BigInteger y = fromLe(yc); if (y.compareTo(P) >= 0) throw new IllegalArgumentException(); BigInteger x = recoverX(y, s); return new Pt(x, y, BigInteger.ONE, x.multiply(y).mod(P)); }
        static Pt dbl(Pt p) { BigInteger a=p.x.pow(2).mod(P), b=p.y.pow(2).mod(P), c=p.z.pow(2).multiply(BigInteger.valueOf(2)).mod(P), h=a.add(b).mod(P), e=h.subtract(p.x.add(p.y).pow(2)).mod(P), g=a.subtract(b).mod(P), f=c.add(g).mod(P); return new Pt(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P)); }
        static Pt add(Pt p, Pt q) { BigInteger a=p.y.subtract(p.x).multiply(q.y.subtract(q.x)).mod(P), b=p.y.add(p.x).multiply(q.y.add(q.x)).mod(P), c=p.t.multiply(BigInteger.valueOf(2)).multiply(D).multiply(q.t).mod(P), d=p.z.multiply(BigInteger.valueOf(2)).multiply(q.z).mod(P), e=b.subtract(a).mod(P), f=d.subtract(c).mod(P), g=d.add(c).mod(P), h=b.add(a).mod(P); return new Pt(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P)); }
        static Pt mult(Pt q, BigInteger k) { Pt r = new Pt(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO), c = q; for (int i = 0; i < k.bitLength(); i++) { if (k.testBit(i)) r = add(r, c); c = dbl(c); } return r; }
        static boolean eq(Pt a, Pt b) { return a.x.multiply(b.z).mod(P).equals(b.x.multiply(a.z).mod(P)) && a.y.multiply(b.z).mod(P).equals(b.y.multiply(a.z).mod(P)); }
    }

    static class JNode {
        enum K { NULL, BOOL, NUM, STR, ARR, OBJ }
        K k = K.NULL; boolean b; String s = ""; List<JNode> a = new ArrayList<>(); Map<String, JNode> o = new LinkedHashMap<>();
        static JNode obj() { JNode n = new JNode(); n.k = K.OBJ; return n; }
        JNode set(String key, String val) { JNode v = new JNode(); if (val != null) { v.k = K.STR; v.s = val; } o.put(key, v); return this; }
        JNode setNum(String key, long val) { JNode v = new JNode(); v.k = K.NUM; v.s = String.valueOf(val); o.put(key, v); return this; }
        JNode setNode(String key, JNode val) { o.put(key, val != null ? val : new JNode()); return this; }
        JNode get(String key) { return o.get(key); }
        String str(String key) { JNode n = o.get(key); return (n != null && n.k == K.STR) ? n.s : ""; }
        boolean boolVal(String key) { JNode n = o.get(key); return n != null && n.k == K.BOOL && n.b; }
        long i64(String key) { JNode n = o.get(key); return (n != null && n.k == K.NUM) ? Long.parseLong(n.s) : 0; }
        JNode without(String skip) { JNode c = obj(); for (Map.Entry<String, JNode> e : o.entrySet()) if (!e.getKey().equals(skip)) c.o.put(e.getKey(), e.getValue()); return c; }
        static boolean equals(JNode x, JNode y) {
            if (x == null || y == null || x.k != y.k) return false;
            if (x.k == K.NULL) return true;
            if (x.k == K.BOOL) return x.b == y.b;
            if (x.k == K.STR || x.k == K.NUM) return Objects.equals(x.s, y.s);
            if (x.k == K.ARR) { if (x.a.size() != y.a.size()) return false; for (int i=0;i<x.a.size();i++) if (!equals(x.a.get(i), y.a.get(i))) return false; return true; }
            if (x.o.size() != y.o.size()) return false;
            for (String key : x.o.keySet()) if (!equals(x.o.get(key), y.o.get(key))) return false;
            return true;
        }
        String toJson() {
            if (k == K.NULL) return "null";
            if (k == K.BOOL) return b ? "true" : "false";
            if (k == K.NUM) return s;
            if (k == K.STR) return "\"" + s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r").replace("\t","\\t") + "\"";
            if (k == K.ARR) { StringBuilder sb = new StringBuilder("["); for (int i=0;i<a.size();i++) { if (i>0) sb.append(','); sb.append(a.get(i).toJson()); } return sb.append(']').toString(); }
            StringBuilder sb = new StringBuilder("{"); boolean f = true;
            for (Map.Entry<String, JNode> e : o.entrySet()) { if (!f) sb.append(','); f=false; sb.append('"').append(e.getKey().replace("\"","\\\"")).append("\":").append(e.getValue().toJson()); }
            return sb.append('}').toString();
        }
        static JNode parse(String src) { int[] p = {0}; return pv(src, p); }
        private static void ws(String s, int[] p) { while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) p[0]++; }
        private static String rs(String s, int[] p) {
            p[0]++; StringBuilder sb = new StringBuilder();
            while (p[0] < s.length()) {
                char c = s.charAt(p[0]++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char e = s.charAt(p[0]++);
                    if (e == 'u') { sb.append((char)Integer.parseInt(s.substring(p[0], p[0]+4), 16)); p[0]+=4; }
                    else if (e == 'n') sb.append('\n'); else if (e == 'r') sb.append('\r'); else if (e == 't') sb.append('\t');
                    else if (e == 'b') sb.append('\b'); else if (e == 'f') sb.append('\f'); else sb.append(e);
                } else sb.append(c);
            }
            return sb.toString();
        }
        private static JNode pv(String s, int[] p) {
            ws(s, p); char c = s.charAt(p[0]);
            if (c == '{') { p[0]++; JNode o = obj(); ws(s,p); if (s.charAt(p[0])=='}'){p[0]++;return o;} while(true){ ws(s,p); String k=rs(s,p); ws(s,p); p[0]++; o.o.put(k, pv(s,p)); ws(s,p); if(s.charAt(p[0])==','){p[0]++;continue;} p[0]++; return o; } }
            if (c == '[') { p[0]++; JNode ar = new JNode(); ar.k=K.ARR; ws(s,p); if (s.charAt(p[0])==']'){p[0]++;return ar;} while(true){ ar.a.add(pv(s,p)); ws(s,p); if(s.charAt(p[0])==','){p[0]++;continue;} p[0]++; return ar; } }
            if (c == '"') { JNode n = new JNode(); n.k=K.STR; n.s=rs(s,p); return n; }
            if (s.startsWith("true", p[0])) { p[0]+=4; JNode n = new JNode(); n.k=K.BOOL; n.b=true; return n; }
            if (s.startsWith("false", p[0])) { p[0]+=5; JNode n = new JNode(); n.k=K.BOOL; n.b=false; return n; }
            if (s.startsWith("null", p[0])) { p[0]+=4; return new JNode(); }
            int st = p[0]; while (p[0]<s.length() && "-0123456789.eE+".indexOf(s.charAt(p[0]))>=0) p[0]++;
            JNode n = new JNode(); n.k=K.NUM; n.s=s.substring(st, p[0]); return n;
        }
    }
}
