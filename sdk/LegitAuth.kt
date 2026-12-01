package com.legitauth.sdk

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.*
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.*
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * LegitAuth Official Kotlin SDK (Ed25519 Cryptographic Edition)
 * Android & Kotlin JVM Native • Zero External Dependencies • Pure Kotlin RFC 8032 Ed25519
 * Anti-Replay Nonces • Rolling Leases • Remote Variables
 */

data class Response(
    var success: Boolean = false,
    var message: String = "",
    var code: String = ""
)

data class UserData(
    var username: String = "",
    var expires_at: String = "",
    var hwid: String = "",
    var rank: String = "Member",
    var ip: String = "",
    var licenseKey: String = "",
    var identityId: String = "",
    var plan: String = "Member"
)

class LegitAuthApp(
    var name: String,
    var ownerid: String,
    var secret: String,
    var version: String = "1.0.0",
    apiUrl: String = "https://legitauth.site",
    autoProtect: Boolean = true
) {
    private val pinnedPublicPem = "__LEGITAUTH_ED25519_PUBLIC_PEM__"
    private val apiPrefix = "/api/client/v3"

    var apiUrl: String = normalizeBase(apiUrl)
    var response: Response = Response(true, "Initialized Successfully", "OK")
    var userData: UserData = UserData()
    var devMessage: String = ""
    var serverVersion: String = ""

    private val executor = Executors.newCachedThreadPool()
    private val responseKeys = mutableMapOf<String, String>()
    private val seed = ByteArray(32)
    private var publicPem: String
    private var installHash: String = ""
    private var storageDir: File = File(System.getenv("LOCALAPPDATA") ?: System.getProperty("user.home"), ".legitauth/v3")
    private var storageName: String = ""
    private var cachedHwid: String = ""
    private var token: String = ""
    private var sessionId: String = ""
    private var identityId: String = ""
    private var appId: String = ""
    private var slot: String = ""
    private var credKind: String = ""
    private var credSalt: String = ""
    private var credVerifier: String = ""
    private var identitySnapshot: KtJson? = null
    private var offlineRecord: KtJson? = null
    private var offlineSession: Boolean = false
    private var deadlineMs: Long = 0L
    private var serverEpochMs: Long = 0L
    private var anchorNano: Long = 0L
    private var anchorWallMs: Long = 0L
    private var heartbeatSec: Double = 60.0
    private var jitterSec: Double = 5.0
    var autoHeartbeat: Boolean = true
    private var hbScheduler: ScheduledExecutorService? = null
    private var hbTask: ScheduledFuture<*>? = null

    init {
        if (!pinnedPublicPem.startsWith("__LEGITAUTH") && pinnedPublicPem.trim().isNotEmpty()) {
            pinPublicKeyPem(pinnedPublicPem.replace("\\n", "\n"))
        }
        try {
            if (!storageDir.exists()) storageDir.mkdirs()
            val hw = getHwid()
            storageName = "legitauth.v3.${KtEd25519.sha256Hex("$apiUrl\n$ownerid\n$name\n$hw")}"
            val seedFile = File(storageDir, "${KtEd25519.sha256Hex("$apiUrl\n$hw")}.seed")
            if (seedFile.exists()) {
                val dec = Base64.getDecoder().decode(seedFile.readText(StandardCharsets.UTF_8).trim())
                if (dec.size == 32) dec.copyInto(seed)
            }
            if (seed.all { it == 0.toByte() }) {
                SecureRandom().nextBytes(seed)
                seedFile.writeText(Base64.getEncoder().encodeToString(seed), StandardCharsets.UTF_8)
            }
        } catch (_: Exception) {
            SecureRandom().nextBytes(seed)
        }
        publicPem = KtEd25519.publicPemFromSeed(seed)
        installHash = try { KtEd25519.keyIdFromPem(publicPem) } catch (_: Exception) { "" }
        if (autoProtect) scanAntiTamper()
    }

    private fun normalizeBase(url: String): String {
        var u = url.trim().trimEnd('/')
        if (u.endsWith("/api/client/v3")) u = u.dropLast(14)
        else if (u.endsWith("/api/client")) u = u.dropLast(11)
        return u
    }

    fun pinPublicKeyPem(pem: String) {
        try { responseKeys[KtEd25519.keyIdFromPem(pem)] = pem } catch (_: Exception) {}
    }

    fun scanAntiTamper() {
        try {
            if (System.getProperty("os.name", "").lowercase().contains("win")) {
                val bad = listOf("x64dbg", "x32dbg", "cheatengine", "httpdebugger", "dnspy", "processhacker", "ida", "ollydbg")
                Runtime.getRuntime().exec("tasklist.exe").inputStream.bufferedReader().useLines { lines ->
                    for (l in lines) {
                        val lo = l.lowercase()
                        if (bad.any { lo.contains(it) }) System.exit(1)
                    }
                }
            }
        } catch (_: Exception) {}
    }

    fun getHwid(context: Any? = null): String {
        if (cachedHwid.isNotEmpty() && context == null) return cachedHwid
        try {
            val parts = mutableListOf<String>()
            if (context != null) {
                try {
                    val resolver = context.javaClass.getMethod("getContentResolver").invoke(context)
                    val sec = Class.forName("android.provider.Settings\$Secure")
                    val id = sec.getMethod("getString", Class.forName("android.content.ContentResolver"), String::class.java)
                        .invoke(null, resolver, "android_id") as? String
                    if (!id.isNullOrEmpty()) parts.add(id)
                } catch (_: Exception) {}
            }
            if (parts.isEmpty() && System.getProperty("os.name", "").lowercase().contains("win")) {
                try {
                    Runtime.getRuntime().exec(arrayOf("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"))
                        .inputStream.bufferedReader().useLines { lines ->
                            for (line in lines) {
                                if (line.contains("MachineGuid")) {
                                    parts.add(line.trim().split(Regex("\\s+")).last().trim())
                                    break
                                }
                            }
                        }
                } catch (_: Exception) {}
                try {
                    Runtime.getRuntime().exec(arrayOf("whoami", "/user"))
                        .inputStream.bufferedReader().useLines { lines ->
                            for (line in lines) {
                                if (line.contains("S-1-")) {
                                    parts.add(line.trim().split(Regex("\\s+")).last().trim())
                                    break
                                }
                            }
                        }
                } catch (_: Exception) {}
                try {
                    val out = Runtime.getRuntime().exec(arrayOf("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "\$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; \$b=(Get-CimInstance Win32_BaseBoard).SerialNumber; \"\$u|\$b\""))
                        .inputStream.bufferedReader().readText().trim()
                    if (out.isNotEmpty() && out != "|") parts.add(out)
                } catch (_: Exception) {}
            }
            val raw = if (parts.isEmpty()) "${System.getProperty("user.name", "USER")}_${Runtime.getRuntime().availableProcessors()}" else parts.joinToString("|")
            cachedHwid = KtEd25519.sha256Hex(raw)
            return cachedHwid
        } catch (_: Exception) {
            return "LEGIT_DEFAULT_HWID_FALLBACK"
        }
    }

    private fun trustedNowMs(): Long =
        if (serverEpochMs == 0L) System.currentTimeMillis() else serverEpochMs + ((System.nanoTime() - anchorNano) / 1_000_000L)

    private fun ensureServerKey(): Boolean {
        if (responseKeys.isNotEmpty()) return true
        return try {
            val conn = URL("$apiUrl$apiPrefix/public-key").openConnection() as HttpURLConnection
            conn.requestMethod = "GET"
            conn.connectTimeout = 10000
            if (conn.responseCode != 200) return false
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            val doc = KtJson.parse(text)
            val pem = doc.str("publicKeyPem")
            val kid = doc.str("keyId")
            if (KtEd25519.keyIdFromPem(pem) != kid) return false
            responseKeys[kid] = pem
            true
        } catch (_: Exception) {
            response = Response(false, "Unable to contact public-key endpoint.", "NETWORK_ERROR")
            false
        }
    }

    private fun sendSigned(path: String, body: KtJson, authenticated: Boolean): KtJson? {
        if (!ensureServerKey()) return null
        return try {
            val bodyJson = body.toJson()
            val bodySha = KtEd25519.sha256Hex(bodyJson)
            val nb = ByteArray(24).also { SecureRandom().nextBytes(it) }
            val nonce = nb.joinToString("") { "%02x".format(it) }
            val ts = trustedNowMs().toString()

            val conn = URL("$apiUrl$path").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.setRequestProperty("X-LegitAuth-Nonce", nonce)
            conn.connectTimeout = 15000
            conn.readTimeout = 15000
            conn.doOutput = true

            if (authenticated) {
                if (token.isEmpty()) {
                    response = Response(false, "Sign in first.", "NOT_SIGNED_IN")
                    return null
                }
                val proof = KtJson.obj().set("type", "legitauth.request.v3").set("method", "POST").set("path", path)
                    .set("bodySha256", bodySha).set("nonce", nonce).set("timestamp", ts)
                    .set("tokenHash", KtEd25519.sha256Hex(token)).toJson()
                conn.setRequestProperty("Authorization", "Bearer $token")
                conn.setRequestProperty("X-LegitAuth-Timestamp", ts)
                conn.setRequestProperty("X-LegitAuth-Signature", KtEd25519.sign(seed, proof.toByteArray(StandardCharsets.UTF_8)))
            }

            conn.outputStream.use { it.write(bodyJson.toByteArray(StandardCharsets.UTF_8)) }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
            val outer = KtJson.parse(text)
            val ver = outer.get("verification") ?: throw SecurityException("Missing verification")
            val kid = ver.str("keyId")
            val sp = ver.str("signedPayload")
            val sig = ver.str("signature")
            val pem = responseKeys[kid] ?: throw SecurityException("Unknown keyId")
            if (KtEd25519.keyIdFromPem(pem) != kid || !KtEd25519.verify(pem, sp.toByteArray(StandardCharsets.UTF_8), sig)) {
                throw SecurityException("Ed25519 signature invalid")
            }
            val claims = KtJson.parse(sp)
            val reqMeta = claims.get("request")
            val sResp = claims.get("response")
            if (claims.str("type") != "legitauth.response.v3" || claims.str("keyId") != kid ||
                claims.i64("httpStatus") != status.toLong() || reqMeta?.str("method") != "POST" ||
                reqMeta.str("path") != path || reqMeta.str("nonce") != nonce ||
                reqMeta.str("bodySha256") != bodySha || !KtJson.equals(sResp, outer.without("verification"))) {
                throw SecurityException("Signed claim mismatch")
            }

            serverEpochMs = Instant.parse(claims.str("serverTime")).toEpochMilli()
            anchorNano = System.nanoTime()
            anchorWallMs = System.currentTimeMillis()
            val ok = sResp?.boolVal("success") == true && status < 400
            response = Response(ok, sResp?.str("message") ?: "", sResp?.str("code") ?: "")
            if (ok) sResp?.get("data") else null
        } catch (ioe: IOException) {
            response = Response(false, ioe.message ?: "Network error", "NETWORK_ERROR")
            null
        } catch (e: Exception) {
            response = Response(false, e.message ?: "Security error", "RESPONSE_INVALID")
            null
        }
    }

    private fun applyUser(d: KtJson?) {
        if (d == null) return
        identityId = d.str("identityId")
        userData.identityId = identityId
        val id = d.get("identity") ?: return
        val t = id.str("type")
        val uname = if (t == "user") id.str("name") else ""
        val lkey = id.str("licenseKey").ifEmpty { if (t == "license") id.str("name") else "" }
        userData.username = uname.ifEmpty { lkey }
        userData.licenseKey = lkey
        userData.hwid = id.str("hwid")
        userData.ip = id.str("ipAddress")
        userData.plan = id.str("plan")
        userData.rank = userData.plan.ifEmpty { "Member" }
        userData.expires_at = id.str("expiry").ifEmpty { "Lifetime" }
    }

    private fun pbkdf2B64(secretVal: String, salt: ByteArray, iterations: Int = 120000): String {
        val rounds = if (iterations > 0) iterations else 120000
        val spec = PBEKeySpec(secretVal.toCharArray(), salt, rounds, 256)
        val hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return Base64.getEncoder().encodeToString(hash)
    }

    private fun slotOf(kind: String, v: String): String {
        val norm = if (kind == "user") v.trim().lowercase() else v.trim()
        return KtEd25519.sha256Hex("$kind\n$norm")
    }

    fun hasAccess(): Boolean =
        (token.isNotEmpty() && deadlineMs > trustedNowMs()) || (offlineSession && validOfflineRecord(offlineRecord))

    private fun startHeartbeat() {
        if (!autoHeartbeat || token.isEmpty()) return
        stopHeartbeat()
        hbScheduler = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "LegitAuth-HB").apply { isDaemon = true }
        }
        scheduleNextBeat()
    }

    private fun scheduleNextBeat() {
        if (hbScheduler == null || token.isEmpty()) return
        val jitter = (Math.random() * 2.0 - 1.0) * jitterSec
        val waitMs = maxOf(5000L, ((heartbeatSec + jitter) * 1000.0).toLong())
        hbTask = hbScheduler?.schedule({
            if (token.isNotEmpty() && checkSessionSync()) scheduleNextBeat()
        }, waitMs, TimeUnit.MILLISECONDS)
    }

    private fun stopHeartbeat() {
        hbTask?.cancel(false); hbTask = null
        hbScheduler?.shutdownNow(); hbScheduler = null
    }

    @Synchronized
    private fun authCore(kind: String, username: String, password: String, key: String, androidContext: Any?): Boolean {
        if (token.isNotEmpty() || offlineSession) logout()
        val ch = sendSigned("$apiPrefix/challenge", KtJson.obj()
            .set("owner_id", ownerid).set("secret", secret).set("app_name", name)
            .set("installationPublicKey", publicPem), false)
        if (ch == null) {
            if (response.code == "NETWORK_ERROR" && kind != "register") {
                return tryOfflineLogin(kind, username, password, key)
            }
            return false
        }

        val opRaw = KtJson.obj()
            .set("type", if (kind == "license") "license" else "user")
            .set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("version", version)
            .set("hwid", getHwid(androidContext)).set("pc_name", "KotlinClient")
            .set("username", username).set("password", password).set("license_key", key).toJson()
        val proof = KtJson.obj().set("challenge", ch.str("payload")).set("operation", opRaw).toJson()
        val sig = KtEd25519.sign(seed, proof.toByteArray(StandardCharsets.UTF_8))
        val route = if (kind == "register") "$apiPrefix/register" else "$apiPrefix/login"
        val d = sendSigned(route, KtJson.obj().set("challengeId", ch.str("challengeId")).set("operationPayload", opRaw).set("signature", sig), false)
            ?: return false

        token = d.str("token")
        sessionId = d.str("sessionId")
        appId = d.str("application")
        devMessage = d.str("devMessage")
        serverVersion = d.str("appVersion")
        try { deadlineMs = Instant.parse(d.str("accessDeadline")).toEpochMilli() } catch (_: Exception) {}
        val hb = d.i64("heartbeatSeconds")
        if (hb > 0) heartbeatSec = hb.toDouble().coerceIn(5.0, 3600.0)
        val jt = d.i64("jitterSeconds")
        if (jt >= 0) jitterSec = jt.toDouble().coerceIn(0.0, 15.0)
        applyUser(d)
        identitySnapshot = KtJson.obj().set("identityId", identityId).setNode("identity", d.get("identity"))

        credKind = if (kind == "license") "license" else "user"
        val sec = if (credKind == "user") password else key
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        credSalt = Base64.getEncoder().encodeToString(salt)
        credVerifier = pbkdf2B64(sec, salt, 120000)
        slot = slotOf(credKind, if (credKind == "user") username else key)
        offlineSession = false
        startHeartbeat()
        return true
    }

    suspend fun login(u: String, p: String, ctx: Any? = null) = withContext(Dispatchers.IO) { loginSync(u, p, ctx) }
    suspend fun license(key: String, ctx: Any? = null) = withContext(Dispatchers.IO) { licenseSync(key, ctx) }
    suspend fun register(u: String, p: String, key: String, ctx: Any? = null) = withContext(Dispatchers.IO) { registerSync(u, p, key, ctx) }
    suspend fun checkSession(ctx: Any? = null) = withContext(Dispatchers.IO) { checkSessionSync(ctx) }
    suspend fun getVariable(varName: String) = withContext(Dispatchers.IO) { getVariableSync(varName) }
    suspend fun getMetadata(key: String) = withContext(Dispatchers.IO) { getMetadataSync(key) }
    suspend fun getFlag(key: String, defaultVal: Boolean = false) = withContext(Dispatchers.IO) { getFlagSync(key, defaultVal) }
    suspend fun getSignedScript(name: String) = withContext(Dispatchers.IO) { getSignedScriptSync(name) }
    suspend fun changePassword(cur: String, nw: String) = withContext(Dispatchers.IO) { changePasswordSync(cur, nw) }
    suspend fun checkUpdate() = withContext(Dispatchers.IO) { checkUpdateSync() }
    suspend fun deviceStart(ctx: Any? = null) = withContext(Dispatchers.IO) { deviceStartSync(ctx) }
    suspend fun devicePoll(code: String) = withContext(Dispatchers.IO) { devicePollSync(code) }
    suspend fun saveOffline() = withContext(Dispatchers.IO) { saveOfflineSync() }

    fun loginAsync(u: String, p: String, ctx: Any? = null, cb: (Boolean, Response) -> Unit) = executor.execute { cb(loginSync(u, p, ctx), response) }
    fun licenseAsync(k: String, ctx: Any? = null, cb: (Boolean, Response) -> Unit) = executor.execute { cb(licenseSync(k, ctx), response) }
    fun registerAsync(u: String, p: String, k: String, ctx: Any? = null, cb: (Boolean, Response) -> Unit) = executor.execute { cb(registerSync(u, p, k, ctx), response) }

    fun loginSync(u: String, p: String, ctx: Any? = null) = authCore("user", u, p, "", ctx)
    fun licenseSync(key: String, ctx: Any? = null) = authCore("license", "", "", key, ctx)
    fun registerSync(u: String, p: String, key: String, ctx: Any? = null) = authCore("register", u, p, key, ctx)
    @Synchronized
    fun checkSessionSync(ctx: Any? = null): Boolean {
        val d = sendSigned("$apiPrefix/session/check", KtJson.obj(), true)
        if (d != null) {
            try { deadlineMs = Instant.parse(d.str("accessDeadline")).toEpochMilli() } catch (_: Exception) {}
            applyUser(d)
        }
        return d != null
    }
    fun getVariableSync(varName: String): String = sendSigned("$apiPrefix/data/get", KtJson.obj().set("name", varName), true)?.str("value") ?: ""
    fun getMetadataSync(key: String): String = sendSigned("$apiPrefix/metadata/get", KtJson.obj().set("key", key), true)?.str("value") ?: ""
    fun getFlagSync(key: String, defaultVal: Boolean = false): Boolean =
        sendSigned("$apiPrefix/flags/check", KtJson.obj().set("key", key), true)?.boolVal("enabled") ?: defaultVal
    fun getSignedScriptSync(scriptName: String): Pair<String, String>? {
        val d = sendSigned("$apiPrefix/scripts/get", KtJson.obj().set("name", scriptName), true) ?: return null
        return try {
            val sp = d.str("signedPayload"); val sig = d.str("signature")
            val claims = KtJson.parse(sp)
            val kid = claims.str("keyId"); val pem = responseKeys[kid]
            if (pem == null || KtEd25519.keyIdFromPem(pem) != kid || !KtEd25519.verify(pem, sp.toByteArray(StandardCharsets.UTF_8), sig)) {
                response = Response(false, "Signed script verification failed.", "SCRIPT_INVALID"); return null
            }
            val content = d.str("content"); val csha = KtEd25519.sha256Hex(content)
            if (claims.str("type") != "legitauth.script.v1" || claims.str("name") != scriptName || claims.str("sha256") != csha || (appId.isNotEmpty() && claims.str("appId") != appId)) {
                response = Response(false, "Signed script claim mismatch.", "SCRIPT_INVALID"); return null
            }
            val rt = claims.str("runtime").ifEmpty { d.str("runtime") }
            Pair(rt, content)
        } catch (e: Exception) { response = Response(false, e.message ?: "Script error", "SCRIPT_INVALID"); null }
    }
    fun changePasswordSync(currentPassword: String, newPassword: String): Boolean {
        sendSigned("$apiPrefix/account/password", KtJson.obj().set("currentPassword", currentPassword).set("newPassword", newPassword), true)
        if (response.success && credKind == "user") {
            val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
            credSalt = Base64.getEncoder().encodeToString(salt)
            credVerifier = pbkdf2B64(newPassword, salt, 120000)
        }
        return response.success
    }
    fun checkUpdateSync(): Map<String, Any?>? {
        val d = sendSigned("$apiPrefix/update/check", KtJson.obj().set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("version", version), false) ?: return null
        return mapOf("updateAvailable" to d.boolVal("updateAvailable"), "latestVersion" to d.str("latestVersion"), "downloadUrl" to d.str("downloadUrl"), "changelog" to d.str("changelog"))
    }
    fun deviceStartSync(ctx: Any? = null): Map<String, String>? {
        val d = sendSigned("$apiPrefix/device/start", KtJson.obj().set("owner_id", ownerid).set("secret", secret).set("app_name", name).set("hwid", getHwid(ctx)).set("installationPublicKey", publicPem), false) ?: return null
        return mapOf("deviceCode" to d.str("deviceCode"), "userCode" to d.str("userCode"), "verificationUrl" to d.str("verificationUrl"))
    }
    fun devicePollSync(deviceCode: String): Boolean {
        val proof = KtJson.obj().set("action", "devicePoll").set("deviceCode", deviceCode).toJson()
        val sig = KtEd25519.sign(seed, proof.toByteArray(StandardCharsets.UTF_8))
        val d = sendSigned("$apiPrefix/device/poll", KtJson.obj().set("deviceCode", deviceCode).set("signature", sig), false)
        if (d != null && d.str("status") == "approved" && d.str("token").isNotEmpty()) {
            token = d.str("token"); sessionId = d.str("sessionId"); appId = d.str("application")
            devMessage = d.str("devMessage"); serverVersion = d.str("appVersion")
            try { deadlineMs = Instant.parse(d.str("accessDeadline")).toEpochMilli() } catch (_: Exception) {}
            applyUser(d)
            identitySnapshot = KtJson.obj().set("identityId", identityId).setNode("identity", d.get("identity"))
            offlineSession = false
            startHeartbeat()
            return true
        }
        return false
    }
    private fun storeSave(key: String, valStr: String): Boolean = try {
        val f = File(storageDir, "${KtEd25519.sha256Hex(key)}.dat")
        f.writeText(valStr, StandardCharsets.UTF_8)
        true
    } catch (_: Exception) { false }
    private fun storeLoad(key: String): String? = try {
        val f = File(storageDir, "${KtEd25519.sha256Hex(key)}.dat")
        if (f.exists()) f.readText(StandardCharsets.UTF_8) else null
    } catch (_: Exception) { null }
    fun saveCredentials(username: String, password: String = ""): Boolean =
        storeSave("$storageName.credentials", KtJson.obj().set("username", username).set("password", password).toJson())
    fun loadCredentials(): Pair<String, String>? {
        val raw = storeLoad("$storageName.credentials") ?: return null
        val doc = try { KtJson.parse(raw) } catch (_: Exception) { return null }
        val u = doc.str("username")
        return if (u.isEmpty()) null else Pair(u, doc.str("password"))
    }
    fun saveOfflineSync(): Boolean {
        if (token.isEmpty() || credKind.isEmpty()) return false
        val ch = sendSigned("$apiPrefix/offline/challenge", KtJson.obj(), true) ?: return false
        val op = KtJson.obj().set("action", "offlinePermit").set("sessionId", sessionId).toJson()
        val proof = KtJson.obj().set("challenge", ch.str("payload")).set("operation", op).toJson()
        val sig = KtEd25519.sign(seed, proof.toByteArray(StandardCharsets.UTF_8))
        val perm = sendSigned("$apiPrefix/offline/permit", KtJson.obj().set("challengeId", ch.str("challengeId")).set("signature", sig), true) ?: return false
        val rec = KtJson.obj().set("appId", appId).set("identityId", identityId).set("kind", credKind)
            .set("salt", credSalt).set("verifier", credVerifier).setNum("iterations", 120000L).setNode("permit", perm)
            .setNum("trustedTime", trustedNowMs()).setNum("localTime", System.currentTimeMillis()).setNode("user", identitySnapshot)
        return validOfflineRecord(rec) && storeSave("$storageName.offline.$slot", rec.toJson())
    }
    private fun validOfflineRecord(rec: KtJson?): Boolean {
        if (rec == null) return false
        return try {
            val wall = System.currentTimeMillis()
            if (wall < anchorWallMs || wall < rec.i64("localTime")) return false
            val perm = rec.get("permit") ?: return false
            val sp = perm.str("signedPayload"); val sig = perm.str("signature")
            val claims = KtJson.parse(sp); val kid = claims.str("keyId"); val pem = responseKeys[kid]
            if (pem == null || KtEd25519.keyIdFromPem(pem) != kid || !KtEd25519.verify(pem, sp.toByteArray(StandardCharsets.UTF_8), sig)) return false
            val recNow = if (serverEpochMs == 0L) (rec.i64("trustedTime") + wall - rec.i64("localTime")) else trustedNowMs()
            claims.str("type") == "legitauth.offline.v1" && rec.str("appId") == claims.str("appId") &&
                rec.str("identityId") == claims.str("subjectId") && installHash == claims.str("installationKeyHash") &&
                recNow + 5000 >= claims.i64("issuedAt") && recNow < claims.i64("expiresAt")
        } catch (_: Exception) { false }
    }
    private fun tryOfflineLogin(kind: String, username: String, password: String, key: String): Boolean {
        val s = slotOf(kind, if (kind == "user") username else key)
        val raw = storeLoad("$storageName.offline.$s") ?: return false
        val rec = try { KtJson.parse(raw) } catch (_: Exception) { return false }
        if (!validOfflineRecord(rec)) return false
        val salt = Base64.getDecoder().decode(rec.str("salt"))
        val iters = if (rec.i64("iterations") > 0) rec.i64("iterations").toInt() else 60000
        val actual = pbkdf2B64(if (kind == "user") password else key, salt, iters)
        if (actual != rec.str("verifier")) {
            response = Response(false, "Incorrect offline credentials.", "INVALID_CREDENTIALS")
            return false
        }
        slot = s; offlineRecord = rec; offlineSession = true
        applyUser(rec.get("user"))
        response = Response(true, "Signed in offline.", "OFFLINE_ACCESS")
        return true
    }
    fun log(msg: String) { sendSigned("$apiPrefix/logs/add", KtJson.obj().set("message", msg), true) }
    fun logout() { stopHeartbeat(); if (token.isNotEmpty()) sendSigned("$apiPrefix/session/logout", KtJson.obj(), true); token = ""; sessionId = ""; deadlineMs = 0L; offlineSession = false; userData = UserData() }
}

private object KtEd25519 {
    private val P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L = BigInteger.ONE.shiftLeft(252).add(BigInteger("27742317777372353535851937790883648493"))
    private val D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val I = BigInteger.valueOf(2).modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)
    private val SPKI = byteArrayOf(0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00)
    data class Pt(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)
    private val B: Pt = run {
        val by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
        val bx = recoverX(by, 0)
        Pt(bx, by, BigInteger.ONE, bx.multiply(by).mod(P))
    }

    fun sha256Hex(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(StandardCharsets.UTF_8)).joinToString("") { "%02x".format(it) }
    fun sha256HexBytes(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
    private fun sha512(vararg parts: ByteArray) = MessageDigest.getInstance("SHA-512").apply { parts.forEach { update(it) } }.digest()
    fun keyIdFromPem(pem: String) = sha256HexBytes(Base64.getDecoder().decode(pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replace(Regex("\\s+"), "")))
    fun publicPemFromSeed(seed: ByteArray): String {
        val h = sha512(seed); val pub = encode(mult(B, clamp(h)))
        val der = SPKI + pub
        return "-----BEGIN PUBLIC KEY-----\n${Base64.getEncoder().encodeToString(der)}\n-----END PUBLIC KEY-----\n"
    }
    fun sign(seed: ByteArray, msg: ByteArray): String {
        val h = sha512(seed); val a = clamp(h); val pf = h.copyOfRange(32, 64); val pub = encode(mult(B, a))
        val r = fromLe(sha512(pf, msg)).mod(L); val rEnc = encode(mult(B, r))
        val k = fromLe(sha512(rEnc, pub, msg)).mod(L); val s = r.add(k.multiply(a)).mod(L)
        return Base64.getEncoder().encodeToString(rEnc + toLe32(s))
    }
    fun verify(pem: String, msg: ByteArray, sigB64: String): Boolean = try {
        val der = Base64.getDecoder().decode(pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replace(Regex("\\s+"), ""))
        val pub = der.copyOfRange(12, 44); val sig = Base64.getDecoder().decode(sigB64.trim())
        val rB = sig.copyOfRange(0, 32); val sB = sig.copyOfRange(32, 64); val s = fromLe(sB)
        if (der.size != 44 || sig.size != 64 || s >= L) false else {
            val h = fromLe(sha512(rB, pub, msg)).mod(L)
            eq(mult(B, s), add(decode(rB), mult(decode(pub), h)))
        }
    } catch (_: Exception) { false }

    private fun clamp(h: ByteArray) = fromLe(h.copyOf(32).apply { this[0] = (this[0].toInt() and 248).toByte(); this[31] = ((this[31].toInt() and 127) or 64).toByte() })
    private fun fromLe(le: ByteArray) = BigInteger(1, le.reversedArray())
    private fun toLe32(v: BigInteger): ByteArray { val be = v.toByteArray(); return ByteArray(32).also { out -> for (i in 0 until minOf(32, be.size)) out[i] = be[be.size - 1 - i] } }
    private fun recoverX(y: BigInteger, sign: Int): BigInteger {
        val y2 = y.multiply(y).mod(P); val u = y2.subtract(BigInteger.ONE).mod(P); val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
        val v3 = v.pow(3).mod(P); val v7 = v3.pow(2).multiply(v).mod(P)
        var c = u.multiply(v3).multiply(u.multiply(v7).mod(P).modPow(P.subtract(BigInteger.valueOf(5)).shiftRight(3), P)).mod(P)
        val chk = v.multiply(c).multiply(c).mod(P)
        if (chk == u.negate().mod(P)) c = c.multiply(I).mod(P) else if (chk != u) throw IllegalArgumentException()
        if ((if (c.testBit(0)) 1 else 0) != sign) c = P.subtract(c); return c
    }
    private fun encode(pt: Pt): ByteArray { val zi = pt.z.modInverse(P); val x = pt.x.multiply(zi).mod(P); val y = pt.y.multiply(zi).mod(P); return toLe32(y).also { if (x.testBit(0)) it[31] = (it[31].toInt() or 0x80).toByte() } }
    private fun decode(e: ByteArray): Pt { val yc = e.copyOf(32); val s = (yc[31].toInt() shr 7) and 1; yc[31] = (yc[31].toInt() and 0x7F).toByte(); val y = fromLe(yc); val x = recoverX(y, s); return Pt(x, y, BigInteger.ONE, x.multiply(y).mod(P)) }
    private fun dbl(p: Pt): Pt { val a=p.x.pow(2).mod(P); val b=p.y.pow(2).mod(P); val c=p.z.pow(2).multiply(BigInteger.valueOf(2)).mod(P); val h=a.add(b).mod(P); val e=h.subtract(p.x.add(p.y).pow(2)).mod(P); val g=a.subtract(b).mod(P); val f=c.add(g).mod(P); return Pt(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P)) }
    private fun add(p: Pt, q: Pt): Pt { val a=p.y.subtract(p.x).multiply(q.y.subtract(q.x)).mod(P); val b=p.y.add(p.x).multiply(q.y.add(q.x)).mod(P); val c=p.t.multiply(BigInteger.valueOf(2)).multiply(D).multiply(q.t).mod(P); val d=p.z.multiply(BigInteger.valueOf(2)).multiply(q.z).mod(P); val e=b.subtract(a).mod(P); val f=d.subtract(c).mod(P); val g=d.add(c).mod(P); val h=b.add(a).mod(P); return Pt(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P)) }
    private fun mult(q: Pt, k: BigInteger): Pt { var r = Pt(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO); var c = q; for (i in 0 until k.bitLength()) { if (k.testBit(i)) r = add(r, c); c = dbl(c) }; return r }
    private fun eq(a: Pt, b: Pt) = a.x.multiply(b.z).mod(P) == b.x.multiply(a.z).mod(P) && a.y.multiply(b.z).mod(P) == b.y.multiply(a.z).mod(P)
}

private class KtJson {
    enum class K { NULL, BOOL, NUM, STR, ARR, OBJ }
    var k = K.NULL; var b = false; var s = ""; val a = mutableListOf<KtJson>(); val o = linkedMapOf<String, KtJson>()
    fun set(key: String, valStr: String?) = apply { o[key] = KtJson().apply { if (valStr != null) { k = K.STR; s = valStr } } }
    fun setNum(key: String, v: Long) = apply { o[key] = KtJson().apply { k = K.NUM; s = v.toString() } }
    fun setNode(key: String, node: KtJson?) = apply { o[key] = node ?: KtJson() }
    fun get(key: String) = o[key]
    fun str(key: String) = o[key]?.takeIf { it.k == K.STR }?.s ?: ""
    fun boolVal(key: String) = o[key]?.let { it.k == K.BOOL && it.b } ?: false
    fun i64(key: String) = o[key]?.takeIf { it.k == K.NUM }?.s?.toLongOrNull() ?: 0L
    fun without(skip: String) = obj().apply { o.filterKeys { it != skip }.forEach { (k2, v2) -> o[k2] = v2 } }
    fun toJson(): String = when (k) {
        K.NULL -> "null"; K.BOOL -> if (b) "true" else "false"; K.NUM -> s
        K.STR -> "\"${s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r").replace("\t","\\t")}\""
        K.ARR -> a.joinToString(",", "[", "]") { it.toJson() }
        K.OBJ -> o.entries.joinToString(",", "{", "}") { "\"${it.key.replace("\"","\\\"")}\":${it.value.toJson()}" }
    }
    companion object {
        fun obj() = KtJson().apply { k = K.OBJ }
        fun equals(x: KtJson?, y: KtJson?): Boolean {
            if (x == null || y == null || x.k != y.k) return false
            return when (x.k) {
                K.NULL -> true; K.BOOL -> x.b == y.b; K.STR, K.NUM -> x.s == y.s
                K.ARR -> x.a.size == y.a.size && x.a.indices.all { equals(x.a[it], y.a[it]) }
                K.OBJ -> x.o.size == y.o.size && x.o.keys.all { equals(x.o[it], y.o[it]) }
            }
        }
        fun parse(src: String): KtJson { var i = 0; fun ws() { while (i < src.length && src[i].isWhitespace()) i++ }
            fun rs(): String { i++; val sb = StringBuilder(); while (i < src.length) { val c = src[i++]; if (c == '"') return sb.toString(); if (c == '\\') { val e = src[i++]; if (e == 'u') { sb.append(src.substring(i, i+4).toInt(16).toChar()); i+=4 } else sb.append(when(e){'n'->'\n';'r'->'\r';'t'->'\t';'b'->'\b';'f'->'\u000C';else->e}) } else sb.append(c) }; return sb.toString() }
            fun pv(): KtJson { ws(); val c = src[i]; return when {
                c == '{' -> { i++; val o = obj(); ws(); if (src[i]=='}'){i++;return o}; while(true){ ws(); val k=rs(); ws(); i++; o.o[k]=pv(); ws(); if(src[i]==','){i++;continue}; i++; return o } }
                c == '[' -> { i++; val ar = KtJson().apply{k=K.ARR}; ws(); if (src[i]==']'){i++;return ar}; while(true){ ar.a.add(pv()); ws(); if(src[i]==','){i++;continue}; i++; return ar } }
                c == '"' -> KtJson().apply { k=K.STR; s=rs() }
                src.startsWith("true", i) -> { i+=4; KtJson().apply{k=K.BOOL;b=true} }
                src.startsWith("false", i) -> { i+=5; KtJson().apply{k=K.BOOL;b=false} }
                src.startsWith("null", i) -> { i+=4; KtJson() }
                else -> { val st=i; while(i<src.length && "-0123456789.eE+".contains(src[i])) i++; KtJson().apply{k=K.NUM;s=src.substring(st,i)} }
            } }
            return pv()
        }
    }
}
