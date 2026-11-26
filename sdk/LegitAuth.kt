package com.legitauth.sdk

import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.Executors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * LegitAuth System - Official Kotlin SDK Wrapper (v2.5)
 * Android & Kotlin JVM Native | Coroutines & Suspend Functions | HWID & Licensing Engine
 * Website: https://legitauth.site
 */

data class Response(
    var success: Boolean = false,
    var message: String = ""
)

data class UserData(
    var username: String = "",
    var expires_at: String = "",
    var hwid: String = "",
    var rank: String = "Member",
    var ip: String = ""
)

class LegitAuthApp(
    var name: String,
    var ownerid: String,
    var secret: String,
    var version: String = "1.0.0",
    var apiUrl: String = "https://legitauth.site/api/client",
    autoProtect: Boolean = true
) {
    var response: Response = Response(true, "Initialized Successfully")
    var userData: UserData = UserData()
    var devMessage: String = ""
    var serverVersion: String = ""
    private var initialized: Boolean = true
    private val executor = Executors.newCachedThreadPool()

    init {
        apiUrl = apiUrl.trimEnd('/')
        if (autoProtect) {
            scanAntiTamper()
        }
    }

    fun scanAntiTamper() {
        try {
            val os = System.getProperty("os.name", "").lowercase()
            if (os.contains("win")) {
                val blacklisted = listOf("x64dbg", "x32dbg", "cheatengine", "httpdebugger", "dnspy", "processhacker", "ida", "wireshark", "fiddler", "ollydbg", "pestudio", "de4dot", "ilspy")
                val process = Runtime.getRuntime().exec("tasklist.exe")
                val reader = BufferedReader(InputStreamReader(process.inputStream))
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val lowerLine = line?.lowercase() ?: ""
                    for (b in blacklisted) {
                        if (lowerLine.contains(b)) {
                            reportTamperAndTerminate("Cracking Tool: $b", "Process $b detected running.")
                            return
                        }
                    }
                }
            }
        } catch (ignored: Exception) {}
    }

    private var lastReportedThreat: String = ""
    private var lastReportedTime: Long = 0L

    fun reportTamperAndTerminate(threatName: String, details: String) {
        try {
            val now = System.currentTimeMillis()
            if (threatName == lastReportedThreat && (now - lastReportedTime) < 60000L) {
                return
            }
            lastReportedThreat = threatName
            lastReportedTime = now

            val payload = """{"owner_id":"${escapeJson(ownerid)}","secret":"${escapeJson(secret)}","app_name":"${escapeJson(name)}","threat_tool":"${escapeJson(threatName)}","file_type":"Kotlin Application","hwid":"${getHwid()}","username_or_key":"${if (userData.username.isEmpty()) "Pre-Auth Client" else escapeJson(userData.username)}","details":"${escapeJson(details)}"}"""
            val url = URL("$apiUrl/tamper-alert")
            val conn = url.openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("User-Agent", "LegitAuth-Kotlin/2.5")
            conn.doOutput = true
            conn.connectTimeout = 3000
            conn.outputStream.use { os ->
                os.write(payload.toByteArray(StandardCharsets.UTF_8))
            }
            val code = conn.responseCode
        } catch (ignored: Exception) {}
        finally {
            System.exit(1)
        }
    }

    /**
     * Generate Android / Device Hardware ID (HWID)
     */
    fun getHwid(context: Any? = null): String {
        try {
            var rawHwid = ""
            if (context != null) {
                try {
                    val contextClass = context.javaClass
                    val getContentResolver = contextClass.getMethod("getContentResolver")
                    val resolver = getContentResolver.invoke(context)
                    val settingsSecure = Class.forName("android.provider.Settings\$Secure")
                    val getString = settingsSecure.getMethod("getString", Class.forName("android.content.ContentResolver"), String::class.java)
                    val id = getString.invoke(null, resolver, "android_id") as? String
                    if (!id.isNullOrEmpty()) {
                        rawHwid = id
                    }
                } catch (ignored: Exception) {}
            }

            if (rawHwid.isEmpty()) {
                val os = System.getProperty("os.name", "").lowercase()
                if (os.contains("win")) {
                    try {
                        val process = Runtime.getRuntime().exec(arrayOf("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"))
                        process.inputStream.bufferedReader().useLines { lines ->
                            for (line in lines) {
                                if (line.contains("MachineGuid")) {
                                    val parts = line.trim().split(Regex("\\s+"))
                                    if (parts.size >= 3) {
                                        rawHwid = parts.last().trim()
                                        break
                                    }
                                }
                            }
                        }
                    } catch (ignored: Exception) {}
                }
            }

            if (rawHwid.isEmpty()) {
                val comp = System.getenv("COMPUTERNAME") ?: System.getProperty("user.name", "USER")
                rawHwid = "${comp.trim()}_LEGIT_HWID_${Runtime.getRuntime().availableProcessors()}"
            }

            val md = MessageDigest.getInstance("SHA-256")
            val hash = md.digest(rawHwid.trim().toByteArray(StandardCharsets.UTF_8))
            return hash.joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            return "LEGIT_DEFAULT_HWID_FALLBACK"
        }
    }

    /**
     * Suspending Login function for Kotlin Coroutines
     */
    suspend fun login(username: String, password: String, androidContext: Any? = null): Boolean {
        return withContext(Dispatchers.IO) {
            loginSync(username, password, androidContext)
        }
    }

    /**
     * Suspending License Key Verification for Kotlin Coroutines
     */
    suspend fun license(key: String, androidContext: Any? = null): Boolean {
        return withContext(Dispatchers.IO) {
            licenseSync(key, androidContext)
        }
    }

    /**
     * Suspending Registration function for Kotlin Coroutines
     */
    suspend fun register(username: String, password: String, key: String, androidContext: Any? = null): Boolean {
        return withContext(Dispatchers.IO) {
            registerSync(username, password, key, androidContext)
        }
    }

    /**
     * Suspending Session Verification for Kotlin Coroutines
     */
    suspend fun checkSession(androidContext: Any? = null): Boolean {
        return withContext(Dispatchers.IO) {
            checkSessionSync(androidContext)
        }
    }

    /**
     * Callback-based Login for Non-Coroutine code
     */
    fun loginAsync(username: String, password: String, androidContext: Any? = null, callback: (Boolean, Response) -> Unit) {
        executor.execute {
            val result = loginSync(username, password, androidContext)
            callback(result, response)
        }
    }

    /**
     * Callback-based License Verification for Non-Coroutine code
     */
    fun licenseAsync(key: String, androidContext: Any? = null, callback: (Boolean, Response) -> Unit) {
        executor.execute {
            val result = licenseSync(key, androidContext)
            callback(result, response)
        }
    }

    /**
     * Callback-based Registration for Non-Coroutine code
     */
    fun registerAsync(username: String, password: String, key: String, androidContext: Any? = null, callback: (Boolean, Response) -> Unit) {
        executor.execute {
            val result = registerSync(username, password, key, androidContext)
            callback(result, response)
        }
    }

    fun loginSync(username: String, password: String, androidContext: Any? = null): Boolean {
        if (!initialized) {
            response = Response(false, "Please initialize LegitAuth first.")
            return false
        }
        val hwidStr = getHwid(androidContext)
        val payload = """{"owner_id":"${escapeJson(ownerid)}","secret":"${escapeJson(secret)}","app_name":"${escapeJson(name)}","username":"${escapeJson(username)}","password":"${escapeJson(password)}","hwid":"${escapeJson(hwidStr)}"}"""
        return executeRequest("/login", payload, "Login successful!")
    }

    fun licenseSync(key: String, androidContext: Any? = null): Boolean {
        if (!initialized) {
            response = Response(false, "Please initialize LegitAuth first.")
            return false
        }
        val hwidStr = getHwid(androidContext)
        val payload = """{"owner_id":"${escapeJson(ownerid)}","secret":"${escapeJson(secret)}","app_name":"${escapeJson(name)}","license_key":"${escapeJson(key)}","hwid":"${escapeJson(hwidStr)}"}"""
        return executeRequest("/login", payload, "License verified successfully!")
    }

    fun registerSync(username: String, password: String, key: String, androidContext: Any? = null): Boolean {
        if (!initialized) {
            response = Response(false, "Please initialize LegitAuth first.")
            return false
        }
        val hwidStr = getHwid(androidContext)
        val payload = """{"owner_id":"${escapeJson(ownerid)}","secret":"${escapeJson(secret)}","app_name":"${escapeJson(name)}","username":"${escapeJson(username)}","password":"${escapeJson(password)}","license_key":"${escapeJson(key)}","hwid":"${escapeJson(hwidStr)}"}"""
        return executeRequest("/register", payload, "Account registered successfully!")
    }

    fun checkSessionSync(androidContext: Any? = null): Boolean {
        if (!initialized) return false
        val hwidStr = getHwid(androidContext)
        val payload = """{"owner_id":"${escapeJson(ownerid)}","secret":"${escapeJson(secret)}","app_name":"${escapeJson(name)}","username":"${escapeJson(userData.username)}","hwid":"${escapeJson(hwidStr)}"}"""
        return executeRequest("/session-check", payload, "Session is active.")
    }

    fun log(message: String) {
        if (!initialized) return
        try {
            val payload = """{"owner_id":"${escapeJson(ownerid)}","secret":"${escapeJson(secret)}","app_name":"${escapeJson(name)}","username":"${escapeJson(userData.username)}","message":"${escapeJson(message)}"}"""
            val url = URL("$apiUrl/log")
            val conn = url.openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/json; utf-8")
            conn.doOutput = true
            conn.connectTimeout = 3000
            conn.outputStream.use { os ->
                os.write(payload.toByteArray(StandardCharsets.UTF_8))
            }
            conn.responseCode
        } catch (ignored: Exception) {}
    }

    private fun executeRequest(endpoint: String, jsonPayload: String, defaultMsg: String): Boolean {
        return try {
            val url = URL("$apiUrl$endpoint")
            val conn = url.openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/json; utf-8")
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", "LegitAuth-Kotlin/2.5")
            conn.doOutput = true
            conn.connectTimeout = 10000
            conn.readTimeout = 10000

            conn.outputStream.use { os ->
                val input = jsonPayload.toByteArray(StandardCharsets.UTF_8)
                os.write(input, 0, input.size)
            }

            val statusCode = conn.responseCode
            val stream = if (statusCode in 200..299) {
                conn.inputStream
            } else {
                conn.errorStream ?: conn.inputStream
            }

            val body = BufferedReader(InputStreamReader(stream, StandardCharsets.UTF_8)).use { it.readText() }
            val isSuccess = extractJsonBool(body, "success")

            if (statusCode == 200 && isSuccess) {
                userData = UserData(
                    username = extractJsonString(body, "username"),
                    expires_at = extractJsonString(body, "expires_at"),
                    hwid = extractJsonString(body, "hwid")
                )
                devMessage = extractJsonString(body, "dev_message")
                serverVersion = extractJsonString(body, "version")
                val sMsg = extractJsonString(body, "message")
                response = Response(true, if (sMsg.isNotEmpty()) sMsg else defaultMsg)
                true
            } else {
                var detail = extractJsonString(body, "message")
                if (detail.isEmpty()) detail = extractJsonString(body, "detail")
                if (detail.isEmpty()) detail = extractJsonString(body, "error")
                if (detail.isEmpty()) detail = "Authentication failed."
                response = Response(false, detail)

                // Auto-popup dialog when app is in Maintenance Mode
                if (statusCode == 503 || detail.lowercase().contains("maintenance") || detail.lowercase().contains("paused")) {
                    try {
                        javax.swing.SwingUtilities.invokeLater {
                            try {
                                javax.swing.JOptionPane.showMessageDialog(null, detail, "$name - Maintenance Notice", javax.swing.JOptionPane.WARNING_MESSAGE)
                            } catch (_: Exception) {}
                        }
                    } catch (_: Exception) {}
                }

                false
            }
        } catch (e: Exception) {
            response = Response(false, "Network Connection Error: ${e.message}")
            false
        }
    }

    private fun escapeJson(s: String): String {
        return s.replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\r", "\\r")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
    }

    private fun extractJsonString(json: String, key: String): String {
        try {
            val pattern = "\"$key\":\""
            val idx = json.indexOf(pattern)
            if (idx != -1) {
                val start = idx + pattern.length
                val end = json.indexOf("\"", start)
                if (end != -1) return json.substring(start, end)
            }
        } catch (ignored: Exception) {}
        return ""
    }

    private fun extractJsonBool(json: String, key: String): Boolean {
        try {
            val pattern = "\"$key\":"
            val idx = json.indexOf(pattern)
            if (idx != -1) {
                val start = idx + pattern.length
                val sub = json.substring(start).trim()
                return sub.startsWith("true")
            }
        } catch (ignored: Exception) {}
        return false
    }
}
