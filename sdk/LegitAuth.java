package client;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.NetworkInterface;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;

/**
 * LegitAuth System - Official Java Client SDK Wrapper (v2.5)
 * Zero Dependencies | Java 8 to Java 23+ Compatible | High-Performance & HWID Licensing Engine
 * Website: https://legitauth.site
 */
public class LegitAuth {

    static {
        try {
            // Force modern TLS 1.2 and TLS 1.3 across all Java runtime environments
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, null, null);
            HttpsURLConnection.setDefaultSSLSocketFactory(sslContext.getSocketFactory());
        } catch (Exception ignored) {}
    }

    public static class Response {
        public boolean success = false;
        public String message = "";

        public Response() {}

        public Response(boolean success, String message) {
            this.success = success;
            this.message = message != null ? message : "";
        }

        @Override
        public String toString() {
            return "Response{success=" + success + ", message='" + message + "'}";
        }
    }

    public static class UserData {
        public String username = "";
        public String expires_at = "";
        public String hwid = "";
        public String rank = "Member";
        public String ip = "";

        public UserData() {}

        public UserData(String username, String expires_at) {
            this.username = username != null ? username : "";
            this.expires_at = expires_at != null ? expires_at : "";
        }

        @Override
        public String toString() {
            return "UserData{username='" + username + "', expires_at='" + expires_at + "'}";
        }
    }

    public static class LegitAuthApp {
        public String name = "";
        public String ownerid = "";
        public String secret = "";
        public String version = "1.0.0";
        public String apiUrl = "https://legitauth.site/api/client";

        public UserData user_data = new UserData();
        public String dev_message = "";
        public String server_version = "";
        public Response response = new Response(true, "Initialized Successfully");

        private boolean initialized = false;
        private static final ExecutorService executor = Executors.newCachedThreadPool();
        private static final String[] BLACKLISTED_PROCESSES = {
            "x64dbg", "x32dbg", "cheatengine", "httpdebugger", "dnspy", "processhacker", "ida", "wireshark", "fiddler", "ollydbg", "pestudio", "de4dot", "ilspy", "megadumper"
        };

        public LegitAuthApp(String name, String ownerid, String secret, String version) {
            this(name, ownerid, secret, version, "https://legitauth.site/api/client", true);
        }

        public LegitAuthApp(String name, String ownerid, String secret, String version, String apiUrl, boolean autoProtect) {
            init(name, ownerid, secret, version, apiUrl, autoProtect);
        }

        public void init(String name, String ownerid, String secret, String version) {
            init(name, ownerid, secret, version, "https://legitauth.site/api/client", true);
        }

        public void init(String name, String ownerid, String secret, String version, String apiUrl, boolean autoProtect) {
            this.name = name != null ? name : "";
            this.ownerid = ownerid != null ? ownerid : "";
            this.secret = secret != null ? secret : "";
            this.version = version != null ? version : "1.0.0";
            this.apiUrl = (apiUrl != null && !apiUrl.isEmpty()) ? apiUrl.replaceAll("/+$", "") : "https://legitauth.site/api/client";
            this.initialized = true;
            this.response = new Response(true, "Initialized Successfully");

            if (autoProtect) {
                scanAntiTamper();
            }
        }

        public void scanAntiTamper() {
            try {
                String os = System.getProperty("os.name", "").toLowerCase();
                if (os.contains("win")) {
                    Process process = Runtime.getRuntime().exec("tasklist.exe");
                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            String lowerLine = line.toLowerCase();
                            for (String blacklisted : BLACKLISTED_PROCESSES) {
                                if (lowerLine.contains(blacklisted)) {
                                    reportTamperAndTerminate("Cracking Tool: " + blacklisted, "Process " + blacklisted + " active on machine.");
                                    return;
                                }
                            }
                        }
                    }
                }
            } catch (Exception ignored) {}
        }

        private String lastReportedThreat = "";
        private long lastReportedTime = 0;

        public void reportTamperAndTerminate(String threatName, String details) {
            try {
                long now = System.currentTimeMillis();
                if (threatName != null && threatName.equals(lastReportedThreat) && (now - lastReportedTime) < 60000) {
                    return;
                }
                lastReportedThreat = threatName;
                lastReportedTime = now;

                String payload = String.format(
                    "{\"owner_id\":\"%s\",\"secret\":\"%s\",\"app_name\":\"%s\",\"threat_tool\":\"%s\",\"file_type\":\"Java Application\",\"hwid\":\"%s\",\"username_or_key\":\"%s\",\"details\":\"%s\"}",
                    escapeJson(ownerid), escapeJson(secret), escapeJson(name), escapeJson(threatName), escapeJson(getHwid()),
                    escapeJson(user_data.username.isEmpty() ? "Pre-Auth Client" : user_data.username), escapeJson(details)
                );
                
                URL url = new URL(this.apiUrl + "/tamper-alert");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setRequestProperty("Content-Type", "application/json");
                conn.setRequestProperty("User-Agent", "LegitAuth-Java/2.5");
                conn.setDoOutput(true);
                conn.setConnectTimeout(3000);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(payload.getBytes(StandardCharsets.UTF_8));
                }
                int code = conn.getResponseCode();
            } catch (Exception ignored) {}
            finally {
                System.exit(1);
            }
        }

        /**
         * Generate Cross-Platform Hardware ID (HWID)
         */
        /**
         * Generate Cross-Platform Hardware ID (HWID)
         */
        public String getHwid() {
            try {
                String rawHwid = "";
                String osName = System.getProperty("os.name", "").toLowerCase();

                if (osName.contains("win")) {
                    try {
                        Process process = Runtime.getRuntime().exec(new String[]{"reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"});
                        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                            String line;
                            while ((line = reader.readLine()) != null) {
                                if (line.contains("MachineGuid")) {
                                    String[] parts = line.trim().split("\\s+");
                                    if (parts.length >= 3) {
                                        rawHwid = parts[parts.length - 1].trim();
                                        break;
                                    }
                                }
                            }
                        }
                    } catch (Exception ignored) {}
                }

                if (rawHwid == null || rawHwid.isEmpty()) {
                    String compName = System.getenv("COMPUTERNAME");
                    if (compName == null || compName.isEmpty()) compName = System.getProperty("user.name", "USER");
                    rawHwid = compName.trim() + "_LEGIT_HWID_" + Runtime.getRuntime().availableProcessors();
                }

                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] hash = md.digest(rawHwid.trim().getBytes(StandardCharsets.UTF_8));
                StringBuilder hexString = new StringBuilder();
                for (byte b : hash) {
                    String hex = Integer.toHexString(0xff & b);
                    if (hex.length() == 1) hexString.append('0');
                    hexString.append(hex);
                }
                return hexString.toString();
            } catch (Exception e) {
                return "LEGIT_DEFAULT_HWID_FALLBACK";
            }
        }

        public boolean login(String username, String password) {
            if (!initialized) {
                this.response = new Response(false, "Please initialize LegitAuth first.");
                return false;
            }
            String jsonPayload = String.format(
                "{\"owner_id\":\"%s\",\"secret\":\"%s\",\"app_name\":\"%s\",\"username\":\"%s\",\"password\":\"%s\",\"hwid\":\"%s\"}",
                escapeJson(ownerid), escapeJson(secret), escapeJson(name), escapeJson(username), escapeJson(password), escapeJson(getHwid())
            );
            return executeAuthRequest("/login", jsonPayload, "Login successful!");
        }

        public CompletableFuture<Boolean> loginAsync(String username, String password) {
            return CompletableFuture.supplyAsync(() -> login(username, password), executor);
        }

        public boolean license(String key) {
            if (!initialized) {
                this.response = new Response(false, "Please initialize LegitAuth first.");
                return false;
            }
            String jsonPayload = String.format(
                "{\"owner_id\":\"%s\",\"secret\":\"%s\",\"app_name\":\"%s\",\"license_key\":\"%s\",\"hwid\":\"%s\"}",
                escapeJson(ownerid), escapeJson(secret), escapeJson(name), escapeJson(key), escapeJson(getHwid())
            );
            return executeAuthRequest("/login", jsonPayload, "License verified successfully!");
        }

        public CompletableFuture<Boolean> licenseAsync(String key) {
            return CompletableFuture.supplyAsync(() -> license(key), executor);
        }

        public boolean register(String username, String password, String key) {
            if (!initialized) {
                this.response = new Response(false, "Please initialize LegitAuth first.");
                return false;
            }
            String jsonPayload = String.format(
                "{\"owner_id\":\"%s\",\"secret\":\"%s\",\"app_name\":\"%s\",\"username\":\"%s\",\"password\":\"%s\",\"license_key\":\"%s\",\"hwid\":\"%s\"}",
                escapeJson(ownerid), escapeJson(secret), escapeJson(name), escapeJson(username), escapeJson(password), escapeJson(key), escapeJson(getHwid())
            );
            return executeAuthRequest("/register", jsonPayload, "Registration successful!");
        }

        public CompletableFuture<Boolean> registerAsync(String username, String password, String key) {
            return CompletableFuture.supplyAsync(() -> register(username, password, key), executor);
        }

        public boolean checkSession() {
            if (!initialized) return false;
            String jsonPayload = String.format(
                "{\"owner_id\":\"%s\",\"secret\":\"%s\",\"app_name\":\"%s\",\"username\":\"%s\",\"hwid\":\"%s\"}",
                escapeJson(ownerid), escapeJson(secret), escapeJson(name), escapeJson(user_data.username), escapeJson(getHwid())
            );
            return executeAuthRequest("/session-check", jsonPayload, "Session is active.");
        }

        public void log(String message) {
            if (!initialized) return;
            try {
                String jsonPayload = String.format(
                    "{\"owner_id\":\"%s\",\"secret\":\"%s\",\"app_name\":\"%s\",\"username\":\"%s\",\"message\":\"%s\"}",
                    escapeJson(ownerid), escapeJson(secret), escapeJson(name), escapeJson(user_data.username), escapeJson(message)
                );
                URL url = new URL(apiUrl + "/log");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setRequestProperty("Content-Type", "application/json; utf-8");
                conn.setDoOutput(true);
                conn.setConnectTimeout(3000);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(jsonPayload.getBytes(StandardCharsets.UTF_8));
                }
                conn.getResponseCode();
            } catch (Exception ignored) {}
        }

        private boolean executeAuthRequest(String endpoint, String jsonPayload, String defaultSuccessMsg) {
            try {
                URL url = new URL(apiUrl + endpoint);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setRequestProperty("Content-Type", "application/json; utf-8");
                conn.setRequestProperty("Accept", "application/json");
                conn.setRequestProperty("User-Agent", "LegitAuth-Java/2.5");
                conn.setDoOutput(true);
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(10000);

                try (OutputStream os = conn.getOutputStream()) {
                    byte[] input = jsonPayload.getBytes(StandardCharsets.UTF_8);
                    os.write(input, 0, input.length);
                }

                int statusCode = conn.getResponseCode();
                InputStreamReader isr = new InputStreamReader(
                    (statusCode >= 200 && statusCode < 300) ? conn.getInputStream() : (conn.getErrorStream() != null ? conn.getErrorStream() : conn.getInputStream()),
                    StandardCharsets.UTF_8
                );

                StringBuilder sb = new StringBuilder();
                try (BufferedReader br = new BufferedReader(isr)) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        sb.append(line);
                    }
                }

                String responseBody = sb.toString();
                boolean isSuccess = extractJsonBool(responseBody, "success");

                if (statusCode == 200 && isSuccess) {
                    this.user_data = new UserData(
                        extractJsonString(responseBody, "username"),
                        extractJsonString(responseBody, "expires_at")
                    );
                    this.user_data.hwid = extractJsonString(responseBody, "hwid");
                    this.dev_message = extractJsonString(responseBody, "dev_message");
                    this.server_version = extractJsonString(responseBody, "version");
                    String sMsg = extractJsonString(responseBody, "message");
                    this.response = new Response(true, !sMsg.isEmpty() ? sMsg : defaultSuccessMsg);
                    return true;
                } else {
                    String detail = extractJsonString(responseBody, "message");
                    if (detail.isEmpty()) detail = extractJsonString(responseBody, "detail");
                    if (detail.isEmpty()) detail = extractJsonString(responseBody, "error");
                    if (detail.isEmpty()) detail = "Authentication failed.";
                    this.response = new Response(false, detail);

                    // Auto-popup dialog when app is in Maintenance Mode
                    if (statusCode == 503 || detail.toLowerCase().contains("maintenance") || detail.toLowerCase().contains("paused")) {
                        try {
                            final String finalDetail = detail;
                            javax.swing.SwingUtilities.invokeLater(() -> {
                                try {
                                    javax.swing.JOptionPane.showMessageDialog(null, finalDetail, name + " - Maintenance Notice", javax.swing.JOptionPane.WARNING_MESSAGE);
                                } catch (Exception ignored) {}
                            });
                        } catch (Exception ignored) {}
                    }

                    return false;
                }
            } catch (Exception e) {
                this.response = new Response(false, "Network Connection Error: " + e.getMessage());
                return false;
            }
        }

        private static String escapeJson(String s) {
            if (s == null) return "";
            return s.replace("\\", "\\\\")
                    .replace("\"", "\\\"")
                    .replace("\r", "\\r")
                    .replace("\n", "\\n")
                    .replace("\t", "\\t");
        }

        private static String extractJsonString(String json, String key) {
            try {
                String pattern = "\"" + key + "\":\"";
                int idx = json.indexOf(pattern);
                if (idx != -1) {
                    int start = idx + pattern.length();
                    int end = json.indexOf("\"", start);
                    if (end != -1) return json.substring(start, end);
                }
            } catch (Exception ignored) {}
            return "";
        }

        private static boolean extractJsonBool(String json, String key) {
            try {
                String pattern = "\"" + key + "\":";
                int idx = json.indexOf(pattern);
                if (idx != -1) {
                    int start = idx + pattern.length();
                    String sub = json.substring(start).trim();
                    return sub.startsWith("true");
                }
            } catch (Exception ignored) {}
            return false;
        }
    }

    public static class AXCAuthApp extends LegitAuthApp {
        public AXCAuthApp(String name, String ownerid, String secret, String version) {
            super(name, ownerid, secret, version);
        }
    }
}
