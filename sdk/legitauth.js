/**
 * LegitAuth System - Official JavaScript / TypeScript SDK Wrapper (v2.5)
 * Universal Compatibility: Node.js, Electron, React Native, Web Browsers
 * Website: https://legitauth.site
 */

const BLACKLISTED_JS_PROCESSES = [
    "x64dbg", "x32dbg", "cheatengine", "httpdebugger", "dnspy", "processhacker", "ida", "wireshark", "fiddler", "ollydbg", "pestudio", "de4dot", "ilspy", "megadumper"
];

class Response {
    constructor(success = false, message = "") {
        this.success = success;
        this.message = message;
    }
}

class UserData {
    constructor(username = "", expires_at = "", hwid = "", rank = "Member", ip = "") {
        this.username = username;
        this.expires_at = expires_at;
        this.hwid = hwid;
        this.rank = rank;
        this.ip = ip;
    }
}

class LegitAuthApp {
    constructor(name, ownerid, secret, version = "1.0.0", api_url = "https://legitauth.site/api/client", autoProtect = true) {
        this.name = name || "";
        this.ownerid = ownerid || "";
        this.secret = secret || "";
        this.version = version || "1.0.0";
        this.api_url = (api_url || "https://legitauth.site/api/client").replace(/\/+$/, "");
        this.user_data = new UserData();
        this.dev_message = "";
        this.server_version = "";
        this.response = new Response(true, "Initialized Successfully");

        if (autoProtect) {
            this.scan_anti_tamper();
        }
    }

    async report_tamper_and_terminate(threatName, details = "") {
        try {
            const now = Date.now();
            if (this._lastThreat === threatName && (now - (this._lastThreatTime || 0)) < 60000) {
                return;
            }
            this._lastThreat = threatName;
            this._lastThreatTime = now;

            const hwid = await this.get_hwid();
            const payload = {
                owner_id: this.ownerid,
                secret: this.secret,
                app_name: this.name,
                threat_tool: threatName,
                file_type: typeof process !== "undefined" ? "Node.js Application" : "Web Application",
                hwid: hwid,
                username_or_key: this.user_data.username || "Pre-Auth Client",
                details: details || `Detected active cracking tool or debugger: ${threatName}`
            };
            
            await this._http_post("/tamper-alert", payload);
        } catch (e) {}
        finally {
            if (typeof process !== "undefined" && process.exit) {
                process.exit(1);
            }
        }
    }

    scan_anti_tamper() {
        if (typeof process !== "undefined" && typeof require !== "undefined") {
            try {
                const cp = require("child_process");
                const isWin = process.platform === "win32";
                const cmd = isWin ? "tasklist" : "ps aux";
                const output = cp.execSync(cmd, { stdio: ["ignore", "pipe", "ignore"], encoding: "utf-8" }).toLowerCase();
                for (const proc of BLACKLISTED_JS_PROCESSES) {
                    if (output.includes(proc)) {
                        this.report_tamper_and_terminate(`Cracking Tool Detected: ${proc}`, `Process ${proc} actively running`);
                        break;
                    }
                }
            } catch (e) {}
        }
    }

    /**
     * Generate cross-platform Hardware ID (HWID)
     */
    async get_hwid() {
        try {
            if (typeof window !== "undefined" && window.localStorage) {
                let cachedHwid = localStorage.getItem("legitauth_hwid");
                if (cachedHwid) return cachedHwid;

                // Browser Fingerprinting string
                const fpData = [
                    navigator.userAgent,
                    navigator.language,
                    screen.width + "x" + screen.height + "x" + screen.colorDepth,
                    new Date().getTimezoneOffset(),
                    navigator.hardwareConcurrency || 4
                ].join("|");

                // Generate SHA-256 hash using SubtleCrypto API
                const encoder = new TextEncoder();
                const data = encoder.encode(fpData);
                const hashBuffer = await crypto.subtle.digest("SHA-256", data);
                const hashArray = Array.from(new Uint8Array(hashBuffer));
                const hwid = hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
                
                localStorage.setItem("legitauth_hwid", hwid);
                return hwid;
            } else if (typeof process !== "undefined") {
                const cryptoNode = require("crypto");
                const os = require("os");
                let rawId = "";

                if (process.platform === "win32") {
                    try {
                        const { execSync } = require("child_process");
                        const out = execSync('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid', { encoding: "utf8" });
                        const match = out.match(/MachineGuid\s+REG_SZ\s+(\S+)/i);
                        if (match && match[1]) {
                            rawId = match[1].trim();
                        }
                    } catch (e) {}
                }

                if (!rawId) {
                    rawId = os.hostname().trim() + "_LEGIT_HWID_" + (os.cpus() ? os.cpus().length : 4);
                }

                return cryptoNode.createHash("sha256").update(rawId.trim()).digest("hex");
            }
        } catch (e) {
            return "LEGIT_DEFAULT_HWID_FALLBACK";
        }
        return "default-browser-hwid";
    }

    /**
     * User Login with Username and Password
     */
    async login(username, password) {
        const hwid = await this.get_hwid();
        const payload = {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            username: username,
            password: password,
            hwid: hwid
        };
        return await this._send_auth_request("/login", payload, "Login successful!");
    }

    /**
     * License Key Verification Login
     */
    async license(key) {
        const hwid = await this.get_hwid();
        const payload = {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            license_key: key,
            hwid: hwid
        };
        return await this._send_auth_request("/login", payload, "License verified successfully!");
    }

    /**
     * Register a new user account with License Key
     */
    async register(username, password, key) {
        const hwid = await this.get_hwid();
        const payload = {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            username: username,
            password: password,
            license_key: key,
            hwid: hwid
        };
        return await this._send_auth_request("/register", payload, "Account registered successfully!");
    }

    /**
     * Verify active session integrity
     */
    async check_session() {
        const hwid = await this.get_hwid();
        const payload = {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            username: this.user_data.username,
            hwid: hwid
        };
        return await this._send_auth_request("/session-check", payload, "Session is active.");
    }

    /**
     * Send log event to Creator Dashboard
     */
    async log(message) {
        try {
            const payload = {
                owner_id: this.ownerid,
                secret: this.secret,
                app_name: this.name,
                username: this.user_data.username,
                message: message
            };
            await this._http_post("/log", payload);
        } catch (e) {}
    }

    async _http_post(endpoint, payload) {
        const url = `${this.api_url}${endpoint}`;
        if (typeof fetch !== "undefined") {
            const res = await fetch(url, {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify(payload)
            });
            const data = await res.json().catch(() => ({}));
            return { status: res.status, data };
        } else if (typeof require !== "undefined") {
            const https = require("https");
            const http = require("http");
            const parsedUrl = new URL(url);
            const client = parsedUrl.protocol === "https:" ? https : http;
            
            return new Promise((resolve) => {
                const bodyStr = JSON.stringify(payload);
                const req = client.request(parsedUrl, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "Content-Length": Buffer.byteLength(bodyStr)
                    },
                    timeout: 10000
                }, (res) => {
                    let buf = "";
                    res.on("data", chunk => buf += chunk);
                    res.on("end", () => {
                        try {
                            resolve({ status: res.statusCode, data: JSON.parse(buf) });
                        } catch (e) {
                            resolve({ status: res.statusCode, data: { detail: buf } });
                        }
                    });
                });
                req.on("error", (e) => resolve({ status: 0, data: { detail: e.message } }));
                req.write(bodyStr);
                req.end();
            });
        }
        return { status: 0, data: { detail: "No HTTP client found." } };
    }

    async _send_auth_request(endpoint, payload, defaultMsg) {
        try {
            const { status, data } = await this._http_post(endpoint, payload);

            if (status === 200 && data && data.success) {
                this.user_data.username = data.user ? data.user.username : (payload.username || "");
                this.user_data.expires_at = data.user ? data.user.expires_at : "Lifetime";
                this.user_data.hwid = data.user ? data.user.hwid : (payload.hwid || "");
                this.dev_message = data.dev_message || "";
                this.server_version = data.version || "";
                this.response.success = true;
                this.response.message = data.message || defaultMsg;
                return true;
            } else {
                this.response.success = false;
                const msg = data ? (data.message || data.detail || data.error) : "Authentication failed.";
                this.response.message = msg || "Authentication failed.";

                // Auto-popup alert/dialog when app is in Maintenance Mode
                const lowerMsg = (this.response.message || "").toLowerCase();
                if (res.status === 503 || lowerMsg.includes("maintenance") || lowerMsg.includes("paused")) {
                    try {
                        if (typeof window !== "undefined" && typeof window.alert === "function") {
                            window.alert(`[${this.name} - Maintenance Notice]\n\n${this.response.message}`);
                        } else if (typeof process !== "undefined" && process.platform === "win32") {
                            const cp = require("child_process");
                            const cleanText = this.response.message.replace(/["\\]/g, "");
                            cp.exec(`powershell -Command "[System.Windows.Forms.MessageBox]::Show('${cleanText}', '${this.name} - Maintenance Notice', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)"`, () => {});
                        }
                    } catch (e) {}
                }

                return false;
            }
        } catch (e) {
            this.response.success = false;
            this.response.message = `Network Connection Error: ${e.message}`;
            return false;
        }
    }
}

// Backward compatibility alias
const AXCAuthApp = LegitAuthApp;

// Export for Node.js and Browser global object
if (typeof module !== "undefined" && module.exports) {
    module.exports = { LegitAuthApp, AXCAuthApp, UserData, Response };
} else if (typeof window !== "undefined") {
    window.LegitAuthApp = LegitAuthApp;
    window.AXCAuthApp = AXCAuthApp;
}
