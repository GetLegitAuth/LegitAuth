/**
 * LegitAuth Official JavaScript / TypeScript SDK (Ed25519 Cryptographic Edition)
 * Zero npm Dependencies • Node.js 16+ (node:crypto native Ed25519) & Modern Browsers (WebCrypto Ed25519)
 * Features: Ed25519 Request/Response Signing, Anti-Replay Nonces, Rolling Leases,
 *           Signed Offline Permits, Remote Variables, Auto-Heartbeat, and Anti-Tamper.
 */

const PINNED_KEY_ID = "__LEGITAUTH_ED25519_KEY_ID__";
const PINNED_PUBLIC_PEM = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
const BLACKLISTED_JS_PROCESSES = [
    "x64dbg", "x32dbg", "cheatengine", "httpdebugger", "dnspy",
    "processhacker", "ida", "wireshark", "fiddler", "ollydbg", "pestudio", "de4dot", "ilspy", "megadumper"
];

class Response {
    constructor(success = false, message = "", code = "") {
        this.success = success;
        this.message = message;
        this.code = code;
    }
}

class UserData {
    constructor(username = "", expires_at = "", hwid = "", rank = "Member", ip = "") {
        this.username = username;
        this.expires_at = expires_at;
        this.hwid = hwid;
        this.rank = rank;
        this.ip = ip;
        this.license_key = "";
        this.identity_id = "";
        this.plan = rank;
    }
}

function _deepEqual(a, b) {
    if (a === b) return true;
    if (a === null || b === null || typeof a !== typeof b) return false;
    if (Array.isArray(a)) {
        if (!Array.isArray(b) || a.length !== b.length) return false;
        for (let i = 0; i < a.length; i++) if (!_deepEqual(a[i], b[i])) return false;
        return true;
    }
    if (typeof a === "object") {
        if (Array.isArray(b)) return false;
        const ka = Object.keys(a), kb = Object.keys(b);
        if (ka.length !== kb.length) return false;
        for (const k of ka) {
            if (!Object.prototype.hasOwnProperty.call(b, k) || !_deepEqual(a[k], b[k])) return false;
        }
        return true;
    }
    return false;
}

class LegitAuthApp {
    constructor(name, ownerid, secret, version = "1.0.0", api_url = "https://legitauth.site", autoProtect = true, options = {}) {
        this.name = name || "";
        this.ownerid = ownerid || "";
        this.secret = secret || "";
        this.version = version || "1.0.0";

        let clean = (api_url || "https://legitauth.site").trim().replace(/\/+$/, "");
        if (clean.endsWith("/api/client/v3")) clean = clean.slice(0, -14);
        else if (clean.endsWith("/api/client")) clean = clean.slice(0, -11);

        this.base_url = clean;
        this.api_url = clean;
        this.api_prefix = "/api/client/v3";
        this.autoProtect = autoProtect;
        this.autoHeartbeat = options.autoHeartbeat !== false;
        this.user_data = new UserData();
        this.dev_message = "";
        this.server_version = "";
        this.response = new Response(true, "Initialized Successfully", "OK");

        this._isNode = (typeof process !== "undefined" && !!(process.versions && process.versions.node));
        this._responseKeys = Object.assign({}, options.responseKeys || {});
        if (options.publicKeyPem) {
            this._customKeyPem = options.publicKeyPem;
        } else if (!PINNED_PUBLIC_PEM.startsWith("__LEGITAUTH") && PINNED_PUBLIC_PEM.trim()) {
            this._customKeyPem = PINNED_PUBLIC_PEM.replace(/\\n/g, "\n");
        }

        this._token = null;
        this._sessionId = null;
        this._identityId = null;
        this._appId = null;
        this._slot = null;
        this._credential = null;
        this._identitySnapshot = null;
        this._offlineRecord = null;
        this._offlineSession = false;
        this._deadlineMs = 0;
        this._serverEpochMs = 0;
        this._anchorPerfMs = 0;
        this._anchorWallMs = 0;
        this._heartbeatSec = 60;
        this._jitterSec = 5;
        this._hbTimer = null;
        this._readyPromise = null;

        if (autoProtect) this.scan_anti_tamper();
    }

    _wallMs() { return Date.now(); }

    _anchorClock(serverMs) {
        this._serverEpochMs = serverMs;
        this._anchorPerfMs = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        this._anchorWallMs = this._wallMs();
    }

    _trustedNowMs() {
        if (!this._serverEpochMs) return this._wallMs();
        const cur = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        return Math.floor(this._serverEpochMs + (cur - this._anchorPerfMs));
    }

    get has_access() {
        return !!((this._token && this._deadlineMs > this._trustedNowMs()) || this._offlineSession);
    }

    async _sha256Hex(input) {
        if (this._isNode) {
            const crypto = require("crypto");
            return crypto.createHash("sha256").update(input).digest("hex");
        }
        const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
        const hash = await crypto.subtle.digest("SHA-256", bytes);
        return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
    }

    _randomHex(bytesLen) {
        if (this._isNode) return require("crypto").randomBytes(bytesLen).toString("hex");
        const buf = new Uint8Array(bytesLen);
        crypto.getRandomValues(buf);
        return Array.from(buf).map(b => b.toString(16).padStart(2, "0")).join("");
    }

    async _keyIdFromPem(pem) {
        const b64 = (pem || "").replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
        if (this._isNode) {
            const der = Buffer.from(b64, "base64");
            return require("crypto").createHash("sha256").update(der).digest("hex");
        }
        const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
        return await this._sha256Hex(raw);
    }

    async _ensureCryptoReady() {
        if (this._readyPromise) return this._readyPromise;
        this._readyPromise = (async () => {
            if (this._customKeyPem) {
                const kid = await this._keyIdFromPem(this._customKeyPem);
                this._responseKeys[kid] = this._customKeyPem;
            }
            const hwid = await this.get_hwid();
            this._storageKey = "legitauth.v3." + await this._sha256Hex(`${this.base_url}\n${this.ownerid}\n${this.name}\n${hwid}`);
            const identKey = "legitauth.v3.identity." + await this._sha256Hex(`${this.base_url}\n${hwid}`);

            if (this._isNode) {
                const crypto = require("crypto");
                const fs = require("fs");
                const path = require("path");
                const os = require("os");
                const dir = path.join(process.env.LOCALAPPDATA || os.homedir(), ".legitauth", "v3");
                fs.mkdirSync(dir, { recursive: true });
                this._stateDir = dir;
                const idFile = path.join(dir, (await this._sha256Hex(identKey)) + ".json");
                let pkcs8Pem, spkiPem;
                if (fs.existsSync(idFile)) {
                    const saved = JSON.parse(fs.readFileSync(idFile, "utf8"));
                    pkcs8Pem = saved.priv;
                    spkiPem = saved.pub;
                } else {
                    const pair = crypto.generateKeyPairSync("ed25519", {
                        publicKeyEncoding: { type: "spki", format: "pem" },
                        privateKeyEncoding: { type: "pkcs8", format: "pem" }
                    });
                    pkcs8Pem = pair.privateKey;
                    spkiPem = pair.publicKey;
                    fs.writeFileSync(idFile, JSON.stringify({ priv: pkcs8Pem, pub: spkiPem }), { mode: 0o600 });
                }
                this._nodePrivKey = crypto.createPrivateKey(pkcs8Pem);
                this._publicPem = spkiPem;
            } else {
                const saved = typeof localStorage !== "undefined" ? localStorage.getItem(identKey) : null;
                if (saved) {
                    const obj = JSON.parse(saved);
                    const pkcs8 = Uint8Array.from(atob(obj.priv), c => c.charCodeAt(0));
                    this._webPrivKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
                    this._publicPem = obj.pub;
                } else {
                    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
                    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
                    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
                    const privB64 = btoa(String.fromCharCode(...pkcs8));
                    const pubB64 = btoa(String.fromCharCode(...spki));
                    this._publicPem = `-----BEGIN PUBLIC KEY-----\n${pubB64}\n-----END PUBLIC KEY-----\n`;
                    this._webPrivKey = kp.privateKey;
                    if (typeof localStorage !== "undefined") {
                        localStorage.setItem(identKey, JSON.stringify({ priv: privB64, pub: this._publicPem }));
                    }
                }
            }
            this._installationHash = await this._keyIdFromPem(this._publicPem);
        })();
        return this._readyPromise;
    }

    async _signMessage(str) {
        await this._ensureCryptoReady();
        if (this._isNode) {
            const crypto = require("crypto");
            return crypto.sign(null, Buffer.from(str, "utf8"), this._nodePrivKey).toString("base64");
        }
        const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, this._webPrivKey, new TextEncoder().encode(str));
        return btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
    }

    async _verifySignature(pem, msgStr, sigB64) {
        try {
            if (this._isNode) {
                const crypto = require("crypto");
                return crypto.verify(null, Buffer.from(msgStr, "utf8"), crypto.createPublicKey(pem), Buffer.from(sigB64, "base64"));
            }
            const b64 = pem.replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
            const der = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
            const pub = await crypto.subtle.importKey("spki", der, { name: "Ed25519" }, false, ["verify"]);
            const sig = Uint8Array.from(atob(sigB64), c => c.charCodeAt(0));
            return await crypto.subtle.verify({ name: "Ed25519" }, pub, sig, new TextEncoder().encode(msgStr));
        } catch (e) {
            return false;
        }
    }

    _storeSave(key, val) {
        if (this._isNode) {
            const fs = require("fs");
            const path = require("path");
            const crypto = require("crypto");
            const name = crypto.createHash("sha256").update(key).digest("hex") + ".json";
            fs.writeFileSync(path.join(this._stateDir, name), val, { mode: 0o600 });
        } else if (typeof localStorage !== "undefined") {
            localStorage.setItem(key, val);
        }
    }

    _storeLoad(key) {
        if (this._isNode) {
            const fs = require("fs");
            const path = require("path");
            const crypto = require("crypto");
            const f = path.join(this._stateDir, crypto.createHash("sha256").update(key).digest("hex") + ".json");
            return fs.existsSync(f) ? fs.readFileSync(f, "utf8") : null;
        }
        return typeof localStorage !== "undefined" ? localStorage.getItem(key) : null;
    }

    _storeDelete(key) {
        if (this._isNode) {
            const fs = require("fs");
            const path = require("path");
            const crypto = require("crypto");
            const f = path.join(this._stateDir, crypto.createHash("sha256").update(key).digest("hex") + ".json");
            if (fs.existsSync(f)) fs.unlinkSync(f);
        } else if (typeof localStorage !== "undefined") {
            localStorage.removeItem(key);
        }
    }

    async _rawRequest(method, path, bodyStr = null, headers = {}) {
        const url = `${this.base_url}${path}`;
        const hdrs = Object.assign({ "User-Agent": "LegitAuth-JS/3.0" }, headers);
        if (typeof fetch !== "undefined") {
            try {
                const res = await fetch(url, { method, headers: hdrs, body: method === "GET" ? undefined : bodyStr });
                return { status: res.status, text: await res.text() };
            } catch (e) {
                return { status: 0, text: e.message };
            }
        }
        const https = require("https");
        const http = require("http");
        const parsed = new URL(url);
        const mod = parsed.protocol === "https:" ? https : http;
        return new Promise((resolve) => {
            if (bodyStr !== null) hdrs["Content-Length"] = Buffer.byteLength(bodyStr);
            const req = mod.request(parsed, { method, headers: hdrs, timeout: 15000 }, (res) => {
                let buf = "";
                res.on("data", c => buf += c);
                res.on("end", () => resolve({ status: res.statusCode, text: buf }));
            });
            req.on("error", (e) => resolve({ status: 0, text: e.message }));
            if (bodyStr !== null) req.write(bodyStr);
            req.end();
        });
    }

    async _ensureServerKey() {
        await this._ensureCryptoReady();
        if (Object.keys(this._responseKeys).length > 0) return true;
        const { status, text } = await this._rawRequest("GET", `${this.api_prefix}/public-key`);
        if (status !== 200) {
            this.response = new Response(false, "Unable to fetch Ed25519 public key.", "NETWORK_ERROR");
            return false;
        }
        try {
            const doc = JSON.parse(text);
            if (!doc.publicKeyPem || (await this._keyIdFromPem(doc.publicKeyPem)) !== doc.keyId) throw new Error("key mismatch");
            this._responseKeys[doc.keyId] = doc.publicKeyPem;
            return true;
        } catch (e) {
            this.response = new Response(false, "Invalid server public-key payload.", "RESPONSE_INVALID");
            return false;
        }
    }

    async _sendSigned(path, bodyObj, authenticated = false) {
        if (!(await this._ensureServerKey())) return { ok: false, data: null, code: this.response.code };
        const bodyJson = JSON.stringify(bodyObj || {});
        const bodySha = await this._sha256Hex(bodyJson);
        const nonce = this._randomHex(24);
        const ts = String(this._trustedNowMs());
        const headers = { "Content-Type": "application/json", "X-LegitAuth-Nonce": nonce };

        if (authenticated) {
            if (!this._token) {
                this.response = new Response(false, "Sign in before calling this method.", "NOT_SIGNED_IN");
                return { ok: false, data: null, code: "NOT_SIGNED_IN" };
            }
            const tokenHash = await this._sha256Hex(this._token);
            const proof = JSON.stringify({
                type: "legitauth.request.v3",
                method: "POST",
                path,
                bodySha256: bodySha,
                nonce,
                timestamp: ts,
                tokenHash
            });
            headers["Authorization"] = `Bearer ${this._token}`;
            headers["X-LegitAuth-Timestamp"] = ts;
            headers["X-LegitAuth-Signature"] = await this._signMessage(proof);
        }

        const { status, text } = await this._rawRequest("POST", path, bodyJson, headers);
        if (status === 0) {
            this.response = new Response(false, `Network Connection Error: ${text}`, "NETWORK_ERROR");
            return { ok: false, data: null, code: "NETWORK_ERROR" };
        }

        let claims;
        try {
            const outer = JSON.parse(text);
            const ver = outer.verification || {};
            const pem = this._responseKeys[ver.keyId];
            if (!pem || (await this._keyIdFromPem(pem)) !== ver.keyId || !(await this._verifySignature(pem, ver.signedPayload, ver.signature))) {
                throw new Error("Ed25519 signature invalid");
            }
            claims = JSON.parse(ver.signedPayload);
            const outerCopy = Object.assign({}, outer);
            delete outerCopy.verification;
            if (
                claims.type !== "legitauth.response.v3" ||
                claims.keyId !== ver.keyId ||
                Number(claims.httpStatus) !== Number(status) ||
                !claims.request ||
                claims.request.method !== "POST" ||
                claims.request.path !== path ||
                claims.request.nonce !== nonce ||
                claims.request.bodySha256 !== bodySha ||
                !_deepEqual(claims.response, outerCopy)
            ) {
                throw new Error("Signed claim mismatch");
            }
        } catch (e) {
            this.response = new Response(false, `Server response signature verification failed (${e.message}).`, "RESPONSE_INVALID");
            return { ok: false, data: null, code: "RESPONSE_INVALID" };
        }

        this._anchorClock(Date.parse(claims.serverTime));
        const verified = claims.response;
        const msg = verified.message || "";
        const code = verified.code || "";

        if (!verified.success || status >= 400) {
            this.response = new Response(false, msg || "Authentication failed.", code);
            if (status === 503 || msg.toLowerCase().includes("maintenance") || msg.toLowerCase().includes("paused")) {
                try {
                    if (typeof window !== "undefined" && typeof window.alert === "function") {
                        window.alert(`[${this.name} - Maintenance Notice]\n\n${msg}`);
                    }
                } catch (e) {}
            }
            return { ok: false, data: verified.data || null, code };
        }

        this.response = new Response(true, msg || "OK", code);
        return { ok: true, data: verified.data || {}, code };
    }

    async init() {
        const res = await this._sendSigned(`${this.api_prefix}/initialize`, {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            version: this.version
        }, false);
        if (res.ok && res.data) {
            this._appId = res.data.appId || "";
            this.dev_message = res.data.devMessage || "";
            this.server_version = res.data.version || "";
        }
        return res.ok;
    }

    _updateUserData(data) {
        const ident = (data && data.identity) || {};
        const type = ident.type || "";
        const uname = type === "user" ? (ident.name || "") : "";
        const lkey = ident.licenseKey || (type === "license" ? (ident.name || "") : "");
        this.user_data.identity_id = (data && data.identityId) || "";
        this.user_data.username = uname || lkey;
        this.user_data.license_key = lkey;
        this.user_data.hwid = ident.hwid || "";
        this.user_data.ip = ident.ipAddress || "";
        this.user_data.plan = ident.plan || "Member";
        this.user_data.rank = this.user_data.plan;
        this.user_data.expires_at = ident.expiry || "Lifetime";
    }

    async _hashSecret(secretStr, saltB64, iterations = 120000) {
        const rounds = Number(iterations) || 120000;
        if (this._isNode) {
            const crypto = require("crypto");
            return crypto.pbkdf2Sync(secretStr || "", Buffer.from(saltB64, "base64"), rounds, 32, "sha256").toString("base64");
        }
        const keyMat = await crypto.subtle.importKey("raw", new TextEncoder().encode(secretStr || ""), "PBKDF2", false, ["deriveBits"]);
        const salt = Uint8Array.from(atob(saltB64), c => c.charCodeAt(0));
        const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: rounds }, keyMat, 256);
        return btoa(String.fromCharCode(...new Uint8Array(bits)));
    }

    async _slotOf(kind, val) {
        const norm = kind === "user" ? (val || "").trim().toLowerCase() : (val || "").trim();
        return await this._sha256Hex(`${kind}\n${norm}`);
    }

    async _authCore(kind, username = "", password = "", licenseKey = "") {
        await this._ensureCryptoReady();
        if (this._token || this._offlineSession) await this.logout(false);
        const hwid = await this.get_hwid();
        const ch = await this._sendSigned(`${this.api_prefix}/challenge`, {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            installationPublicKey: this._publicPem
        }, false);

        if (!ch.ok) {
            if (ch.code === "NETWORK_ERROR" && kind !== "register") {
                return await this._tryOfflineLogin(kind, username, password, licenseKey);
            }
            return false;
        }

        const opObj = {
            type: kind === "license" ? "license" : "user",
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            version: this.version,
            hwid,
            pc_name: this._isNode ? require("os").hostname() : "Browser",
            username: username || "",
            password: password || "",
            license_key: licenseKey || ""
        };
        const opRaw = JSON.stringify(opObj);
        const proof = JSON.stringify({ challenge: ch.data.payload, operation: opRaw });
        const sig = await this._signMessage(proof);
        const route = kind === "register" ? `${this.api_prefix}/register` : `${this.api_prefix}/login`;
        const res = await this._sendSigned(route, {
            challengeId: ch.data.challengeId,
            operationPayload: opRaw,
            signature: sig
        }, false);
        if (!res.ok) return false;

        const d = res.data;
        this._token = d.token;
        this._sessionId = d.sessionId;
        this._identityId = d.identityId;
        this._appId = d.application;
        this.dev_message = d.devMessage || "";
        this.server_version = d.appVersion || "";
        this._deadlineMs = Date.parse(d.accessDeadline);
        this._heartbeatSec = Math.max(5, Math.min(3600, Number(d.heartbeatSeconds || 60)));
        this._jitterSec = Math.max(0, Math.min(15, Number(d.jitterSeconds || 5)));
        this._updateUserData(d);
        this._identitySnapshot = { identityId: this._identityId, identity: d.identity };

        const credKind = kind === "license" ? "license" : "user";
        const saltBytes = this._isNode ? require("crypto").randomBytes(16) : crypto.getRandomValues(new Uint8Array(16));
        const saltB64 = this._isNode ? saltBytes.toString("base64") : btoa(String.fromCharCode(...saltBytes));
        this._slot = await this._slotOf(credKind, credKind === "user" ? username : licenseKey);
        this._credential = {
            kind: credKind,
            salt: saltB64,
            iterations: 120000,
            verifier: await this._hashSecret(credKind === "user" ? password : licenseKey, saltB64, 120000)
        };
        this._offlineSession = false;
        if (this.autoHeartbeat) this._startHeartbeat();
        return true;
    }

    async login(username, password) { return await this._authCore("user", username, password, ""); }
    async license(key) { return await this._authCore("license", "", "", key); }
    async register(username, password, key) { return await this._authCore("register", username, password, key); }

    async check_session() {
        const res = await this._sendSigned(`${this.api_prefix}/session/check`, {}, true);
        if (res.ok && res.data) {
            this._deadlineMs = Date.parse(res.data.accessDeadline);
            this._updateUserData(res.data);
        }
        return res.ok;
    }

    async get_var(name) {
        const res = await this._sendSigned(`${this.api_prefix}/data/get`, { name: name || "" }, true);
        return res.ok && res.data ? res.data.value : null;
    }

    async log(message) {
        const res = await this._sendSigned(`${this.api_prefix}/logs/add`, { message: message || "" }, true);
        return res.ok;
    }

    async get_metadata(key = null) {
        const body = key ? { key } : {};
        const res = await this._sendSigned(`${this.api_prefix}/metadata/get`, body, true);
        if (!res.ok || !res.data) return null;
        return key ? (res.data.value ?? null) : (res.data.items || {});
    }

    async get_flag(key, defaultValue = false) {
        const res = await this._sendSigned(`${this.api_prefix}/flags/check`, { key: key || "" }, true);
        if (res.ok && res.data) return Boolean(res.data.enabled);
        return Boolean(defaultValue);
    }

    async check_flag(key, defaultValue = false) {
        return await this.get_flag(key, defaultValue);
    }

    async get_script(name) {
        const res = await this._sendSigned(`${this.api_prefix}/scripts/get`, { name: name || "" }, true);
        if (!res.ok || !res.data) return null;
        try {
            const signedPayload = res.data.signedPayload || "";
            const signature = res.data.signature || "";
            const claims = JSON.parse(signedPayload);
            const pem = this._responseKeys[claims.keyId];
            if (!pem || (await this._keyIdFromPem(pem)) !== claims.keyId || !(await this._verifySignature(pem, signedPayload, signature))) {
                this.response = new Response(false, "Signed script verification failed.", "SCRIPT_INVALID");
                return null;
            }
            const content = res.data.content || "";
            const contentSha = await this._sha256Hex(content);
            if (
                claims.type !== "legitauth.script.v1" ||
                claims.name !== (name || "") ||
                claims.sha256 !== contentSha ||
                (this._appId && claims.appId !== this._appId)
            ) {
                this.response = new Response(false, "Signed script claim mismatch.", "SCRIPT_INVALID");
                return null;
            }
            return {
                name: claims.name || name,
                runtime: claims.runtime || res.data.runtime || "text",
                content,
                sha256: contentSha,
                issuedAt: claims.issuedAt || 0
            };
        } catch (e) {
            this.response = new Response(false, `Signed script decode error: ${e.message}`, "SCRIPT_INVALID");
            return null;
        }
    }

    async change_password(currentPassword, newPassword) {
        const res = await this._sendSigned(`${this.api_prefix}/account/password`, {
            currentPassword: currentPassword || "",
            newPassword: newPassword || ""
        }, true);
        if (res.ok && this._credential && this._credential.kind === "user") {
            const saltBytes = this._isNode ? require("crypto").randomBytes(16) : crypto.getRandomValues(new Uint8Array(16));
            const saltB64 = this._isNode ? saltBytes.toString("base64") : btoa(String.fromCharCode(...saltBytes));
            const iters = Number(this._credential.iterations || 120000);
            this._credential.salt = saltB64;
            this._credential.verifier = await this._hashSecret(newPassword || "", saltB64, iters);
        }
        return res.ok;
    }

    async check_update() {
        const res = await this._sendSigned(`${this.api_prefix}/update/check`, {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            version: this.version
        }, false);
        return res.ok && res.data ? res.data : null;
    }

    async device_start() {
        await this._ensureCryptoReady();
        const hwid = await this.get_hwid();
        const res = await this._sendSigned(`${this.api_prefix}/device/start`, {
            owner_id: this.ownerid,
            secret: this.secret,
            app_name: this.name,
            hwid,
            installationPublicKey: this._publicPem
        }, false);
        return res.ok && res.data ? res.data : null;
    }

    async device_poll(deviceCode) {
        await this._ensureCryptoReady();
        const proof = JSON.stringify({ action: "devicePoll", deviceCode: deviceCode || "" });
        const sig = await this._signMessage(proof);
        const res = await this._sendSigned(`${this.api_prefix}/device/poll`, {
            deviceCode: deviceCode || "",
            signature: sig
        }, false);
        if (res.ok && res.data && res.data.status === "approved" && res.data.token) {
            const d = res.data;
            this._token = d.token;
            this._sessionId = d.sessionId;
            this._identityId = d.identityId;
            this._appId = d.application;
            this.dev_message = d.devMessage || "";
            this.server_version = d.appVersion || "";
            this._deadlineMs = Date.parse(d.accessDeadline);
            this._heartbeatSec = Math.max(5, Math.min(3600, Number(d.heartbeatSeconds || 60)));
            this._jitterSec = Math.max(0, Math.min(15, Number(d.jitterSeconds || 5)));
            this._updateUserData(d);
            this._identitySnapshot = { identityId: this._identityId, identity: d.identity };
            this._offlineSession = false;
            if (this.autoHeartbeat) this._startHeartbeat();
            return true;
        }
        return false;
    }

    _dpapiWinProtect(plainStr, protect = true) {
        if (!this._isNode || process.platform !== "win32") return null;
        try {
            const cp = require("child_process");
            const b64In = protect ? Buffer.from(plainStr, "utf8").toString("base64") : plainStr;
            const ps = protect
                ? "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); $p=[Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'); [Convert]::ToBase64String($p)"
                : "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); $u=[Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'); [Text.Encoding]::UTF8.GetString($u)";
            const out = cp.execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], {
                env: Object.assign({}, process.env, { LA_IN: b64In }),
                encoding: "utf8",
                timeout: 4000,
                windowsHide: true
            }).trim();
            return out || null;
        } catch (e) {
            return null;
        }
    }

    async save_credentials(username, password = "") {
        await this._ensureCryptoReady();
        try {
            const payload = JSON.stringify({ username: username || "", password: password || "" });
            const key = `${this._storageKey}.credentials`;
            if (this._isNode && process.platform === "win32") {
                const enc = this._dpapiWinProtect(payload, true);
                this._storeSave(key, enc ? ("DPAPI1:" + enc) : payload);
            } else {
                this._storeSave(key, payload);
            }
            return true;
        } catch (e) {
            return false;
        }
    }

    async load_credentials() {
        await this._ensureCryptoReady();
        try {
            const raw = this._storeLoad(`${this._storageKey}.credentials`);
            if (!raw) return null;
            let text = raw;
            if (raw.startsWith("DPAPI1:")) {
                text = this._dpapiWinProtect(raw.slice(7), false);
                if (!text) return null;
            }
            const doc = JSON.parse(text);
            return { username: doc.username || "", password: doc.password || "" };
        } catch (e) {
            return null;
        }
    }

    async save_offline() {
        if (!this._token || !this._credential) {
            this.response = new Response(false, "Sign in online before saving offline access.", "NOT_SIGNED_IN");
            return false;
        }
        const ch = await this._sendSigned(`${this.api_prefix}/offline/challenge`, {}, true);
        if (!ch.ok) return false;
        const opJson = JSON.stringify({ action: "offlinePermit", sessionId: this._sessionId });
        const proof = JSON.stringify({ challenge: ch.data.payload, operation: opJson });
        const sig = await this._signMessage(proof);
        const permitRes = await this._sendSigned(`${this.api_prefix}/offline/permit`, {
            challengeId: ch.data.challengeId,
            signature: sig
        }, true);
        if (!permitRes.ok) return false;

        const rec = {
            appId: this._appId,
            identityId: this._identityId,
            kind: this._credential.kind,
            salt: this._credential.salt,
            verifier: this._credential.verifier,
            iterations: Number(this._credential.iterations || 120000),
            permit: permitRes.data,
            trustedTime: this._trustedNowMs(),
            localTime: this._wallMs(),
            user: this._identitySnapshot
        };
        if (!(await this._validOfflineRecord(rec))) {
            this.response = new Response(false, "Offline permit failed verification.", "OFFLINE_INVALID");
            return false;
        }
        this._storeSave(`${this._storageKey}.offline.${this._slot}`, JSON.stringify(rec));
        return true;
    }

    async _tryOfflineLogin(kind, username, password, licenseKey) {
        const s = await this._slotOf(kind, kind === "user" ? username : licenseKey);
        const raw = this._storeLoad(`${this._storageKey}.offline.${s}`);
        if (!raw) return false;
        let rec;
        try { rec = JSON.parse(raw); } catch (e) { return false; }
        if (!(await this._validOfflineRecord(rec))) return false;
        const actual = await this._hashSecret(kind === "user" ? password : licenseKey, rec.salt, Number(rec.iterations || 60000));
        if (actual !== rec.verifier) {
            this.response = new Response(false, "Incorrect offline credentials.", "INVALID_CREDENTIALS");
            return false;
        }
        if (!this._serverEpochMs) this._anchorClock(Number(rec.trustedTime) + this._wallMs() - Number(rec.localTime));
        this._appId = rec.appId;
        this._identityId = rec.identityId;
        this._slot = s;
        this._offlineRecord = rec;
        this._offlineSession = true;
        this._identitySnapshot = rec.user;
        this._updateUserData(rec.user);
        this.response = new Response(true, "Signed in with verified offline permit.", "OFFLINE_ACCESS");
        return true;
    }

    async _validOfflineRecord(rec) {
        try {
            if (this._wallMs() < this._anchorWallMs || this._wallMs() < Number(rec.localTime || 0)) return false;
            const permit = rec.permit || {};
            const claims = JSON.parse(permit.signedPayload);
            const pem = this._responseKeys[claims.keyId];
            if (!pem || (await this._keyIdFromPem(pem)) !== claims.keyId || !(await this._verifySignature(pem, permit.signedPayload, permit.signature))) {
                return false;
            }
            const recNow = this._serverEpochMs ? this._trustedNowMs() : (Number(rec.trustedTime) + this._wallMs() - Number(rec.localTime));
            return (
                claims.type === "legitauth.offline.v1" &&
                claims.appId === rec.appId &&
                claims.subjectId === rec.identityId &&
                claims.installationKeyHash === this._installationHash &&
                recNow + 5000 >= claims.issuedAt &&
                recNow < claims.expiresAt &&
                (claims.expiresAt - claims.issuedAt) <= 2592000000 &&
                recNow + 1000 >= Number(rec.trustedTime)
            );
        } catch (e) {
            return false;
        }
    }

    async logout(clearOffline = true) {
        if (this._hbTimer) { clearTimeout(this._hbTimer); this._hbTimer = null; }
        if (this._token) {
            try { await this._sendSigned(`${this.api_prefix}/session/logout`, {}, true); } catch (e) {}
        }
        this._token = null;
        this._offlineRecord = null;
        this._offlineSession = false;
        this._deadlineMs = 0;
        this.user_data = new UserData();
        if (clearOffline && this._slot) {
            try { this._storeDelete(`${this._storageKey}.offline.${this._slot}`); } catch (e) {}
        }
        if (clearOffline) {
            this._slot = null;
            this._credential = null;
        }
    }

    _startHeartbeat() {
        if (this._hbTimer) clearTimeout(this._hbTimer);
        if (!this.autoHeartbeat || !this._token) return;
        const waitMs = Math.max(5000, (this._heartbeatSec + (Math.random() * 2 - 1) * this._jitterSec) * 1000);
        this._hbTimer = setTimeout(async () => {
            if (this._token) {
                await this.check_session();
                if (this._token) this._startHeartbeat();
            }
        }, waitMs);
        if (this._hbTimer && typeof this._hbTimer.unref === "function") this._hbTimer.unref();
    }

    scan_anti_tamper() {
        if (this._isNode) {
            try {
                const cp = require("child_process");
                const cmd = process.platform === "win32" ? "tasklist" : "ps aux";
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

    async report_tamper_and_terminate(threatName, details = "") {
        try {
            const hwid = await this.get_hwid();
            await this._rawRequest("POST", "/api/client/tamper-alert", JSON.stringify({
                owner_id: this.ownerid,
                secret: this.secret,
                app_name: this.name,
                threat_tool: threatName,
                file_type: this._isNode ? "Node.js Application" : "Web Application",
                hwid,
                username_or_key: this.user_data.username || "Pre-Auth Client",
                details: details || `Detected active cracking tool: ${threatName}`
            }), { "Content-Type": "application/json" });
        } catch (e) {}
        if (this._isNode && process.exit) process.exit(1);
    }

    async get_hwid() {
        if (this._cachedHwid) return this._cachedHwid;
        try {
            if (!this._isNode && typeof window !== "undefined" && window.localStorage) {
                const cached = localStorage.getItem("legitauth_hwid");
                if (cached) { this._cachedHwid = cached; return cached; }
                const fp = [navigator.userAgent, navigator.language, `${screen.width}x${screen.height}`, new Date().getTimezoneOffset()].join("|");
                const h = await this._sha256Hex(fp);
                localStorage.setItem("legitauth_hwid", h);
                this._cachedHwid = h;
                return h;
            }
            if (this._isNode) {
                const os = require("os");
                const cp = require("child_process");
                const parts = [];
                if (process.platform === "win32") {
                    try {
                        const out = cp.execSync('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid', { encoding: "utf8", timeout: 2000, windowsHide: true });
                        const m = out.match(/MachineGuid\s+REG_SZ\s+(\S+)/i);
                        if (m && m[1]) parts.push(m[1].trim());
                    } catch (e) {}
                    try {
                        const who = cp.execFileSync("whoami", ["/user"], { encoding: "utf8", timeout: 2000, windowsHide: true });
                        const sm = who.match(/(S-1-[\d-]+)/);
                        if (sm && sm[1]) parts.push(sm[1].trim());
                    } catch (e) {}
                    try {
                        const smbios = cp.execFileSync("powershell.exe", [
                            "-NoProfile", "-NonInteractive", "-Command",
                            "$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; \"$u|$b\""
                        ], { encoding: "utf8", timeout: 3000, windowsHide: true }).trim();
                        if (smbios && smbios !== "|") parts.push(smbios);
                    } catch (e) {}
                } else if (process.platform === "darwin") {
                    try {
                        const out = cp.execSync('ioreg -rd1 -c IOPlatformExpertDevice', { encoding: "utf8", timeout: 2000 });
                        const m = out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/);
                        if (m && m[1]) parts.push(m[1].trim());
                    } catch (e) {}
                } else {
                    const fs = require("fs");
                    for (const p of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
                        if (fs.existsSync(p)) { parts.push(fs.readFileSync(p, "utf8").trim()); break; }
                    }
                }
                const rawId = parts.length ? parts.join("|") : `${os.hostname().trim()}_LEGIT_HWID_${os.cpus() ? os.cpus().length : 4}`;
                this._cachedHwid = await this._sha256Hex(rawId);
                return this._cachedHwid;
            }
        } catch (e) {}
        return "LEGIT_DEFAULT_HWID_FALLBACK";
    }
}

const AXCAuthApp = LegitAuthApp;

if (typeof module !== "undefined" && module.exports) {
    module.exports = { LegitAuthApp, AXCAuthApp, UserData, Response };
} else if (typeof window !== "undefined") {
    window.LegitAuthApp = LegitAuthApp;
    window.AXCAuthApp = AXCAuthApp;
}
