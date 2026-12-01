# ============================================================================
# 🛡️ LegitAuth Official Python SDK (Ed25519 Cryptographic Edition)
# Pure-Python RFC 8032 Ed25519 Signing/Verification (Zero Pip Dependencies)
# Anti-Replay Nonces • Rolling Leases • DPAPI Offline Permits • Remote Variables
# Compatible with Python 3.7 to 3.14+ • Windows / Linux / macOS
# ============================================================================

import base64
import ctypes
import ctypes.wintypes as wintypes
import datetime
import hashlib
import hmac
import json
import os
import platform
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _cg_ed25519
    from cryptography.hazmat.primitives import serialization as _cg_ser
    HAS_CRYPTOGRAPHY = True
except Exception:
    HAS_CRYPTOGRAPHY = False

PINNED_KEY_ID = "__LEGITAUTH_ED25519_KEY_ID__"
PINNED_PUBLIC_PEM = "__LEGITAUTH_ED25519_PUBLIC_PEM__"
PINNED_PUBLIC_RAW_B64 = "__LEGITAUTH_ED25519_PUBLIC_RAW_B64__"

BLACKLISTED_PROCESSES = [
    "x64dbg.exe", "x32dbg.exe", "x96dbg.exe", "dbg.exe",
    "cheatengine-x86_64.exe", "cheatengine-i386.exe", "Cheat Engine.exe", "cheatengine.exe",
    "HTTPDebuggerUI.exe", "HTTPDebuggerSvc.exe", "HttpDebugger.exe", "HTTPDebuggerMemoryAnalyzer.exe",
    "dnSpy.exe", "dnSpy-x86.exe", "dnSpy.Console.exe",
    "ProcessHacker.exe", "processhacker.exe", "ProcessHacker2.exe",
    "ida.exe", "ida64.exe", "idaq.exe", "idaq64.exe",
    "Wireshark.exe", "wireshark.exe", "Fiddler.exe", "FiddlerEverywhere.exe",
    "OLLYDBG.EXE", "ollydbg.exe", "scylla_x64.exe", "scylla_x86.exe", "Scylla.exe",
    "pestudio.exe", "de4dot.exe", "ILSpy.exe", "MegaDumper.exe", "ExtremeDumper.exe",
    "Ghidra.exe", "ghidra.exe", "TitanEngine.dll", "TitanHide.sys", "HxD.exe", "ReClass.NET.exe"
]

# --- Pure-Python RFC 8032 Ed25519 Engine (Zero External Dependencies) ---
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _ed_inv(z):
    return pow(z % _ED_Q, _ED_Q - 2, _ED_Q)


_ED_D = (-121665 * _ed_inv(121666)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y):
    xx = (y * y - 1) * _ed_inv(_ED_D * y * y + 1) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = (4 * _ed_inv(5)) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_Q)


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_Q
    b = ((y1 + x1) * (y2 + x2)) % _ED_Q
    c = (2 * _ED_D * t1 * t2) % _ED_Q
    d = (2 * z1 * z2) % _ED_Q
    e = (b - a) % _ED_Q
    f = (d - c) % _ED_Q
    g = (d + c) % _ED_Q
    h = (b + a) % _ED_Q
    return ((e * f) % _ED_Q, (g * h) % _ED_Q, (f * g) % _ED_Q, (e * h) % _ED_Q)


def _ed_double(p):
    x1, y1, z1, _ = p
    a = (x1 * x1) % _ED_Q
    b = (y1 * y1) % _ED_Q
    c = (2 * z1 * z1) % _ED_Q
    h = (a + b) % _ED_Q
    e = (h - ((x1 + y1) * (x1 + y1))) % _ED_Q
    g = (a - b) % _ED_Q
    f = (c + g) % _ED_Q
    return ((e * f) % _ED_Q, (g * h) % _ED_Q, (f * g) % _ED_Q, (e * h) % _ED_Q)


def _ed_scalarmult(pt, e):
    res = (0, 1, 1, 0)
    cur = pt
    while e > 0:
        if e & 1:
            res = _ed_add(res, cur)
        cur = _ed_double(cur)
        e >>= 1
    return res


def _ed_encodepoint(pt):
    x, y, z, _ = pt
    zi = _ed_inv(z)
    xp = (x * zi) % _ED_Q
    yp = (y * zi) % _ED_Q
    out = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        out[31] |= 0x80
    return bytes(out)


def _ed_decodepoint(s):
    if len(s) != 32:
        raise ValueError("Invalid point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _ED_Q:
        raise ValueError("Invalid y coordinate")
    x = _ed_xrecover(y)
    if (x & 1) != ((s[31] >> 7) & 1):
        x = _ED_Q - x
    pt = (x, y, 1, (x * y) % _ED_Q)
    # Check point on curve: -x^2 + y^2 == 1 + d*x^2*y^2
    if ((-x * x + y * y) % _ED_Q) != ((1 + _ED_D * x * x * y * y) % _ED_Q):
        raise ValueError("Point not on curve")
    return pt


def _ed_public_from_seed(seed32):
    if HAS_CRYPTOGRAPHY:
        priv = _cg_ed25519.Ed25519PrivateKey.from_private_bytes(seed32)
        return priv.public_key().public_bytes(_cg_ser.Encoding.Raw, _cg_ser.PublicFormat.Raw)
    h = hashlib.sha512(seed32).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    scalar = int.from_bytes(a, "little")
    return _ed_encodepoint(_ed_scalarmult(_ED_B, scalar))


def _ed_pem_from_raw32(raw32):
    der = _SPKI_PREFIX + raw32
    b64 = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"


def _ed_der_from_pem(pem_str):
    body = (pem_str or "").replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replace("\r", "").replace("\n", "").strip()
    return base64.b64decode(body)


def _ed_key_id_from_pem(pem_str):
    return hashlib.sha256(_ed_der_from_pem(pem_str)).hexdigest()


def _ed_sign(seed32, message_bytes):
    if HAS_CRYPTOGRAPHY:
        priv = _cg_ed25519.Ed25519PrivateKey.from_private_bytes(seed32)
        return base64.b64encode(priv.sign(message_bytes)).decode("ascii")
    h = hashlib.sha512(seed32).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    prefix = h[32:]
    pub32 = _ed_encodepoint(_ed_scalarmult(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message_bytes).digest(), "little") % _ED_L
    r_enc = _ed_encodepoint(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub32 + message_bytes).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return base64.b64encode(r_enc + s.to_bytes(32, "little")).decode("ascii")


def _ed_verify_pem(pem_str, message_bytes, sig_b64):
    try:
        der = _ed_der_from_pem(pem_str)
        if len(der) != 44 or der[:12] != _SPKI_PREFIX:
            return False
        pub32 = der[12:]
        sig = base64.b64decode((sig_b64 or "").strip())
        if len(sig) != 64:
            return False
        if HAS_CRYPTOGRAPHY:
            pub = _cg_ed25519.Ed25519PublicKey.from_public_bytes(pub32)
            pub.verify(sig, message_bytes)
            return True
        r_bytes, s_bytes = sig[:32], sig[32:]
        s = int.from_bytes(s_bytes, "little")
        if s >= _ED_L:
            return False
        pt_a = _ed_decodepoint(pub32)
        pt_r = _ed_decodepoint(r_bytes)
        k = int.from_bytes(hashlib.sha512(r_bytes + pub32 + message_bytes).digest(), "little") % _ED_L
        lhs = _ed_scalarmult(_ED_B, s)
        rhs = _ed_add(pt_r, _ed_scalarmult(pt_a, k))
        return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _ED_Q == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _ED_Q == 0
    except Exception:
        return False


class _ProtectedStore:
    """Stores installation keys & offline permits using Windows DPAPI when available, or 0600 files."""

    def __init__(self, directory):
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, exist_ok=True)
        self._is_win = platform.system().lower() == "windows"

    def _path(self, key_name):
        return os.path.join(self.directory, hashlib.sha256(key_name.encode("utf-8")).hexdigest() + ".dat")

    def _dpapi_crypt(self, data_bytes, entropy_bytes, protect=True):
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = (ctypes.c_ubyte * len(data_bytes)).from_buffer_copy(data_bytes)
        ent_buf = (ctypes.c_ubyte * len(entropy_bytes)).from_buffer_copy(entropy_bytes)
        in_blob = DATA_BLOB(len(data_bytes), in_buf)
        ent_blob = DATA_BLOB(len(entropy_bytes), ent_buf)
        out_blob = DATA_BLOB()
        ok = (
            crypt32.CryptProtectData(ctypes.byref(in_blob), "LegitAuth", ctypes.byref(ent_blob), None, None, 0x01, ctypes.byref(out_blob))
            if protect
            else crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, ctypes.byref(ent_blob), None, None, 0x01, ctypes.byref(out_blob))
        )
        if not ok:
            raise OSError("Windows DPAPI error")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)

    def save(self, key_name, text_val):
        p = self._path(key_name)
        raw = text_val.encode("utf-8")
        if self._is_win:
            try:
                blob = b"DPAPI1:" + self._dpapi_crypt(raw, key_name.encode("utf-8"), protect=True)
            except Exception:
                blob = b"PLAIN1:" + raw
        else:
            blob = b"PLAIN1:" + raw
        tmp = f"{p}.{secrets.token_hex(6)}.tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, p)
        try:
            os.chmod(p, 0o600)
        except Exception:
            pass

    def load(self, key_name):
        p = self._path(key_name)
        if not os.path.exists(p):
            return None
        with open(p, "rb") as f:
            blob = f.read()
        if blob.startswith(b"DPAPI1:") and self._is_win:
            return self._dpapi_crypt(blob[7:], key_name.encode("utf-8"), protect=False).decode("utf-8")
        if blob.startswith(b"PLAIN1:"):
            return blob[7:].decode("utf-8")
        return blob.decode("utf-8")

    def delete(self, key_name):
        p = self._path(key_name)
        if os.path.exists(p):
            os.remove(p)


class Response:
    def __init__(self, success=False, message="", code=""):
        self.success = success
        self.message = message
        self.code = code

    def __repr__(self):
        return f"Response(success={self.success}, code='{self.code}', message='{self.message}')"


class UserData:
    def __init__(self, username="", expires_at="", hwid="", rank="Member", ip=""):
        self.username = username
        self.expires_at = expires_at
        self.hwid = hwid
        self.rank = rank
        self.ip = ip
        self.license_key = ""
        self.identity_id = ""
        self.plan = rank
        self.is_lifetime = True

    def __repr__(self):
        return f"UserData(username='{self.username}', expires_at='{self.expires_at}')"


class LegitAuthApp:
    """
    LegitAuth Official Python SDK (Ed25519 Cryptographic Edition)
    Zero Pip Dependencies • Pure-Python Ed25519 • Replay-Safe Nonces • DPAPI Offline Permits
    """

    def __init__(
        self,
        name,
        ownerid,
        secret,
        version="1.0.0",
        api_url="https://legitauth.site",
        auto_protect=True,
        file_type="Python Application",
        public_key_pem=None,
        response_keys=None,
        auto_heartbeat=True,
        storage_dir=None,
    ):
        self.name = name or ""
        self.ownerid = ownerid or ""
        self.secret = secret or ""
        self.version = version or "1.0.0"

        clean_url = (api_url or "https://legitauth.site").strip().rstrip("/")
        for suffix in ("/api/client/v3", "/api/client"):
            if clean_url.endswith(suffix):
                clean_url = clean_url[: -len(suffix)]
        self.base_url = clean_url
        self.api_url = clean_url
        self.api_prefix = "/api/client/v3"
        self.file_type = file_type
        self.auto_protect = auto_protect
        self.auto_heartbeat = auto_heartbeat
        self.user_data = UserData()
        self.dev_message = ""
        self.server_version = ""
        self.response = Response(True, "Initialized Successfully", "OK")

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._hb_thread = None

        self._response_keys = dict(response_keys or {})
        if public_key_pem:
            self._response_keys[_ed_key_id_from_pem(public_key_pem)] = public_key_pem
        elif not PINNED_PUBLIC_PEM.startswith("__LEGITAUTH") and PINNED_PUBLIC_PEM.strip():
            pem_norm = PINNED_PUBLIC_PEM.replace("\\n", "\n")
            self._response_keys[_ed_key_id_from_pem(pem_norm)] = pem_norm

        base_store = storage_dir or os.path.join(
            os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
            ".legitauth",
            "v3",
        )
        self._store = _ProtectedStore(base_store)
        hwid = self.get_hwid()
        self._storage_name = "legitauth.v3." + hashlib.sha256(f"{self.base_url}\n{self.ownerid}\n{self.name}\n{hwid}".encode()).hexdigest()
        ident_name = "legitauth.v3.identity." + hashlib.sha256(f"{self.base_url}\n{hwid}".encode()).hexdigest()

        saved_seed = self._store.load(ident_name)
        if saved_seed:
            self._seed = base64.b64decode(saved_seed)
        else:
            self._seed = secrets.token_bytes(32)
            self._store.save(ident_name, base64.b64encode(self._seed).decode("ascii"))
        self._public_raw32 = _ed_public_from_seed(self._seed)
        self._public_pem = _ed_pem_from_raw32(self._public_raw32)
        self._installation_hash = _ed_key_id_from_pem(self._public_pem)

        self._token = None
        self._session_id = None
        self._identity_id = None
        self._app_id = None
        self._slot = None
        self._credential = None
        self._identity_snapshot = None
        self._offline_record = None
        self._offline_session = False
        self._deadline_ms = 0
        self._server_epoch_ms = 0
        self._anchor_mono_ms = 0
        self._anchor_wall_ms = 0
        self._heartbeat_sec = 60
        self._jitter_sec = 5

        self.scan_anti_tamper()
        if auto_protect:
            self.start_anti_tamper_sentinel()

    @staticmethod
    def _wall_ms():
        return int(time.time() * 1000)

    def _anchor_clock(self, server_ms):
        self._server_epoch_ms = server_ms
        self._anchor_mono_ms = int(time.monotonic() * 1000)
        self._anchor_wall_ms = self._wall_ms()

    def _trusted_now_ms(self):
        if self._server_epoch_ms == 0:
            return self._wall_ms()
        return self._server_epoch_ms + (int(time.monotonic() * 1000) - self._anchor_mono_ms)

    @property
    def has_access(self):
        if self._token and self._deadline_ms > self._trusted_now_ms():
            return True
        return self._valid_offline(persist=True)

    @staticmethod
    def _win_smbios_parts():
        parts = []
        try:
            k32 = ctypes.windll.kernel32
            sig = 0x52534D42  # 'RSMB'
            size = k32.GetSystemFirmwareTable(sig, 0, None, 0)
            if not size or size < 8 or size > 65536:
                return parts
            buf = (ctypes.c_ubyte * size)()
            if k32.GetSystemFirmwareTable(sig, 0, buf, size) != size:
                return parts
            raw = bytes(buf)
            data = raw[8:]
            i = 0
            n = len(data)
            while i + 4 <= n:
                stype = data[i]
                slen = data[i + 1]
                if slen < 4 or i + slen > n:
                    break
                # Split trailing NUL-terminated string table
                j = i + slen
                while j + 1 < n and not (data[j] == 0 and data[j + 1] == 0):
                    j += 1
                str_bytes = data[i + slen:j]
                strings = [s.decode("ascii", errors="ignore").strip() for s in str_bytes.split(b"\x00") if s]
                if stype == 1 and slen >= 0x18:
                    u = data[i + 8:i + 24]
                    if any(u) and any(b != 0xFF for b in u):
                        parts.append("SMBIOS_UUID:" + u.hex())
                    if slen > 7 and data[i + 7] and data[i + 7] <= len(strings):
                        parts.append("SMBIOS_SER:" + strings[data[i + 7] - 1])
                elif stype == 2 and slen >= 8:
                    if data[i + 7] and data[i + 7] <= len(strings):
                        parts.append("MB_SER:" + strings[data[i + 7] - 1])
                    if data[i + 5] and data[i + 5] <= len(strings):
                        parts.append("MB_PROD:" + strings[data[i + 5] - 1])
                if stype == 127:
                    break
                i = j + 2
        except Exception:
            pass
        return parts

    def get_hwid(self):
        """Generates robust SHA-256 Hardware ID (Windows SID + SMBIOS UUID/Baseboard + MachineGuid)."""
        cached = getattr(self, "_cached_hwid", None)
        if cached:
            return cached
        try:
            raw_parts = []
            current_os = platform.system().lower()
            if "windows" in current_os:
                try:
                    import winreg
                    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                        try:
                            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | view) as key:
                                val, _ = winreg.QueryValueEx(key, "MachineGuid")
                                if val:
                                    raw_parts.append(str(val).strip())
                                    break
                        except Exception:
                            pass
                except Exception:
                    pass
                try:
                    out = subprocess.check_output(["whoami", "/user"], stderr=subprocess.DEVNULL, timeout=2).decode("utf-8", errors="ignore")
                    for line in out.splitlines():
                        if "S-1-" in line:
                            raw_parts.append(line.strip().split()[-1])
                            break
                except Exception:
                    pass
                raw_parts.extend(self._win_smbios_parts())
            elif "darwin" in current_os:
                try:
                    out = subprocess.check_output(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], timeout=2).decode("utf-8")
                    for line in out.splitlines():
                        if "IOPlatformUUID" in line:
                            raw_parts.append(line.split("=")[-1].replace('"', "").strip())
                            break
                except Exception:
                    pass
            elif "linux" in current_os:
                for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                    if os.path.exists(p):
                        with open(p, "r", encoding="utf-8") as f:
                            raw_parts.append(f.read().strip())
                            break
            if not raw_parts:
                raw_parts.append(f"{platform.node().strip()}_LEGIT_HWID_{os.cpu_count() or 1}")
            self._cached_hwid = hashlib.sha256("|".join(raw_parts).encode("utf-8")).hexdigest()
            return self._cached_hwid
        except Exception:
            return hashlib.sha256(b"FALLBACK_PYTHON_HWID").hexdigest()

    def _raw_http(self, method, path, body_bytes=None, headers=None, timeout=15):
        url = f"{self.base_url}{path}"
        hdrs = dict(headers or {})
        hdrs.setdefault("User-Agent", "LegitAuth-Python/3.0")
        if HAS_REQUESTS:
            try:
                if method == "GET":
                    r = requests.get(url, headers=hdrs, timeout=timeout)
                else:
                    r = requests.post(url, data=body_bytes, headers=hdrs, timeout=timeout)
                return r.status_code, r.text
            except Exception as e:
                return 0, str(e)
        try:
            req = urllib.request.Request(url, data=body_bytes if method != "GET" else None, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            try:
                return e.code, e.read().decode("utf-8")
            except Exception:
                return e.code, str(e)
        except Exception as e:
            return 0, str(e)

    def _ensure_server_key(self):
        if self._response_keys:
            return True
        status, text = self._raw_http("GET", f"{self.api_prefix}/public-key", timeout=10)
        if status != 200:
            self.response = Response(False, "Unable to contact LegitAuth public-key endpoint.", "NETWORK_ERROR")
            return False
        try:
            doc = json.loads(text)
            pem = doc["publicKeyPem"]
            kid = doc["keyId"]
            if _ed_key_id_from_pem(pem) != kid:
                raise ValueError("keyId mismatch")
            self._response_keys[kid] = pem
            return True
        except Exception:
            self.response = Response(False, "Invalid Ed25519 public key payload.", "RESPONSE_INVALID")
            return False

    def _parse_iso_ms(self, iso_str):
        s = (iso_str or "").strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp() * 1000)

    def _send_signed(self, path, body_obj, authenticated=False):
        if not self._ensure_server_key():
            return False, None, "NETWORK_ERROR"

        body_json = json.dumps(body_obj if body_obj is not None else {}, separators=(",", ":"), ensure_ascii=False)
        body_bytes = body_json.encode("utf-8")
        body_sha = hashlib.sha256(body_bytes).hexdigest()
        nonce = secrets.token_hex(24)
        ts = str(self._trusted_now_ms())

        headers = {"Content-Type": "application/json", "X-LegitAuth-Nonce": nonce}
        if authenticated:
            if not self._token:
                self.response = Response(False, "Sign in before calling this method.", "NOT_SIGNED_IN")
                return False, None, "NOT_SIGNED_IN"
            tok_hash = hashlib.sha256(self._token.encode("utf-8")).hexdigest()
            proof = json.dumps({
                "type": "legitauth.request.v3",
                "method": "POST",
                "path": path,
                "bodySha256": body_sha,
                "nonce": nonce,
                "timestamp": ts,
                "tokenHash": tok_hash,
            }, separators=(",", ":"))
            headers["Authorization"] = f"Bearer {self._token}"
            headers["X-LegitAuth-Timestamp"] = ts
            headers["X-LegitAuth-Signature"] = _ed_sign(self._seed, proof.encode("utf-8"))

        status, text = self._raw_http("POST", path, body_bytes=body_bytes, headers=headers, timeout=15)
        if status == 0:
            self.response = Response(False, f"Network Connection Error: {text}", "NETWORK_ERROR")
            return False, None, "NETWORK_ERROR"

        try:
            outer = json.loads(text)
            ver = outer.get("verification") or {}
            key_id = ver.get("keyId", "")
            signed_payload = ver.get("signedPayload", "")
            sig_b64 = ver.get("signature", "")
            pem = self._response_keys.get(key_id)
            if not pem or _ed_key_id_from_pem(pem) != key_id or not _ed_verify_pem(pem, signed_payload.encode("utf-8"), sig_b64):
                raise ValueError("Ed25519 verification failed")
            claims = json.loads(signed_payload)
            outer_copy = {k: v for k, v in outer.items() if k != "verification"}
            req_meta = claims.get("request") or {}
            if (
                claims.get("type") != "legitauth.response.v3"
                or claims.get("keyId") != key_id
                or int(claims.get("httpStatus", -1)) != int(status)
                or req_meta.get("method") != "POST"
                or req_meta.get("path") != path
                or req_meta.get("nonce") != nonce
                or req_meta.get("bodySha256") != body_sha
                or claims.get("response") != outer_copy
            ):
                raise ValueError("Signed response claims mismatch")
            server_ms = self._parse_iso_ms(claims.get("serverTime"))
        except Exception as ex:
            self.response = Response(False, f"Server response signature verification failed ({ex}).", "RESPONSE_INVALID")
            return False, None, "RESPONSE_INVALID"

        self._anchor_clock(server_ms)
        verified = claims["response"]
        code = verified.get("code", "")
        msg = verified.get("message", "")
        if not verified.get("success") or status >= 400:
            self.response = Response(False, msg or "Authentication failed.", code)
            if status == 503 or "maintenance" in (msg or "").lower() or "paused" in (msg or "").lower():
                try:
                    if platform.system().lower() == "windows":
                        ctypes.windll.user32.MessageBoxW(0, msg, f"{self.name} - Maintenance Notice", 0x30)
                except Exception:
                    pass
            return False, verified.get("data"), code

        self.response = Response(True, msg or "OK", code)
        return True, verified.get("data") or {}, code

    def init(self):
        ok, data, _ = self._send_signed(f"{self.api_prefix}/initialize", {
            "owner_id": self.ownerid,
            "secret": self.secret,
            "app_name": self.name,
            "version": self.version,
        }, authenticated=False)
        if ok and data:
            self._app_id = data.get("appId", "")
            self.dev_message = data.get("devMessage", "")
            self.server_version = data.get("version", "")
        return ok

    def _apply_session(self, data, cred_kind, username, secret_val):
        self._token = data.get("token")
        self._session_id = data.get("sessionId")
        self._identity_id = data.get("identityId")
        self._app_id = data.get("application", self._app_id)
        self.dev_message = data.get("devMessage", "")
        self.server_version = data.get("appVersion", "")
        self._accept_lease(data)
        self._update_user_data(data)
        self._identity_snapshot = {"identityId": self._identity_id, "identity": data.get("identity")}
        salt = secrets.token_bytes(16)
        verifier = base64.b64encode(hashlib.pbkdf2_hmac("sha256", (secret_val or "").encode("utf-8"), salt, 120000)).decode("ascii")
        self._slot = self._slot_of(cred_kind, username if cred_kind == "user" else secret_val)
        self._credential = {"kind": cred_kind, "salt": base64.b64encode(salt).decode("ascii"), "verifier": verifier, "iterations": 120000}
        self._offline_session = False
        if self.auto_heartbeat:
            self._start_heartbeat()

    def _accept_lease(self, data):
        dl_ms = self._parse_iso_ms(data.get("accessDeadline", ""))
        self._deadline_ms = dl_ms
        self._heartbeat_sec = max(5, min(3600, int(data.get("heartbeatSeconds") or 60)))
        self._jitter_sec = max(0, min(15, int(data.get("jitterSeconds") or 5)))

    def _update_user_data(self, data):
        ident = data.get("identity") or {}
        u_type = ident.get("type", "")
        uname = ident.get("name", "") if u_type == "user" else ""
        lkey = ident.get("licenseKey") or (ident.get("name", "") if u_type == "license" else "")
        exp = ident.get("expiry")
        self.user_data.identity_id = data.get("identityId", "")
        self.user_data.username = uname or lkey
        self.user_data.license_key = lkey
        self.user_data.hwid = ident.get("hwid", "")
        self.user_data.ip = ident.get("ipAddress", "")
        self.user_data.plan = ident.get("plan", "Member")
        self.user_data.rank = self.user_data.plan or "Member"
        self.user_data.is_lifetime = exp is None
        self.user_data.expires_at = exp if exp else "Lifetime"

    def _slot_of(self, kind, val):
        norm = (val or "").strip().lower() if kind == "user" else (val or "").strip()
        return hashlib.sha256(f"{kind}\n{norm}".encode("utf-8")).hexdigest()

    def _auth_core(self, kind, username="", password="", license_key=""):
        self.scan_anti_tamper()
        with self._lock:
            if self._token or self._offline_session:
                self.logout(clear_offline=False)
            ok, ch_data, code = self._send_signed(f"{self.api_prefix}/challenge", {
                "owner_id": self.ownerid,
                "secret": self.secret,
                "app_name": self.name,
                "installationPublicKey": self._public_pem,
            }, authenticated=False)
            if not ok:
                if code == "NETWORK_ERROR" and kind != "register":
                    return self._try_offline_login(kind, username, password, license_key)
                return False

            op_obj = {
                "type": "license" if kind == "license" else "user",
                "owner_id": self.ownerid,
                "secret": self.secret,
                "app_name": self.name,
                "version": self.version,
                "hwid": self.get_hwid(),
                "pc_name": platform.node(),
                "username": username or "",
                "password": password or "",
                "license_key": license_key or "",
            }
            op_raw = json.dumps(op_obj, separators=(",", ":"), ensure_ascii=False)
            proof_raw = json.dumps({"challenge": ch_data["payload"], "operation": op_raw}, separators=(",", ":"), ensure_ascii=False)
            sig = _ed_sign(self._seed, proof_raw.encode("utf-8"))
            route = f"{self.api_prefix}/register" if kind == "register" else f"{self.api_prefix}/login"
            ok2, data2, _ = self._send_signed(route, {
                "challengeId": ch_data["challengeId"],
                "operationPayload": op_raw,
                "signature": sig,
            }, authenticated=False)
            if ok2 and data2:
                cred_kind = "license" if kind == "license" else "user"
                self._apply_session(data2, cred_kind, username, password if cred_kind == "user" else license_key)
                return True
            return False

    def login(self, username, password):
        return self._auth_core("user", username=username, password=password)

    def license(self, key):
        return self._auth_core("license", license_key=key)

    def register(self, username, password, key):
        return self._auth_core("register", username=username, password=password, license_key=key)

    def check_session(self):
        with self._lock:
            ok, data, _ = self._send_signed(f"{self.api_prefix}/session/check", {}, authenticated=True)
            if ok and data:
                self._accept_lease(data)
                self._update_user_data(data)
            return ok

    def get_var(self, name):
        with self._lock:
            ok, data, _ = self._send_signed(f"{self.api_prefix}/data/get", {"name": name or ""}, authenticated=True)
            if ok and data:
                return data.get("value", "")
            return None

    def log(self, message):
        with self._lock:
            ok, _, _ = self._send_signed(f"{self.api_prefix}/logs/add", {"message": message or ""}, authenticated=True)
            return ok

    def get_metadata(self, key=None):
        with self._lock:
            body = {"key": key} if key else {}
            ok, data, _ = self._send_signed(f"{self.api_prefix}/metadata/get", body, authenticated=True)
            if not ok or not data:
                return None
            return data.get("value") if key else data.get("items", {})

    def get_flag(self, key, default=False):
        with self._lock:
            ok, data, _ = self._send_signed(f"{self.api_prefix}/flags/check", {"key": key or ""}, authenticated=True)
            if ok and data is not None:
                return bool(data.get("enabled", default))
            return bool(default)

    def check_flag(self, key, default=False):
        return self.get_flag(key, default=default)

    def get_script(self, name):
        with self._lock:
            ok, data, _ = self._send_signed(f"{self.api_prefix}/scripts/get", {"name": name or ""}, authenticated=True)
            if not ok or not data:
                return None
            try:
                signed_payload = data.get("signedPayload", "")
                signature = data.get("signature", "")
                claims = json.loads(signed_payload)
                kid = claims.get("keyId", "")
                pem = self._response_keys.get(kid)
                if not pem or _ed_key_id_from_pem(pem) != kid or not _ed_verify_pem(pem, signed_payload.encode("utf-8"), signature):
                    self.response = Response(False, "Signed script verification failed.", "SCRIPT_INVALID")
                    return None
                content = data.get("content", "")
                content_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
                if (
                    claims.get("type") != "legitauth.script.v1"
                    or claims.get("name") != (name or "")
                    or claims.get("sha256") != content_sha
                    or (self._app_id and claims.get("appId") != self._app_id)
                ):
                    self.response = Response(False, "Signed script claim mismatch.", "SCRIPT_INVALID")
                    return None
                return {
                    "name": claims.get("name", name),
                    "runtime": claims.get("runtime", data.get("runtime", "text")),
                    "content": content,
                    "sha256": content_sha,
                    "issuedAt": claims.get("issuedAt", 0),
                }
            except Exception as e:
                self.response = Response(False, f"Signed script decode error: {e}", "SCRIPT_INVALID")
                return None

    def change_password(self, current_password, new_password):
        with self._lock:
            ok, _, _ = self._send_signed(
                f"{self.api_prefix}/account/password",
                {"currentPassword": current_password or "", "newPassword": new_password or ""},
                authenticated=True,
            )
            if ok and self._credential and self._credential.get("kind") == "user":
                salt = secrets.token_bytes(16)
                iters = int(self._credential.get("iterations", 120000))
                verifier = base64.b64encode(hashlib.pbkdf2_hmac("sha256", (new_password or "").encode("utf-8"), salt, iters)).decode("ascii")
                self._credential["salt"] = base64.b64encode(salt).decode("ascii")
                self._credential["verifier"] = verifier
            return ok

    def check_update(self, show_dialog=False):
        ok, data, _ = self._send_signed(
            f"{self.api_prefix}/update/check",
            {
                "owner_id": self.ownerid,
                "secret": self.secret,
                "app_name": self.name,
                "version": self.version,
            },
            authenticated=False,
        )
        if not ok or not data:
            return None
        if show_dialog and data.get("updateAvailable") and platform.system().lower() == "windows":
            try:
                latest = data.get("latestVersion", "")
                dl = data.get("downloadUrl", "")
                flags = 0x40 | 0x40000
                msg = f"Update v{latest} is available (current v{self.version}).\nDownload: {dl}"
                ctypes.windll.user32.MessageBoxW(None, msg, f"{self.name} Update", flags)
            except Exception:
                pass
        return data

    def device_start(self):
        ok, data, _ = self._send_signed(
            f"{self.api_prefix}/device/start",
            {
                "owner_id": self.ownerid,
                "secret": self.secret,
                "app_name": self.name,
                "hwid": self.get_hwid(),
                "installationPublicKey": self._public_pem,
            },
            authenticated=False,
        )
        return data if ok and data else None

    def device_poll(self, device_code):
        with self._lock:
            proof = json.dumps({"action": "devicePoll", "deviceCode": device_code or ""}, separators=(",", ":"))
            sig = _ed_sign(self._seed, proof.encode("utf-8"))
            ok, data, _ = self._send_signed(
                f"{self.api_prefix}/device/poll",
                {"deviceCode": device_code or "", "signature": sig},
                authenticated=False,
            )
            if ok and data and data.get("status") == "approved" and data.get("token"):
                uname = (data.get("identity") or {}).get("name", "")
                self._apply_session(data, "user", uname, "")
                return True
            return False

    def save_credentials(self, username, password=""):
        try:
            payload = json.dumps({"username": username or "", "password": password or ""})
            self._store.save(f"{self._storage_name}.credentials", payload)
            return True
        except Exception:
            return False

    def load_credentials(self):
        try:
            raw = self._store.load(f"{self._storage_name}.credentials")
            if not raw:
                return None
            doc = json.loads(raw)
            return (doc.get("username", ""), doc.get("password", ""))
        except Exception:
            return None

    def clear_credentials(self):
        try:
            self._store.delete(f"{self._storage_name}.credentials")
            return True
        except Exception:
            return False

    def save_offline(self):
        with self._lock:
            if not self._token or not self._credential:
                self.response = Response(False, "Sign in online before saving offline access.", "NOT_SIGNED_IN")
                return False
            ok, ch_data, _ = self._send_signed(f"{self.api_prefix}/offline/challenge", {}, authenticated=True)
            if not ok:
                return False
            op_json = json.dumps({"action": "offlinePermit", "sessionId": self._session_id}, separators=(",", ":"))
            proof = json.dumps({"challenge": ch_data["payload"], "operation": op_json}, separators=(",", ":"))
            sig = _ed_sign(self._seed, proof.encode("utf-8"))
            ok2, permit_data, _ = self._send_signed(f"{self.api_prefix}/offline/permit", {
                "challengeId": ch_data["challengeId"],
                "signature": sig,
            }, authenticated=True)
            if not ok2 or not permit_data:
                return False
            rec = {
                "appId": self._app_id,
                "identityId": self._identity_id,
                "kind": self._credential["kind"],
                "salt": self._credential["salt"],
                "verifier": self._credential["verifier"],
                "iterations": int(self._credential.get("iterations", 120000)),
                "permit": permit_data,
                "trustedTime": self._trusted_now_ms(),
                "localTime": self._wall_ms(),
                "user": self._identity_snapshot,
            }
            if not self._valid_offline_record(rec):
                self.response = Response(False, "Offline permit failed verification.", "OFFLINE_INVALID")
                return False
            self._store.save(f"{self._storage_name}.offline.{self._slot}", json.dumps(rec))
            return True

    def _try_offline_login(self, kind, username, password, license_key):
        s = self._slot_of(kind, username if kind == "user" else license_key)
        raw = self._store.load(f"{self._storage_name}.offline.{s}")
        if not raw:
            return False
        try:
            rec = json.loads(raw)
        except Exception:
            return False
        if not self._valid_offline_record(rec):
            return False
        secret_in = (password if kind == "user" else license_key) or ""
        iters = int(rec.get("iterations", 60000))
        actual = base64.b64encode(hashlib.pbkdf2_hmac("sha256", secret_in.encode("utf-8"), base64.b64decode(rec["salt"]), iters)).decode("ascii")
        if not hmac.compare_digest(actual, rec.get("verifier", "")):
            self.response = Response(False, "Incorrect offline credentials.", "INVALID_CREDENTIALS")
            return False
        if self._server_epoch_ms == 0:
            self._anchor_clock(int(rec["trustedTime"]) + self._wall_ms() - int(rec["localTime"]))
        self._app_id = rec["appId"]
        self._identity_id = rec["identityId"]
        self._slot = s
        self._offline_record = rec
        self._offline_session = True
        self._identity_snapshot = rec["user"]
        self._update_user_data(rec["user"])
        self._valid_offline(persist=True)
        self.response = Response(True, "Signed in with verified offline permit.", "OFFLINE_ACCESS")
        return True

    def _valid_offline(self, persist=False):
        if not self._offline_session or not self._offline_record or not self._valid_offline_record(self._offline_record):
            return False
        if persist:
            rec_now = self._trusted_now_ms() if self._server_epoch_ms else (int(self._offline_record["trustedTime"]) + self._wall_ms() - int(self._offline_record["localTime"]))
            self._offline_record["trustedTime"] = rec_now
            self._offline_record["localTime"] = self._wall_ms()
            self._store.save(f"{self._storage_name}.offline.{self._slot}", json.dumps(self._offline_record))
        return True

    def _valid_offline_record(self, rec):
        try:
            if self._wall_ms() < self._anchor_wall_ms or self._wall_ms() < int(rec.get("localTime", 0)):
                return False
            permit = rec.get("permit") or {}
            payload = permit.get("signedPayload", "")
            sig = permit.get("signature", "")
            claims = json.loads(payload)
            kid = claims.get("keyId", "")
            pem = self._response_keys.get(kid)
            if not pem or _ed_key_id_from_pem(pem) != kid or not _ed_verify_pem(pem, payload.encode("utf-8"), sig):
                return False
            rec_now = self._trusted_now_ms() if self._server_epoch_ms else (int(rec["trustedTime"]) + self._wall_ms() - int(rec["localTime"]))
            issued, expires = int(claims["issuedAt"]), int(claims["expiresAt"])
            return (
                claims.get("type") == "legitauth.offline.v1"
                and claims.get("appId") == rec.get("appId")
                and claims.get("subjectId") == rec.get("identityId")
                and claims.get("installationKeyHash") == self._installation_hash
                and rec_now + 5000 >= issued
                and rec_now < expires
                and (expires - issued) <= 2592000000
                and rec_now + 1000 >= int(rec["trustedTime"])
            )
        except Exception:
            return False

    def logout(self, clear_offline=True):
        self._stop_event.set()
        with self._lock:
            if self._token:
                try:
                    self._send_signed(f"{self.api_prefix}/session/logout", {}, authenticated=True)
                except Exception:
                    pass
            self._token = None
            self._offline_record = None
            self._offline_session = False
            self._deadline_ms = 0
            self.user_data = UserData()
            if clear_offline and self._slot:
                try:
                    self._store.delete(f"{self._storage_name}.offline.{self._slot}")
                except Exception:
                    pass
            if clear_offline:
                self._slot = None
                self._credential = None
            self._stop_event.clear()

    def _start_heartbeat(self):
        if self._hb_thread and self._hb_thread.is_alive():
            return

        def _loop():
            while not self._stop_event.is_set() and self._token:
                jitter = (secrets.randbelow(2000) / 1000.0 - 1.0) * self._jitter_sec
                wait_s = max(5.0, self._heartbeat_sec + jitter)
                if self._stop_event.wait(wait_s):
                    break
                if self._token:
                    self.check_session()

        self._hb_thread = threading.Thread(target=_loop, daemon=True)
        self._hb_thread.start()

    def report_tamper_and_terminate(self, threat_name, details=""):
        try:
            now = time.time()
            if getattr(self, "_last_threat", None) != threat_name or (now - getattr(self, "_last_threat_time", 0)) >= 60:
                self._last_threat = threat_name
                self._last_threat_time = now
                payload = json.dumps({
                    "owner_id": self.ownerid,
                    "secret": self.secret,
                    "app_name": self.name,
                    "threat_tool": threat_name,
                    "file_type": self.file_type,
                    "hwid": self.get_hwid(),
                    "username_or_key": self.user_data.username or "Pre-Auth Client",
                    "details": details or f"Detected cracking/debugger tool: {threat_name}",
                }).encode("utf-8")
                self._raw_http("POST", "/api/client/tamper-alert", body_bytes=payload, headers={"Content-Type": "application/json"}, timeout=2)
        except Exception:
            pass
        finally:
            os._exit(1)

    def scan_anti_tamper(self):
        if not getattr(self, "auto_protect", True):
            return
        is_ide = any(mod in sys.modules for mod in ("pydevd", "debugpy", "ptvsd", "pdb"))
        if not is_ide and sys.gettrace() is not None:
            self.report_tamper_and_terminate("Python Active Debugger Hook", "sys.gettrace() hook detected.")
        try:
            if not is_ide and hasattr(ctypes, "windll") and hasattr(ctypes.windll, "kernel32"):
                if ctypes.windll.kernel32.IsDebuggerPresent():
                    self.report_tamper_and_terminate("Win32 Native Debugger", "IsDebuggerPresent triggered.")
                rem = ctypes.c_bool(False)
                ctypes.windll.kernel32.CheckRemoteDebuggerPresent(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(rem))
                if rem.value:
                    self.report_tamper_and_terminate("Remote Kernel Debugger", "CheckRemoteDebuggerPresent triggered.")
        except Exception:
            pass
        try:
            if "windows" in platform.system().lower():
                output = subprocess.check_output("tasklist", shell=True, stderr=subprocess.DEVNULL, timeout=2).decode("utf-8", errors="ignore").lower()
                for proc in BLACKLISTED_PROCESSES:
                    if proc.lower() in output:
                        self.report_tamper_and_terminate(f"Blacklisted Tool: {proc}", f"Process '{proc}' running.")
                        break
        except Exception:
            pass

    def start_anti_tamper_sentinel(self):
        def _watchdog_loop():
            while not self._stop_event.is_set():
                try:
                    self.scan_anti_tamper()
                except Exception:
                    pass
                time.sleep(2.5)

        t = threading.Thread(target=_watchdog_loop, daemon=True)
        t.start()


AXCAuthApp = LegitAuthApp
