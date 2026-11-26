import os
import sys
import time
import json
import threading
import hashlib
import platform
import subprocess

# Auto-detect and handle requests or built-in urllib
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    import urllib.request
    import urllib.error
    HAS_REQUESTS = False

# Blacklisted Reverse-Engineering, Debugger & Cracking Software Executables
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

class Response:
    def __init__(self, success=False, message=""):
        self.success = success
        self.message = message

    def __repr__(self):
        return f"Response(success={self.success}, message='{self.message}')"

class UserData:
    def __init__(self, username="", expires_at="", hwid="", rank="Member", ip=""):
        self.username = username
        self.expires_at = expires_at
        self.hwid = hwid
        self.rank = rank
        self.ip = ip

    def __repr__(self):
        return f"UserData(username='{self.username}', expires_at='{self.expires_at}')"

class LegitAuthApp:
    """
    LegitAuth Universal Python SDK (v2.5)
    Zero-Dependency Fallback | Python 2.7 to 3.13+ | Cross-Platform HWID & Anti-Tamper
    """
    def __init__(self, name, ownerid, secret, version="1.0.0", api_url="https://legitauth.site/api/client", auto_protect=True, file_type="Python Application"):
        self.name = name
        self.ownerid = ownerid
        self.secret = secret
        self.version = version
        self.api_url = api_url.rstrip("/")
        self.file_type = file_type
        self.auto_protect = auto_protect
        self.user_data = UserData()
        self.dev_message = ""
        self.server_version = ""
        self.response = Response(True, "Initialized Successfully")
        
        # Initial Immediate Scan on Startup
        self.scan_anti_tamper()

        # Start Continuous Background Watchdog Sentinel if enabled
        if auto_protect:
            self.start_anti_tamper_sentinel()

    def get_hwid(self):
        """Generates robust, cross-platform SHA-256 Hardware ID."""
        try:
            raw_id = ""
            current_os = platform.system().lower()

            if "windows" in current_os:
                try:
                    import winreg
                    # Try 64-bit Registry view
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                            raw_id, _ = winreg.QueryValueEx(key, "MachineGuid")
                    except Exception:
                        pass

                    # Try 32-bit Registry view if empty
                    if not raw_id:
                        try:
                            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_32KEY) as key:
                                raw_id, _ = winreg.QueryValueEx(key, "MachineGuid")
                        except Exception:
                            pass
                except Exception:
                    pass

            elif "darwin" in current_os:
                try:
                    output = subprocess.check_output(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]).decode("utf-8")
                    for line in output.split("\n"):
                        if "IOPlatformUUID" in line:
                            raw_id = line.split("=")[-1].replace('"', '').strip()
                            break
                except Exception:
                    pass

            elif "linux" in current_os:
                for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
                    if os.path.exists(p):
                        try:
                            with open(p, "r") as f:
                                raw_id = f.read().strip()
                                break
                        except Exception:
                            pass

            if not raw_id:
                cpu_count = os.cpu_count() or 1
                raw_id = f"{platform.node().strip()}_LEGIT_HWID_{cpu_count}"

            raw_id = raw_id.strip()
            return hashlib.sha256(raw_id.encode("utf-8")).hexdigest()
        except Exception:
            return hashlib.sha256(b"FALLBACK_PYTHON_HWID").hexdigest()

    def _http_post(self, endpoint, payload, timeout=10):
        """Performs robust HTTP POST with requests or built-in urllib fallback."""
        url = f"{self.api_url}{endpoint}"
        json_data = json.dumps(payload)

        if HAS_REQUESTS:
            try:
                r = requests.post(url, json=payload, headers={"Content-Type": "application/json", "User-Agent": "LegitAuth-Python/2.5"}, timeout=timeout)
                try:
                    return r.status_code, r.json()
                except Exception:
                    return r.status_code, {"detail": r.text}
            except Exception as e:
                return 0, {"detail": f"Network Connection Error: {str(e)}"}
        else:
            try:
                req = urllib.request.Request(url, data=json_data.encode("utf-8"), headers={"Content-Type": "application/json", "User-Agent": "LegitAuth-Python/2.5"})
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    res_body = response.read().decode("utf-8")
                    return response.status, json.loads(res_body)
            except urllib.error.HTTPError as e:
                try:
                    err_body = e.read().decode("utf-8")
                    return e.code, json.loads(err_body)
                except Exception:
                    return e.code, {"detail": str(e)}
            except Exception as e:
                return 0, {"detail": f"Network Connection Error: {str(e)}"}

    def report_tamper_and_terminate(self, threat_name, details=""):
        """Silently reports breach telemetry to Creator Dashboard and enforces crash immediately."""
        try:
            now = time.time()
            if getattr(self, "_last_threat", None) != threat_name or (now - getattr(self, "_last_threat_time", 0)) >= 60:
                self._last_threat = threat_name
                self._last_threat_time = now

                payload = {
                    "owner_id": self.ownerid,
                    "secret": self.secret,
                    "app_name": self.name,
                    "threat_tool": threat_name,
                    "file_type": self.file_type,
                    "hwid": self.get_hwid(),
                    "username_or_key": self.user_data.username or "Pre-Auth Client",
                    "details": details or f"Detected active cracking or reverse engineering tool: {threat_name}."
                }
                self._http_post("/tamper-alert", payload, timeout=2)
        except Exception:
            pass
        finally:
            os._exit(1)

    def scan_anti_tamper(self):
        """Scans memory and active processes for debuggers and reverse engineering tools."""
        if not getattr(self, "auto_protect", True):
            return

        # 1. Check Python Debugger Traces (Safe-pass standard IDE debuggers like VS Code debugpy & PyCharm pydevd)
        is_ide_debugging = any(mod in sys.modules for mod in ["pydevd", "debugpy", "ptvsd", "pdb"])
        if not is_ide_debugging and sys.gettrace() is not None:
            self.report_tamper_and_terminate("Python Active Debugger Hook", "sys.gettrace() active hook detected.")

        # 2. Check Windows Native Debugger APIs
        try:
            import ctypes
            if not is_ide_debugging and hasattr(ctypes, "windll") and hasattr(ctypes.windll, "kernel32"):
                if ctypes.windll.kernel32.IsDebuggerPresent():
                    self.report_tamper_and_terminate("Win32 Native Debugger Attached (IsDebuggerPresent)", "Native OS Debugger attached.")
                
                is_remote_debugger = ctypes.c_bool(False)
                ctypes.windll.kernel32.CheckRemoteDebuggerPresent(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(is_remote_debugger))
                if is_remote_debugger.value:
                    self.report_tamper_and_terminate("Remote Debugger Attached (CheckRemoteDebuggerPresent)", "Remote kernel debugger detected.")
        except Exception:
            pass

        # 3. Check Running Process Names on Windows
        try:
            if "windows" in platform.system().lower():
                output = subprocess.check_output("tasklist", shell=True, stderr=subprocess.DEVNULL, timeout=2).decode("utf-8", errors="ignore")
                for proc in BLACKLISTED_PROCESSES:
                    if proc.lower() in output.lower():
                        self.report_tamper_and_terminate(f"Blacklisted Tool: {proc}", f"Process '{proc}' found running.")
                        break
        except Exception:
            pass

    def start_anti_tamper_sentinel(self):
        """Spawns an asynchronous background thread that continuously patrols for cracking attempts."""
        def _watchdog_loop():
            while True:
                try:
                    self.scan_anti_tamper()
                except Exception:
                    pass
                time.sleep(2.5)

        t = threading.Thread(target=_watchdog_loop)
        t.daemon = True
        t.start()

    def login(self, username, password):
        """Authenticates user via Username & Password."""
        self.scan_anti_tamper()
        payload = {
            "owner_id": self.ownerid,
            "secret": self.secret,
            "app_name": self.name,
            "username": username,
            "password": password,
            "hwid": self.get_hwid()
        }
        return self._execute_auth("/login", payload, "Login successful!")

    def license(self, key):
        """Authenticates user via Single License Key."""
        self.scan_anti_tamper()
        payload = {
            "owner_id": self.ownerid,
            "secret": self.secret,
            "app_name": self.name,
            "license_key": key,
            "hwid": self.get_hwid()
        }
        return self._execute_auth("/login", payload, "Key verified successfully!")

    def register(self, username, password, key):
        """Registers a new user account with a License Key."""
        self.scan_anti_tamper()
        payload = {
            "owner_id": self.ownerid,
            "secret": self.secret,
            "app_name": self.name,
            "username": username,
            "password": password,
            "license_key": key,
            "hwid": self.get_hwid()
        }
        return self._execute_auth("/register", payload, "Account registered successfully!")

    def check_session(self):
        """Verifies session and heartbeat integrity."""
        payload = {
            "owner_id": self.ownerid,
            "secret": self.secret,
            "app_name": self.name,
            "username": self.user_data.username,
            "hwid": self.get_hwid()
        }
        return self._execute_auth("/session-check", payload, "Session is active.")

    def log(self, message):
        """Sends custom event or log message to Creator Dashboard."""
        payload = {
            "owner_id": self.ownerid,
            "secret": self.secret,
            "app_name": self.name,
            "username": self.user_data.username,
            "message": message
        }
        self._http_post("/log", payload, timeout=3)

    def _execute_auth(self, endpoint, payload, default_msg):
        status_code, data = self._http_post(endpoint, payload)
        if status_code == 200 and isinstance(data, dict) and data.get("success"):
            user = data.get("user") or {}
            self.user_data.username = user.get("username", payload.get("username", ""))
            self.user_data.expires_at = user.get("expires_at", "Lifetime")
            self.user_data.hwid = user.get("hwid", payload.get("hwid", ""))
            self.dev_message = data.get("dev_message", "")
            self.server_version = data.get("version", "")
            self.response.success = True
            self.response.message = data.get("message") or default_msg
            return True
        else:
            self.response.success = False
            msg = ""
            if isinstance(data, dict):
                msg = data.get("message") or data.get("detail") or data.get("error")
            if not msg:
                msg = "Authentication failed (Server error)."
            self.response.message = msg

            # Auto-popup native MessageBox when app is in Maintenance Mode
            if status_code == 503 or "maintenance" in msg.lower() or "paused" in msg.lower():
                try:
                    import ctypes
                    if platform.system().lower() == "windows":
                        ctypes.windll.user32.MessageBoxW(0, msg, f"{self.name} - Maintenance Notice", 0x30)
                except Exception:
                    pass

            return False


# Backward compatibility alias
AXCAuthApp = LegitAuthApp

