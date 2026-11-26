#pragma once
#include <string>
#include <vector>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <wininet.h>
#include <fstream>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "advapi32.lib")

namespace LegitAuth {

    struct Response {
        bool success = false;
        std::string message = "";
    };

    struct UserData {
        std::string username = "";
        std::string expires_at = "";
        std::string hwid = "";
        std::string rank = "Member";
        std::string ip = "";
    };

    struct AppData {
        std::string app_name = "";
        std::string version = "";
        std::string dev_message = "";
    };

    /**
     * LegitAuth Universal High-Performance C++ Client SDK (v2.5)
     * Header-Only | Zero External Dependencies | Windows x86 & x64 Native
     */
    class LegitAuthApp {
    private:
        std::string name;
        std::string ownerid;
        std::string secret;
        std::string version;
        std::string api_url = "https://legitauth.site/api/client";
        bool initialized = false;

        std::string escape_json(const std::string& s) {
            std::ostringstream o;
            for (char c : s) {
                switch (c) {
                    case '"': o << "\\\""; break;
                    case '\\': o << "\\\\"; break;
                    case '\b': o << "\\b"; break;
                    case '\f': o << "\\f"; break;
                    case '\n': o << "\\n"; break;
                    case '\r': o << "\\r"; break;
                    case '\t': o << "\\t"; break;
                    default:
                        if ('\x00' <= c && c <= '\x1f') {
                            o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)c;
                        } else {
                            o << c;
                        }
                }
            }
            return o.str();
        }

        std::string extract_json_field(const std::string& json, const std::string& field) {
            std::string key = "\"" + field + "\"";
            size_t pos = json.find(key);
            if (pos == std::string::npos) return "";

            size_t start = json.find(":", pos);
            if (start == std::string::npos) return "";

            start++;
            while (start < json.length() && (json[start] == ' ' || json[start] == '\t' || json[start] == '\r' || json[start] == '\n')) {
                start++;
            }

            if (start >= json.length()) return "";

            if (json[start] == '\"') {
                start++;
                std::string res = "";
                while (start < json.length()) {
                    if (json[start] == '\\' && start + 1 < json.length()) {
                        char next = json[start + 1];
                        if (next == '\"') { res += '\"'; start += 2; continue; }
                        if (next == '\\') { res += '\\'; start += 2; continue; }
                        if (next == 'n') { res += '\n'; start += 2; continue; }
                        if (next == 'r') { res += '\r'; start += 2; continue; }
                        if (next == 't') { res += '\t'; start += 2; continue; }
                    }
                    if (json[start] == '\"') break;
                    res += json[start];
                    start++;
                }
                return res;
            } else {
                size_t end = json.find_first_of(",}", start);
                if (end == std::string::npos) return "";
                std::string val = json.substr(start, end - start);
                while (!val.empty() && (val.back() == ' ' || val.back() == '\r' || val.back() == '\n')) val.pop_back();
                return val;
            }
        }

        std::string get_hwid() {
            std::string raw_hwid = "";
            HKEY hKey;
            char value[255];
            DWORD value_length = 255;

            // Layer 1: 64-bit Registry MachineGuid
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
                if (RegQueryValueExA(hKey, "MachineGuid", NULL, NULL, (LPBYTE)value, &value_length) == ERROR_SUCCESS) {
                    raw_hwid = std::string(value);
                }
                RegCloseKey(hKey);
            }

            // Layer 2: 32-bit Registry MachineGuid fallback
            if (raw_hwid.empty()) {
                value_length = 255;
                if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_32KEY, &hKey) == ERROR_SUCCESS) {
                    if (RegQueryValueExA(hKey, "MachineGuid", NULL, NULL, (LPBYTE)value, &value_length) == ERROR_SUCCESS) {
                        raw_hwid = std::string(value);
                    }
                    RegCloseKey(hKey);
                }
            }

            // Layer 3: Universal Fallback
            if (raw_hwid.empty()) {
                char compName[256] = {0};
                DWORD compLen = 256;
                GetComputerNameA(compName, &compLen);
                SYSTEM_INFO sysInfo;
                GetSystemInfo(&sysInfo);
                raw_hwid = std::string(compName) + "_LEGIT_HWID_" + std::to_string(sysInfo.dwNumberOfProcessors);
            }

            // SHA-256 Digest
            HCRYPTPROV hProv = 0;
            HCRYPTHASH hHash = 0;
            std::string finalHwid = raw_hwid;

            if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
                if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
                    if (CryptHashData(hHash, (const BYTE*)raw_hwid.c_str(), (DWORD)raw_hwid.length(), 0)) {
                        DWORD dwHashLen = 32;
                        BYTE rgbHash[32];
                        if (CryptGetHashParam(hHash, HP_HASHVAL, rgbHash, &dwHashLen, 0)) {
                            std::stringstream ss;
                            for (int i = 0; i < 32; i++) {
                                ss << std::hex << std::setw(2) << std::setfill('0') << (int)rgbHash[i];
                            }
                            finalHwid = ss.str();
                        }
                    }
                    CryptDestroyHash(hHash);
                }
                CryptReleaseContext(hProv, 0);
            }
            return finalHwid;
        }

        std::string make_post_request(const std::string& endpoint, const std::string& json_payload) {
            std::string response_data = "";
            HINTERNET hSession = InternetOpenA("LegitAuth-CPP/2.5", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
            if (!hSession) return "";

            std::string host = "legitauth.site";
            INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
            std::string path = "/api/client" + endpoint;
            bool is_https = true;

            if (api_url.find("https://") == 0) {
                is_https = true;
                port = INTERNET_DEFAULT_HTTPS_PORT;
            } else if (api_url.find("http://") == 0) {
                is_https = false;
                port = 80;
            }

            size_t protocol_pos = api_url.find("://");
            std::string url_no_proto = (protocol_pos == std::string::npos) ? api_url : api_url.substr(protocol_pos + 3);
            size_t slash_pos = url_no_proto.find("/");

            std::string host_port_part = (slash_pos == std::string::npos) ? url_no_proto : url_no_proto.substr(0, slash_pos);
            if (slash_pos != std::string::npos) {
                path = url_no_proto.substr(slash_pos) + endpoint;
            }

            size_t colon_pos = host_port_part.find(":");
            if (colon_pos != std::string::npos) {
                host = host_port_part.substr(0, colon_pos);
                try {
                    port = (INTERNET_PORT)std::stoi(host_port_part.substr(colon_pos + 1));
                } catch (...) {}
            } else {
                host = host_port_part;
            }

            HINTERNET hConnect = InternetConnectA(hSession, host.c_str(), port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
            if (hConnect) {
                const char* acceptTypes[] = { "application/json", "*/*", NULL };
                DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE;
                if (is_https) {
                    flags |= INTERNET_FLAG_SECURE;
                }

                HINTERNET hRequest = HttpOpenRequestA(hConnect, "POST", path.c_str(), NULL, NULL, acceptTypes, flags, 0);
                if (hRequest) {
                    // Set timeout
                    DWORD timeout = 12000;
                    InternetSetOptionA(hRequest, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
                    InternetSetOptionA(hRequest, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));

                    std::string headers = "Content-Type: application/json\r\nAccept: application/json\r\n";
                    if (HttpSendRequestA(hRequest, headers.c_str(), (DWORD)headers.length(), (LPVOID)json_payload.c_str(), (DWORD)json_payload.length())) {
                        char buffer[2048];
                        DWORD bytesRead = 0;
                        while (InternetReadFile(hRequest, buffer, sizeof(buffer) - 1, &bytesRead) && bytesRead > 0) {
                            buffer[bytesRead] = '\0';
                            response_data += buffer;
                        }
                    }
                    InternetCloseHandle(hRequest);
                }
                InternetCloseHandle(hConnect);
            }
            InternetCloseHandle(hSession);
            return response_data;
        }

        std::string last_reported_threat = "";
        DWORD last_reported_tick = 0;

        void report_tamper_and_terminate(const std::string& threat_name, const std::string& details = "") {
            DWORD now = GetTickCount();
            if (last_reported_threat != threat_name || (now - last_reported_tick) >= 60000) {
                last_reported_threat = threat_name;
                last_reported_tick = now;

                std::string payload = "{\"owner_id\":\"" + escape_json(ownerid) + "\",\"secret\":\"" + escape_json(secret) + 
                                      "\",\"app_name\":\"" + escape_json(name) + "\",\"threat_tool\":\"" + escape_json(threat_name) + 
                                      "\",\"file_type\":\"EXE (C++ Windows x64)\",\"hwid\":\"" + escape_json(get_hwid()) + 
                                      "\",\"username_or_key\":\"" + (user_data.username.empty() ? "Pre-Auth Client" : escape_json(user_data.username)) + 
                                      "\",\"details\":\"" + escape_json(details) + "\"}";
                make_post_request("/tamper-alert", payload);
            }
            ExitProcess(1);
        }

    public:
        Response response;
        UserData user_data;
        AppData app_data;
        std::string dev_message = "";
        std::string server_version = "";

        LegitAuthApp(std::string name, std::string ownerid, std::string secret, std::string version, std::string custom_api_url = "https://legitauth.site/api/client", bool auto_protect = true) {
            init(name, ownerid, secret, version, custom_api_url, auto_protect);
        }

        bool auto_protect_enabled = true;

        void init(std::string name, std::string ownerid, std::string secret, std::string version, std::string custom_api_url = "https://legitauth.site/api/client", bool auto_protect = true) {
            this->name = name;
            this->ownerid = ownerid;
            this->secret = secret;
            this->version = version;
            this->api_url = custom_api_url;
            this->auto_protect_enabled = auto_protect;
            this->initialized = true;

            response.success = true;
            response.message = "Initialized Successfully";

            if (auto_protect) {
                scan_anti_tamper();
            }
        }

        void scan_anti_tamper() {
            if (!auto_protect_enabled) return;

#ifndef _DEBUG
            // 1. Win32 Local Debugger Present (Only enforced in Release binary, safe for VS Debugging)
            if (IsDebuggerPresent()) {
                report_tamper_and_terminate("Win32 Native Debugger Attached (IsDebuggerPresent)", "Debugger detected attached to process.");
            }

            // 2. Win32 Remote Kernel Debugger Present
            BOOL isRemote = FALSE;
            CheckRemoteDebuggerPresent(GetCurrentProcess(), &isRemote);
            if (isRemote) {
                report_tamper_and_terminate("Remote Debugger Attached (CheckRemoteDebuggerPresent)", "Remote kernel debugger detected.");
            }
#endif

            // 3. Process Scanner using Toolhelp32
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32 pe32;
                pe32.dwSize = sizeof(PROCESSENTRY32);
                if (Process32First(hSnap, &pe32)) {
                    std::vector<std::string> blacklisted = {
                        "x64dbg.exe", "x32dbg.exe", "x96dbg.exe", "cheatengine-x86_64.exe", "cheatengine-i386.exe",
                        "cheat engine.exe", "cheatengine.exe", "httpdebuggerui.exe", "httpdebuggersvc.exe",
                        "httpdebugger.exe", "dnspy.exe", "dnspy-x86.exe", "processhacker.exe", "ida.exe",
                        "ida64.exe", "wireshark.exe", "fiddler.exe", "ollydbg.exe", "scylla_x64.exe", "scylla.exe",
                        "pestudio.exe", "de4dot.exe", "ilspy.exe", "megadumper.exe", "extremedumper.exe", "ghidra.exe",
                        "titanengine.dll", "reclass.net.exe", "hxd.exe"
                    };

                    do {
                        std::string pName = pe32.szExeFile;
                        for (auto& c : pName) c = (char)tolower(c);

                        for (const auto& b : blacklisted) {
                            if (pName.find(b) != std::string::npos) {
                                CloseHandle(hSnap);
                                report_tamper_and_terminate("Blacklisted Tool: " + std::string(pe32.szExeFile), "Process found running on machine.");
                                return;
                            }
                        }
                    } while (Process32Next(hSnap, &pe32));
                }
                CloseHandle(hSnap);
            }
        }

        bool login(const std::string& username, const std::string& password) {
            if (!initialized) {
                response.success = false;
                response.message = "Please initialize LegitAuth first.";
                return false;
            }

            std::string payload = "{\"owner_id\":\"" + escape_json(ownerid) + "\",\"secret\":\"" + escape_json(secret) + 
                                  "\",\"app_name\":\"" + escape_json(name) + "\",\"username\":\"" + escape_json(username) + 
                                  "\",\"password\":\"" + escape_json(password) + "\",\"hwid\":\"" + escape_json(get_hwid()) + "\"}";
            
            return execute_auth_request("/login", payload, "Login successful!");
        }

        bool license(const std::string& key) {
            if (!initialized) {
                response.success = false;
                response.message = "Please initialize LegitAuth first.";
                return false;
            }

            std::string payload = "{\"owner_id\":\"" + escape_json(ownerid) + "\",\"secret\":\"" + escape_json(secret) + 
                                  "\",\"app_name\":\"" + escape_json(name) + "\",\"license_key\":\"" + escape_json(key) + 
                                  "\",\"hwid\":\"" + escape_json(get_hwid()) + "\"}";
            
            return execute_auth_request("/login", payload, "License verified successfully!");
        }

        bool register_user(const std::string& username, const std::string& password, const std::string& key) {
            if (!initialized) {
                response.success = false;
                response.message = "Please initialize LegitAuth first.";
                return false;
            }

            std::string payload = "{\"owner_id\":\"" + escape_json(ownerid) + "\",\"secret\":\"" + escape_json(secret) + 
                                  "\",\"app_name\":\"" + escape_json(name) + "\",\"username\":\"" + escape_json(username) + 
                                  "\",\"password\":\"" + escape_json(password) + "\",\"license_key\":\"" + escape_json(key) + 
                                  "\",\"hwid\":\"" + escape_json(get_hwid()) + "\"}";

            return execute_auth_request("/register", payload, "Registration successful!");
        }

        bool check_session() {
            if (!initialized) return false;
            std::string payload = "{\"owner_id\":\"" + escape_json(ownerid) + "\",\"secret\":\"" + escape_json(secret) + 
                                  "\",\"app_name\":\"" + escape_json(name) + "\",\"username\":\"" + escape_json(user_data.username) + 
                                  "\",\"hwid\":\"" + escape_json(get_hwid()) + "\"}";
            return execute_auth_request("/session-check", payload, "Session is active.");
        }

        void log(const std::string& message) {
            if (!initialized) return;
            std::string payload = "{\"owner_id\":\"" + escape_json(ownerid) + "\",\"secret\":\"" + escape_json(secret) + 
                                  "\",\"app_name\":\"" + escape_json(name) + "\",\"username\":\"" + escape_json(user_data.username) + 
                                  "\",\"message\":\"" + escape_json(message) + "\"}";
            make_post_request("/log", payload);
        }

    private:
        bool execute_auth_request(const std::string& endpoint, const std::string& json_payload, const std::string& default_success_msg) {
            std::string response_str = make_post_request(endpoint, json_payload);
            if (response_str.empty()) {
                response.success = false;
                response.message = "Network Connection Error: Server unreachable.";
                return false;
            }

            std::string success_field = extract_json_field(response_str, "success");
            if (success_field == "true") {
                size_t user_pos = response_str.find("\"user\"");
                std::string user_sub = (user_pos == std::string::npos) ? response_str : response_str.substr(user_pos);
                user_data.username = extract_json_field(user_sub, "username");
                user_data.expires_at = extract_json_field(user_sub, "expires_at");
                user_data.hwid = extract_json_field(user_sub, "hwid");
                
                dev_message = extract_json_field(response_str, "dev_message");
                server_version = extract_json_field(response_str, "version");

                response.success = true;
                std::string s_msg = extract_json_field(response_str, "message");
                response.message = s_msg.empty() ? default_success_msg : s_msg;
                return true;
            } else {
                response.success = false;
                std::string detail = extract_json_field(response_str, "message");
                if (detail.empty()) detail = extract_json_field(response_str, "detail");
                if (detail.empty()) detail = extract_json_field(response_str, "error");
                if (detail.empty()) detail = "Authentication failed.";
                response.message = detail;

                // Auto-popup native MessageBox when app is in Maintenance Mode
                std::string lower_detail = detail;
                for (char& c : lower_detail) c = tolower(c);
                if (lower_detail.find("maintenance") != std::string::npos || lower_detail.find("paused") != std::string::npos) {
                    MessageBoxA(NULL, detail.c_str(), (name + " - Maintenance Notice").c_str(), MB_OK | MB_ICONWARNING);
                }

                return false;
            }
        }
    };

    using Auth = LegitAuthApp;
}

namespace AXCAuth = LegitAuth;
