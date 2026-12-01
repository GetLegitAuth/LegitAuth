<?php
/**
 * ============================================================================
 * 🛡️ LegitAuth Official PHP SDK (Ed25519 Cryptographic Edition)
 * Built-in PHP Sodium Ed25519 • Zero Composer Dependencies • Replay-Safe Nonces
 * Signed Offline Permits • Remote Variables • PHP 7.4 to 8.3+
 * ============================================================================
 */

class UserData {
    public string $username = "";
    public string $expires_at = "";
    public string $hwid = "";
    public string $rank = "Member";
    public string $ip = "";
    public string $license_key = "";
    public string $identity_id = "";
    public string $plan = "Member";
}

class AuthResponse {
    public bool $success = false;
    public string $message = "";
    public string $code = "";
}

class LegitAuthApp {
    private const PINNED_KEY_ID = "__LEGITAUTH_ED25519_KEY_ID__";
    private const PINNED_PUBLIC_PEM = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
    private const PINNED_PUBLIC_RAW_B64 = "__LEGITAUTH_ED25519_PUBLIC_RAW_B64__";
    private const SPKI_PREFIX_HEX = "302a300506032b6570032100";
    private const API_PREFIX = "/api/client/v3";

    public string $name;
    public string $owner_id;
    public string $secret;
    public string $version;
    public string $api_url;
    public string $dev_message = "";
    public string $server_version = "";
    public UserData $user_data;
    public AuthResponse $response;

    private array $response_keys = [];
    private string $client_sk = "";
    private string $client_pk = "";
    private string $client_pem = "";
    private string $install_hash = "";
    private string $storage_dir = "";
    private string $storage_name = "";

    private string $token = "";
    private string $session_id = "";
    private string $identity_id = "";
    private string $app_id = "";
    private string $slot = "";
    private string $cred_kind = "";
    private string $cred_salt = "";
    private string $cred_verifier = "";
    private array $identity_snapshot = [];
    private ?array $offline_record = null;
    private bool $offline_session = false;
    private int $deadline_ms = 0;
    private int $server_epoch_ms = 0;
    private int $anchor_mono_ms = 0;
    private int $anchor_wall_ms = 0;
    private string $cached_hwid = "";

    public function __construct(
        string $name,
        string $owner_id,
        string $secret,
        string $version = "1.0.0",
        string $api_url = "https://legitauth.site"
    ) {
        if (!function_exists('sodium_crypto_sign_detached')) {
            throw new RuntimeException("PHP Sodium extension is required for Ed25519.");
        }
        $this->name = $name;
        $this->owner_id = $owner_id;
        $this->secret = $secret;
        $this->version = $version;

        $clean = rtrim(trim($api_url), "/");
        foreach (["/api/client/v3", "/api/client"] as $sfx) {
            if (substr($clean, -strlen($sfx)) === $sfx) {
                $clean = substr($clean, 0, -strlen($sfx));
            }
        }
        $this->api_url = $clean;
        $this->user_data = new UserData();
        $this->response = new AuthResponse();
        $this->response->success = true;
        $this->response->code = "OK";
        $this->response->message = "Initialized Successfully";

        if (strpos(self::PINNED_PUBLIC_PEM, "__LEGITAUTH") !== 0 && trim(self::PINNED_PUBLIC_PEM) !== "") {
            $pem = str_replace("\\n", "\n", self::PINNED_PUBLIC_PEM);
            $this->pin_public_key_pem($pem);
        }

        $baseDir = getenv("LOCALAPPDATA") ?: sys_get_temp_dir();
        $this->storage_dir = rtrim($baseDir, "/\\") . DIRECTORY_SEPARATOR . "legitauth_v3";
        @mkdir($this->storage_dir, 0700, true);

        $hwid = $this->get_hwid();
        $this->storage_name = "legitauth.v3." . hash('sha256', "{$this->api_url}\n{$this->owner_id}\n{$this->name}\n{$hwid}");
        $identFile = $this->storage_dir . DIRECTORY_SEPARATOR . hash('sha256', "{$this->api_url}\n{$hwid}") . ".key";
        if (file_exists($identFile)) {
            $kp = base64_decode(trim((string)@file_get_contents($identFile)));
            if (strlen($kp) === SODIUM_CRYPTO_SIGN_KEYPAIRBYTES) {
                $this->client_sk = sodium_crypto_sign_secretkey($kp);
                $this->client_pk = sodium_crypto_sign_publickey($kp);
            }
        }
        if ($this->client_sk === "") {
            $kp = sodium_crypto_sign_keypair();
            $this->client_sk = sodium_crypto_sign_secretkey($kp);
            $this->client_pk = sodium_crypto_sign_publickey($kp);
            @file_put_contents($identFile, base64_encode($kp), LOCK_EX);
        }

        $der = hex2bin(self::SPKI_PREFIX_HEX) . $this->client_pk;
        $this->client_pem = "-----BEGIN PUBLIC KEY-----\n" . base64_encode($der) . "\n-----END PUBLIC KEY-----\n";
        $this->install_hash = hash('sha256', $der);
    }

    public function pin_public_key_pem(string $pem): void {
        $info = $this->parse_pem_raw32_and_kid($pem);
        if ($info !== null) {
            $this->response_keys[$info['kid']] = $info['raw32'];
        }
    }

    private function parse_pem_raw32_and_kid(string $pem): ?array {
        $body = str_replace(["-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----", "\r", "\n", " "], "", $pem);
        $der = base64_decode($body, true);
        if ($der === false || strlen($der) !== 44) return null;
        if (bin2hex(substr($der, 0, 12)) !== self::SPKI_PREFIX_HEX) return null;
        return ['raw32' => substr($der, 12, 32), 'kid' => hash('sha256', $der)];
    }

    public function get_hwid(): string {
        if ($this->cached_hwid !== "") return $this->cached_hwid;
        $parts = [];
        if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') {
            @exec('reg query "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid 2>&1', $out);
            foreach ($out as $line) {
                if (strpos($line, 'MachineGuid') !== false) {
                    $p = preg_split('/\s+/', trim($line));
                    $parts[] = end($p);
                    break;
                }
            }
            @exec('whoami /user 2>&1', $who);
            foreach ($who as $line) {
                if (strpos($line, 'S-1-') !== false) {
                    $p = preg_split('/\s+/', trim($line));
                    $parts[] = end($p);
                    break;
                }
            }
            @exec('powershell -NoProfile -NonInteractive -Command "$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; Write-Output ($u+\'|\'+$b)" 2>&1', $sm);
            $smStr = trim(implode("", $sm));
            if ($smStr !== "" && $smStr !== "|") $parts[] = $smStr;
        } elseif (file_exists('/etc/machine-id')) {
            $parts[] = trim((string)@file_get_contents('/etc/machine-id'));
        }
        $raw = !empty($parts) ? implode('|', $parts) : (gethostname() ?: 'PHP_HWID');
        $this->cached_hwid = hash('sha256', $raw);
        return $this->cached_hwid;
    }

    private function trusted_now_ms(): int {
        if ($this->server_epoch_ms === 0) return (int)(microtime(true) * 1000);
        return $this->server_epoch_ms + ((int)(hrtime(true) / 1e6) - $this->anchor_mono_ms);
    }

    public function has_access(): bool {
        if ($this->token !== "" && $this->deadline_ms > $this->trusted_now_ms()) return true;
        return $this->offline_session && $this->valid_offline_record($this->offline_record);
    }

    private function raw_http(string $method, string $path, string $body = "", array $headers = []): array {
        $ch = curl_init($this->api_url . $path);
        $hdrList = ["User-Agent: LegitAuth-PHP/3.0", "Accept: application/json"];
        if ($method !== "GET") $hdrList[] = "Content-Type: application/json";
        foreach ($headers as $k => $v) $hdrList[] = "{$k}: {$v}";
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_HTTPHEADER => $hdrList,
        ]);
        if ($method !== "GET") curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        $res = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        return [$code, $err ? "" : (string)$res];
    }

    private function ensure_server_key(): bool {
        if (!empty($this->response_keys)) return true;
        [$sc, $raw] = $this->raw_http("GET", self::API_PREFIX . "/public-key");
        if ($sc !== 200 || $raw === "") {
            $this->response->success = false;
            $this->response->code = "NETWORK_ERROR";
            $this->response->message = "Unable to fetch Ed25519 public key.";
            return false;
        }
        $doc = json_decode($raw, true);
        if (!is_array($doc) || empty($doc['publicKeyPem'])) return false;
        $info = $this->parse_pem_raw32_and_kid($doc['publicKeyPem']);
        if (!$info || $info['kid'] !== ($doc['keyId'] ?? '')) return false;
        $this->response_keys[$info['kid']] = $info['raw32'];
        return true;
    }

    private function send_signed(string $path, array $body_arr, bool $authenticated = false): array {
        if (!$this->ensure_server_key()) return [false, null, $this->response->code];
        $body_json = empty($body_arr) ? "{}" : json_encode($body_arr, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $body_sha = hash('sha256', $body_json);
        $nonce = bin2hex(random_bytes(24));
        $ts = (string)$this->trusted_now_ms();
        $hdrs = ["X-LegitAuth-Nonce" => $nonce];

        if ($authenticated) {
            if ($this->token === "") {
                $this->response->success = false;
                $this->response->code = "NOT_SIGNED_IN";
                $this->response->message = "Sign in first.";
                return [false, null, "NOT_SIGNED_IN"];
            }
            $proof = json_encode([
                "type" => "legitauth.request.v3",
                "method" => "POST",
                "path" => $path,
                "bodySha256" => $body_sha,
                "nonce" => $nonce,
                "timestamp" => $ts,
                "tokenHash" => hash('sha256', $this->token),
            ], JSON_UNESCAPED_SLASHES);
            $sig = base64_encode(sodium_crypto_sign_detached($proof, $this->client_sk));
            $hdrs["Authorization"] = "Bearer " . $this->token;
            $hdrs["X-LegitAuth-Timestamp"] = $ts;
            $hdrs["X-LegitAuth-Signature"] = $sig;
        }

        [$sc, $raw] = $this->raw_http("POST", $path, $body_json, $hdrs);
        if ($sc === 0 || $raw === "") {
            $this->response->success = false;
            $this->response->code = "NETWORK_ERROR";
            $this->response->message = "Network connection failed.";
            return [false, null, "NETWORK_ERROR"];
        }

        $outer = json_decode($raw, true);
        $ver = $outer['verification'] ?? null;
        if (!is_array($outer) || !is_array($ver)) {
            $this->response->success = false;
            $this->response->code = "RESPONSE_INVALID";
            $this->response->message = "Missing Ed25519 verification.";
            return [false, null, "RESPONSE_INVALID"];
        }

        $kid = $ver['keyId'] ?? '';
        $sp = $ver['signedPayload'] ?? '';
        $sig = base64_decode($ver['signature'] ?? '', true);
        $rawPub = $this->response_keys[$kid] ?? null;
        if (!$rawPub || $sig === false || !sodium_crypto_sign_verify_detached($sig, $sp, $rawPub)) {
            $this->response->success = false;
            $this->response->code = "RESPONSE_INVALID";
            $this->response->message = "Ed25519 signature verification failed.";
            return [false, null, "RESPONSE_INVALID"];
        }

        $claims = json_decode($sp, true);
        $outerCopy = $outer;
        unset($outerCopy['verification']);
        $reqMeta = $claims['request'] ?? [];
        if (
            ($claims['type'] ?? '') !== 'legitauth.response.v3' ||
            ($claims['keyId'] ?? '') !== $kid ||
            (int)($claims['httpStatus'] ?? -1) !== $sc ||
            ($reqMeta['method'] ?? '') !== 'POST' ||
            ($reqMeta['path'] ?? '') !== $path ||
            ($reqMeta['nonce'] ?? '') !== $nonce ||
            ($reqMeta['bodySha256'] ?? '') !== $body_sha ||
            ($claims['response'] ?? null) != $outerCopy
        ) {
            $this->response->success = false;
            $this->response->code = "RESPONSE_INVALID";
            $this->response->message = "Signed claim mismatch.";
            return [false, null, "RESPONSE_INVALID"];
        }

        $this->server_epoch_ms = (int)(strtotime($claims['serverTime']) * 1000);
        $this->anchor_mono_ms = (int)(hrtime(true) / 1e6);
        $this->anchor_wall_ms = (int)(microtime(true) * 1000);

        $v = $claims['response'];
        $this->response->success = !empty($v['success']) && $sc < 400;
        $this->response->code = (string)($v['code'] ?? '');
        $this->response->message = (string)($v['message'] ?? '');
        return [$this->response->success, $v['data'] ?? [], $this->response->code];
    }

    public function init(): bool {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/initialize", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "version" => $this->version,
        ], false);
        if ($ok && is_array($d)) {
            $this->app_id = (string)($d['appId'] ?? '');
            $this->dev_message = (string)($d['devMessage'] ?? '');
            $this->server_version = (string)($d['version'] ?? '');
        }
        return $ok;
    }

    private function apply_user(array $d): void {
        $this->identity_id = (string)($d['identityId'] ?? '');
        $this->user_data->identity_id = $this->identity_id;
        $id = $d['identity'] ?? [];
        if (is_array($id)) {
            $t = $id['type'] ?? '';
            $uname = $t === 'user' ? ($id['name'] ?? '') : '';
            $lkey = ($id['licenseKey'] ?? '') ?: ($t === 'license' ? ($id['name'] ?? '') : '');
            $this->user_data->username = $uname ?: $lkey;
            $this->user_data->license_key = $lkey;
            $this->user_data->hwid = (string)($id['hwid'] ?? '');
            $this->user_data->ip = (string)($id['ipAddress'] ?? '');
            $this->user_data->plan = (string)($id['plan'] ?? 'Member');
            $this->user_data->rank = $this->user_data->plan ?: 'Member';
            $this->user_data->expires_at = !empty($id['expiry']) ? (string)$id['expiry'] : 'Lifetime';
        }
    }

    private function slot_of(string $kind, string $val): string {
        $norm = $kind === "user" ? strtolower(trim($val)) : trim($val);
        return hash('sha256', "{$kind}\n{$norm}");
    }

    private function store_path(string $key): string {
        return $this->storage_dir . DIRECTORY_SEPARATOR . hash('sha256', $key) . ".dat";
    }

    private function store_save(string $key, string $val): bool {
        $p = $this->store_path($key);
        if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') {
            $b64 = base64_encode($val);
            $ps = 'Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,\'CurrentUser\'))';
            $old = getenv("LA_IN");
            putenv("LA_IN={$b64}");
            $enc = @shell_exec("powershell -NoProfile -NonInteractive -Command \"{$ps}\"");
            putenv($old !== false ? "LA_IN={$old}" : "LA_IN");
            if (is_string($enc) && trim($enc) !== "") {
                return @file_put_contents($p, "DPAPI1:" . trim($enc), LOCK_EX) !== false;
            }
        }
        $ok = @file_put_contents($p, $val, LOCK_EX) !== false;
        @chmod($p, 0600);
        return $ok;
    }

    private function store_load(string $key): ?string {
        $p = $this->store_path($key);
        if (!file_exists($p)) return null;
        $raw = (string)@file_get_contents($p);
        if (strpos($raw, "DPAPI1:") === 0) {
            if (strtoupper(substr(PHP_OS, 0, 3)) !== 'WIN') return null;
            $ps = 'Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,\'CurrentUser\'))';
            $old = getenv("LA_IN");
            putenv("LA_IN=" . trim(substr($raw, 7)));
            $dec = @shell_exec("powershell -NoProfile -NonInteractive -Command \"{$ps}\"");
            putenv($old !== false ? "LA_IN={$old}" : "LA_IN");
            return is_string($dec) ? $dec : null;
        }
        return $raw;
    }

    private function auth_core(string $kind, string $username = "", string $password = "", string $key = ""): bool {
        if ($this->token !== "" || $this->offline_session) $this->logout();
        [$ok, $ch, $code] = $this->send_signed(self::API_PREFIX . "/challenge", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "installationPublicKey" => $this->client_pem,
        ], false);
        if (!$ok || !is_array($ch)) {
            if ($code === "NETWORK_ERROR" && $kind !== "register") {
                return $this->try_offline_login($kind, $username, $password, $key);
            }
            return false;
        }

        $opRaw = json_encode([
            "type" => $kind === "license" ? "license" : "user",
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "version" => $this->version,
            "hwid" => $this->get_hwid(),
            "pc_name" => gethostname() ?: "PHPHost",
            "username" => $username,
            "password" => $password,
            "license_key" => $key,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        $proof = json_encode(["challenge" => $ch['payload'], "operation" => $opRaw], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $sig = base64_encode(sodium_crypto_sign_detached($proof, $this->client_sk));
        $route = $kind === "register" ? (self::API_PREFIX . "/register") : (self::API_PREFIX . "/login");

        [$ok2, $d] = $this->send_signed($route, [
            "challengeId" => $ch['challengeId'],
            "operationPayload" => $opRaw,
            "signature" => $sig,
        ], false);
        if (!$ok2 || !is_array($d)) return false;

        $this->token = (string)($d['token'] ?? '');
        $this->session_id = (string)($d['sessionId'] ?? '');
        $this->app_id = (string)($d['application'] ?? $this->app_id);
        $this->dev_message = (string)($d['devMessage'] ?? '');
        $this->server_version = (string)($d['appVersion'] ?? '');
        $this->deadline_ms = (int)(strtotime($d['accessDeadline']) * 1000);
        $this->apply_user($d);
        $this->identity_snapshot = ["identityId" => $this->identity_id, "identity" => ($d['identity'] ?? [])];

        $ck = $kind === "license" ? "license" : "user";
        $sec = $ck === "user" ? $password : $key;
        $salt = random_bytes(16);
        $this->cred_kind = $ck;
        $this->cred_salt = base64_encode($salt);
        $this->cred_verifier = base64_encode(hash_pbkdf2('sha256', $sec, $salt, 120000, 32, true));
        $this->slot = $this->slot_of($ck, $ck === "user" ? $username : $key);
        $this->offline_session = false;
        return true;
    }

    public function login(string $username, string $password): bool { return $this->auth_core("user", $username, $password); }
    public function license(string $key): bool { return $this->auth_core("license", "", "", $key); }
    public function register(string $username, string $password, string $key): bool { return $this->auth_core("register", $username, $password, $key); }

    public function check_session(): bool {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/session/check", [], true);
        if ($ok && is_array($d)) {
            $this->deadline_ms = (int)(strtotime($d['accessDeadline']) * 1000);
            $this->apply_user($d);
        }
        return $ok;
    }

    public function get_var(string $name): ?string {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/data/get", ["name" => $name], true);
        return ($ok && is_array($d)) ? ($d['value'] ?? "") : null;
    }

    public function get_metadata(?string $key = null) {
        $body = $key !== null && $key !== "" ? ["key" => $key] : [];
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/metadata/get", $body, true);
        if (!$ok || !is_array($d)) return null;
        return ($key !== null && $key !== "") ? ($d['value'] ?? null) : ($d['items'] ?? []);
    }

    public function get_flag(string $key, bool $defaultVal = false): bool {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/flags/check", ["key" => $key], true);
        return ($ok && is_array($d) && array_key_exists('enabled', $d)) ? (bool)$d['enabled'] : $defaultVal;
    }

    public function check_flag(string $key, bool $defaultVal = false): bool {
        return $this->get_flag($key, $defaultVal);
    }

    public function get_script(string $name): ?array {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/scripts/get", ["name" => $name], true);
        if (!$ok || !is_array($d)) return null;
        $sp = (string)($d['signedPayload'] ?? '');
        $sig = base64_decode((string)($d['signature'] ?? ''), true);
        $claims = json_decode($sp, true);
        $kid = $claims['keyId'] ?? '';
        $rawPub = $this->response_keys[$kid] ?? null;
        if (!is_array($claims) || !$rawPub || $sig === false || !sodium_crypto_sign_verify_detached($sig, $sp, $rawPub)) {
            $this->response->success = false; $this->response->code = "SCRIPT_INVALID"; $this->response->message = "Signed script verification failed.";
            return null;
        }
        $content = (string)($d['content'] ?? '');
        $sha = hash('sha256', $content);
        if (($claims['type'] ?? '') !== 'legitauth.script.v1' || ($claims['name'] ?? '') !== $name || ($claims['sha256'] ?? '') !== $sha || ($this->app_id !== '' && ($claims['appId'] ?? '') !== $this->app_id)) {
            $this->response->success = false; $this->response->code = "SCRIPT_INVALID"; $this->response->message = "Signed script claim mismatch.";
            return null;
        }
        return ["name" => $claims['name'], "runtime" => $claims['runtime'] ?? ($d['runtime'] ?? 'text'), "content" => $content, "sha256" => $sha];
    }

    public function change_password(string $current_password, string $new_password): bool {
        [$ok] = $this->send_signed(self::API_PREFIX . "/account/password", [
            "currentPassword" => $current_password, "newPassword" => $new_password,
        ], true);
        if ($ok && $this->cred_kind === "user") {
            $salt = random_bytes(16);
            $this->cred_salt = base64_encode($salt);
            $this->cred_verifier = base64_encode(hash_pbkdf2('sha256', $new_password, $salt, 120000, 32, true));
        }
        return $ok;
    }

    public function check_update(): ?array {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/update/check", [
            "owner_id" => $this->owner_id, "secret" => $this->secret,
            "app_name" => $this->name, "version" => $this->version,
        ], false);
        return ($ok && is_array($d)) ? $d : null;
    }

    public function device_start(): ?array {
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/device/start", [
            "owner_id" => $this->owner_id, "secret" => $this->secret,
            "app_name" => $this->name, "hwid" => $this->get_hwid(), "installationPublicKey" => $this->client_pem,
        ], false);
        return ($ok && is_array($d)) ? $d : null;
    }

    public function device_poll(string $device_code): bool {
        $proof = json_encode(["action" => "devicePoll", "deviceCode" => $device_code], JSON_UNESCAPED_SLASHES);
        $sig = base64_encode(sodium_crypto_sign_detached($proof, $this->client_sk));
        [$ok, $d] = $this->send_signed(self::API_PREFIX . "/device/poll", [
            "deviceCode" => $device_code, "signature" => $sig,
        ], false);
        if ($ok && is_array($d) && ($d['status'] ?? '') === 'approved' && !empty($d['token'])) {
            $this->token = (string)$d['token'];
            $this->session_id = (string)($d['sessionId'] ?? '');
            $this->app_id = (string)($d['application'] ?? $this->app_id);
            $this->dev_message = (string)($d['devMessage'] ?? '');
            $this->server_version = (string)($d['appVersion'] ?? '');
            $this->deadline_ms = (int)(strtotime($d['accessDeadline']) * 1000);
            $this->apply_user($d);
            $this->identity_snapshot = ["identityId" => $this->identity_id, "identity" => ($d['identity'] ?? [])];
            $this->offline_session = false;
            return true;
        }
        return false;
    }

    public function save_credentials(string $username, string $password = ""): bool {
        return $this->store_save("{$this->storage_name}.credentials", json_encode(["username" => $username, "password" => $password]));
    }

    public function load_credentials(): ?array {
        $raw = $this->store_load("{$this->storage_name}.credentials");
        if ($raw === null) return null;
        $doc = json_decode($raw, true);
        return (is_array($doc) && !empty($doc['username'])) ? $doc : null;
    }

    public function save_offline(): bool {
        if ($this->token === "" || $this->cred_kind === "") return false;
        [$ok, $ch] = $this->send_signed(self::API_PREFIX . "/offline/challenge", [], true);
        if (!$ok || !is_array($ch)) return false;
        $op = json_encode(["action" => "offlinePermit", "sessionId" => $this->session_id], JSON_UNESCAPED_SLASHES);
        $proof = json_encode(["challenge" => $ch['payload'], "operation" => $op], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $sig = base64_encode(sodium_crypto_sign_detached($proof, $this->client_sk));
        [$ok2, $permit] = $this->send_signed(self::API_PREFIX . "/offline/permit", [
            "challengeId" => $ch['challengeId'], "signature" => $sig,
        ], true);
        if (!$ok2 || !is_array($permit)) return false;
        $rec = [
            "appId" => $this->app_id, "identityId" => $this->identity_id, "kind" => $this->cred_kind,
            "salt" => $this->cred_salt, "verifier" => $this->cred_verifier, "iterations" => 120000,
            "permit" => $permit, "trustedTime" => $this->trusted_now_ms(), "localTime" => (int)(microtime(true) * 1000),
            "user" => $this->identity_snapshot,
        ];
        if (!$this->valid_offline_record($rec)) return false;
        return $this->store_save("{$this->storage_name}.offline.{$this->slot}", json_encode($rec));
    }

    private function valid_offline_record(?array $rec): bool {
        if (!is_array($rec)) return false;
        $wall = (int)(microtime(true) * 1000);
        if ($wall < $this->anchor_wall_ms || $wall < (int)($rec['localTime'] ?? 0)) return false;
        $permit = $rec['permit'] ?? [];
        $sp = (string)($permit['signedPayload'] ?? '');
        $sig = base64_decode((string)($permit['signature'] ?? ''), true);
        $claims = json_decode($sp, true);
        $kid = $claims['keyId'] ?? '';
        $rawPub = $this->response_keys[$kid] ?? null;
        if (!is_array($claims) || !$rawPub || $sig === false || !sodium_crypto_sign_verify_detached($sig, $sp, $rawPub)) return false;
        $recNow = $this->server_epoch_ms ? $this->trusted_now_ms() : ((int)$rec['trustedTime'] + $wall - (int)$rec['localTime']);
        return ($claims['type'] ?? '') === 'legitauth.offline.v1'
            && ($claims['appId'] ?? '') === ($rec['appId'] ?? '')
            && ($claims['subjectId'] ?? '') === ($rec['identityId'] ?? '')
            && ($claims['installationKeyHash'] ?? '') === $this->install_hash
            && $recNow + 5000 >= (int)($claims['issuedAt'] ?? 0)
            && $recNow < (int)($claims['expiresAt'] ?? 0);
    }

    private function try_offline_login(string $kind, string $username, string $password, string $key): bool {
        $s = $this->slot_of($kind, $kind === "user" ? $username : $key);
        $raw = $this->store_load("{$this->storage_name}.offline.{$s}");
        if (!$raw) return false;
        $rec = json_decode($raw, true);
        if (!$this->valid_offline_record($rec)) return false;
        $sec = $kind === "user" ? $password : $key;
        $iters = !empty($rec['iterations']) ? (int)$rec['iterations'] : 60000;
        $actual = base64_encode(hash_pbkdf2('sha256', $sec, base64_decode((string)$rec['salt']), $iters, 32, true));
        if (!hash_equals((string)$rec['verifier'], $actual)) {
            $this->response->success = false; $this->response->code = "INVALID_CREDENTIALS"; $this->response->message = "Incorrect offline credentials.";
            return false;
        }
        $this->offline_record = $rec;
        $this->offline_session = true;
        if (is_array($rec['user'] ?? null)) $this->apply_user($rec['user']);
        $this->response->success = true; $this->response->code = "OFFLINE_ACCESS"; $this->response->message = "Signed in offline.";
        return true;
    }

    public function log(string $message): void {
        $this->send_signed(self::API_PREFIX . "/logs/add", ["message" => $message], true);
    }

    public function logout(): void {
        if ($this->token !== "") {
            $this->send_signed(self::API_PREFIX . "/session/logout", [], true);
        }
        $this->token = "";
        $this->session_id = "";
        $this->deadline_ms = 0;
        $this->offline_session = false;
        $this->user_data = new UserData();
    }
}
?>
