<?php
/**
 * ============================================================================
 * 🛡️ LegitAuth Official PHP SDK (v2.5)
 * Secure Web Application & API Licensing Engine • HWID Lock
 * Compatible with PHP 7.4 to 8.3+ • Zero Composer Dependencies
 * ============================================================================
 */

class UserData {
    public string $username = "";
    public string $expires_at = "";
    public string $hwid = "";
    public string $rank = "Member";
    public string $ip = "";
}

class AuthResponse {
    public bool $success = false;
    public string $message = "";
}

class LegitAuthApp {
    public string $name;
    public string $owner_id;
    public string $secret;
    public string $version;
    public string $api_url;
    public UserData $user_data;
    public AuthResponse $response;

    public function __construct(string $name, string $owner_id, string $secret, string $version = "1.0.0", string $api_url = "https://legitauth.site/api/client") {
        $this->name = $name;
        $this->owner_id = $owner_id;
        $this->secret = $secret;
        $this->version = $version;
        $this->api_url = rtrim($api_url, "/");
        $this->user_data = new UserData();
        $this->response = new AuthResponse();
        $this->response->success = true;
        $this->response->message = "Initialized Successfully";
    }

    public function get_hwid(): string {
        $raw = "";
        if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN') {
            @exec('reg query "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid 2>&1', $out);
            foreach ($out as $line) {
                if (strpos($line, 'MachineGuid') !== false) {
                    $parts = preg_split('/\s+/', trim($line));
                    $raw = end($parts);
                    break;
                }
            }
        } else {
            if (file_exists('/etc/machine-id')) {
                $raw = trim(@file_get_contents('/etc/machine-id'));
            }
        }

        if (empty($raw)) {
            $raw = $_SERVER['HTTP_USER_AGENT'] ?? 'PHP_WEB_CLIENT_HWID_' . gethostname();
        }

        return hash('sha256', $raw);
    }

    private function post(string $endpoint, array $payload): bool {
        $url = $this->api_url . $endpoint;
        $ch = curl_init($url);
        $json = json_encode($payload);

        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $json,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 12,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/json',
                'User-Agent: LegitAuth-PHP/2.5'
            ]
        ]);

        $res = curl_exec($ch);
        $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        if ($err || !$res) {
            $this->response->success = false;
            $this->response->message = "Network Connection Error: " . ($err ?: "Empty response");
            return false;
        }

        $data = json_decode($res, true);
        $success = !empty($data['success']);
        $msg = $data['message'] ?? ($data['detail'] ?? ($data['error'] ?? "Server response code: $http_code"));

        $this->response->success = $success;
        $this->response->message = $msg;

        if ($success) {
            if (!empty($data['user'])) {
                $u = $data['user'];
                $this->user_data->username = $u['username'] ?? ($payload['username'] ?? "");
                $this->user_data->expires_at = $u['expires_at'] ?? "Lifetime";
                $this->user_data->hwid = $u['hwid'] ?? "";
                $this->user_data->rank = $u['rank'] ?? "Member";
                $this->user_data->ip = $u['ip'] ?? "";
            }
            return true;
        }

        return false;
    }

    public function login(string $username, string $password): bool {
        return $this->post("/login", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "username" => $username,
            "password" => $password,
            "hwid" => $this->get_hwid()
        ]);
    }

    public function license(string $key): bool {
        return $this->post("/login", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "license_key" => $key,
            "hwid" => $this->get_hwid()
        ]);
    }

    public function register(string $username, string $password, string $key): bool {
        return $this->post("/register", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "username" => $username,
            "password" => $password,
            "license_key" => $key,
            "hwid" => $this->get_hwid()
        ]);
    }

    public function check_session(): bool {
        return $this->post("/session-check", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "username" => $this->user_data->username,
            "hwid" => $this->get_hwid()
        ]);
    }

    public function log(string $message): void {
        $this->post("/log", [
            "owner_id" => $this->owner_id,
            "secret" => $this->secret,
            "app_name" => $this->name,
            "username" => $this->user_data->username,
            "message" => $message
        ]);
    }
}
?>
