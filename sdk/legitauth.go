// ============================================================================
// 🛡️ LegitAuth Official Go (Golang) SDK (v2.5)
// Ultra-Fast • Cryptographic User Authentication & HWID Licensing
// Zero External Dependencies • Go 1.18+ • Cross-Platform (Windows/Linux/macOS)
// ============================================================================

package legitauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type UserData struct {
	Username  string `json:"username"`
	ExpiresAt string `json:"expires_at"`
	HWID      string `json:"hwid"`
	Rank      string `json:"rank"`
	IP        string `json:"ip"`
}

type AuthResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

type App struct {
	Name       string
	OwnerID    string
	Secret     string
	Version    string
	ApiURL     string
	UserData   UserData
	Response   AuthResponse
	httpClient *http.Client
}

// New creates and initializes a new LegitAuth application instance
func New(name, ownerID, secret, version string) *App {
	return &App{
		Name:    name,
		OwnerID: ownerID,
		Secret:  secret,
		Version: version,
		ApiURL:  "https://legitauth.site/api/client",
		Response: AuthResponse{
			Success: true,
			Message: "Initialized Successfully",
		},
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// GetHWID generates cross-platform hardware ID hash
func (a *App) GetHWID() string {
	var rawID string

	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("reg", "query", "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid").Output()
		if err == nil {
			lines := strings.Split(string(out), "\n")
			for _, line := range lines {
				if strings.Contains(line, "MachineGuid") {
					fields := strings.Fields(line)
					if len(fields) >= 3 {
						rawID = fields[len(fields)-1]
					}
				}
			}
		}
	case "linux":
		out, err := exec.Command("cat", "/etc/machine-id").Output()
		if err == nil {
			rawID = strings.TrimSpace(string(out))
		}
	case "darwin":
		out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err == nil {
			lines := strings.Split(string(out), "\n")
			for _, l := range lines {
				if strings.Contains(l, "IOPlatformUUID") {
					parts := strings.Split(l, "\"")
					if len(parts) >= 4 {
						rawID = parts[3]
					}
				}
			}
		}
	}

	if rawID == "" {
		rawID = "FALLBACK_GO_HWID_" + runtime.GOARCH
	}

	hasher := sha256.New()
	hasher.Write([]byte(rawID))
	return hex.EncodeToString(hasher.Sum(nil))
}

func (a *App) post(endpoint string, payload map[string]interface{}) bool {
	url := fmt.Sprintf("%s%s", strings.TrimRight(a.ApiURL, "/"), endpoint)
	jsonBody, err := json.Marshal(payload)
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: "Payload encoding error"}
		return false
	}

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonBody))
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: "Request build error"}
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LegitAuth-Go/2.5")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: "Network connection error"}
		return false
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: "Response read error"}
		return false
	}

	var resMap map[string]interface{}
	if err := json.Unmarshal(body, &resMap); err != nil {
		a.Response = AuthResponse{Success: false, Message: string(body)}
		return false
	}

	success, _ := resMap["success"].(bool)
	msg, _ := resMap["message"].(string)
	if msg == "" {
		msg, _ = resMap["detail"].(string)
	}

	a.Response = AuthResponse{Success: success, Message: msg}

	if success {
		if userBlock, ok := resMap["user"].(map[string]interface{}); ok {
			a.UserData.Username, _ = userBlock["username"].(string)
			a.UserData.ExpiresAt, _ = userBlock["expires_at"].(string)
			a.UserData.HWID, _ = userBlock["hwid"].(string)
			a.UserData.Rank, _ = userBlock["rank"].(string)
			a.UserData.IP, _ = userBlock["ip"].(string)
		}
		return true
	}

	return false
}

// Login authenticates user with username and password
func (a *App) Login(username, password string) bool {
	payload := map[string]interface{}{
		"owner_id": a.OwnerID,
		"secret":   a.Secret,
		"app_name": a.Name,
		"username": username,
		"password": password,
		"hwid":     a.GetHWID(),
	}
	return a.post("/login", payload)
}

// License authenticates using a license key directly
func (a *App) License(key string) bool {
	payload := map[string]interface{}{
		"owner_id":    a.OwnerID,
		"secret":      a.Secret,
		"app_name":    a.Name,
		"license_key": key,
		"hwid":        a.GetHWID(),
	}
	return a.post("/login", payload)
}

// Register registers a new user account with a license key
func (a *App) Register(username, password, key string) bool {
	payload := map[string]interface{}{
		"owner_id":    a.OwnerID,
		"secret":      a.Secret,
		"app_name":    a.Name,
		"username":    username,
		"password":    password,
		"license_key": key,
		"hwid":        a.GetHWID(),
	}
	return a.post("/register", payload)
}

// CheckSession verifies active session heartbeat
func (a *App) CheckSession() bool {
	payload := map[string]interface{}{
		"owner_id": a.OwnerID,
		"secret":   a.Secret,
		"app_name": a.Name,
		"username": a.UserData.Username,
		"hwid":     a.GetHWID(),
	}
	return a.post("/session-check", payload)
}

// Log sends event log telemetry to Creator Dashboard
func (a *App) Log(message string) {
	payload := map[string]interface{}{
		"owner_id": a.OwnerID,
		"secret":   a.Secret,
		"app_name": a.Name,
		"username": a.UserData.Username,
		"message":  message,
	}
	a.post("/log", payload)
}
