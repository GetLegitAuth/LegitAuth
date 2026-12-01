// ============================================================================
// 🛡️ LegitAuth Official Go (Golang) SDK (Ed25519 Cryptographic Edition)
// Zero External Modules • Go 1.18+ Stdlib crypto/ed25519 • Replay-Safe Nonces
// Signed Offline Permits • Remote Variables • Rolling Leases
// ============================================================================

package legitauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	pinnedKeyID     = "__LEGITAUTH_ED25519_KEY_ID__"
	pinnedPublicPEM = "__LEGITAUTH_ED25519_PUBLIC_PEM__"
	apiPrefix       = "/api/client/v3"
)

type UserData struct {
	Username   string `json:"username"`
	ExpiresAt  string `json:"expires_at"`
	HWID       string `json:"hwid"`
	Rank       string `json:"rank"`
	IP         string `json:"ip"`
	LicenseKey string `json:"license_key"`
	IdentityID string `json:"identity_id"`
	Plan       string `json:"plan"`
}

type AuthResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

type reqProofPayload struct {
	Type       string `json:"type"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	BodySha256 string `json:"bodySha256"`
	Nonce      string `json:"nonce"`
	Timestamp  string `json:"timestamp"`
	TokenHash  string `json:"tokenHash"`
}

type challengeProofPayload struct {
	Challenge string `json:"challenge"`
	Operation string `json:"operation"`
}

type App struct {
	Name          string
	OwnerID       string
	Secret        string
	Version       string
	ApiURL        string
	DevMessage    string
	ServerVersion string
	UserData      UserData
	Response      AuthResponse
	httpClient    *http.Client

	mu               sync.Mutex
	responseKeys     map[string]ed25519.PublicKey
	privKey          ed25519.PrivateKey
	pubPEM           string
	installHash      string
	storageDir       string
	storageName      string
	token            string
	sessionID        string
	identityID       string
	appID            string
	slot             string
	credKind         string
	credSalt         string
	credVerifier     string
	identitySnapshot map[string]interface{}
	offlineRecord    map[string]interface{}
	offlineSession   bool
	deadlineMs       int64
	serverEpochMs    int64
	anchorMono       time.Time
	anchorWallMs     int64
	heartbeatSec     float64
	jitterSec        float64
	AutoHeartbeat    bool
	hbStop           chan struct{}
	cachedHwid       string
}

func normalizeBaseURL(u string) string {
	clean := strings.TrimRight(strings.TrimSpace(u), "/")
	if clean == "" {
		clean = "https://legitauth.site"
	}
	clean = strings.TrimSuffix(clean, "/api/client/v3")
	clean = strings.TrimSuffix(clean, "/api/client")
	return clean
}

func sha256HexBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func keyIDFromPEM(pemStr string) (ed25519.PublicKey, string, bool) {
	blk, _ := pem.Decode([]byte(strings.ReplaceAll(pemStr, "\\n", "\n")))
	if blk == nil {
		return nil, "", false
	}
	pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, "", false
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return nil, "", false
	}
	return pub, sha256HexBytes(blk.Bytes), true
}

// New creates and initializes a new LegitAuth Ed25519 application instance
func New(name, ownerID, secret, version string) *App {
	base := "https://legitauth.site"
	home, _ := os.UserHomeDir()
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		home = la
	}
	dir := filepath.Join(home, ".legitauth", "v3")
	_ = os.MkdirAll(dir, 0o700)

	keys := make(map[string]ed25519.PublicKey)
	if !strings.HasPrefix(pinnedPublicPEM, "__LEGITAUTH") && strings.TrimSpace(pinnedPublicPEM) != "" {
		if pub, kid, ok := keyIDFromPEM(pinnedPublicPEM); ok {
			keys[kid] = pub
		}
	}

	app := &App{
		Name:          name,
		OwnerID:       ownerID,
		Secret:        secret,
		Version:       version,
		ApiURL:        base,
		Response:      AuthResponse{Success: true, Message: "Initialized Successfully", Code: "OK"},
		httpClient:    &http.Client{Timeout: 15 * time.Second},
		responseKeys:  keys,
		storageDir:    dir,
		heartbeatSec:  60.0,
		jitterSec:     5.0,
		AutoHeartbeat: true,
	}
	hwid := app.GetHWID()
	app.storageName = "legitauth.v3." + sha256HexBytes([]byte(fmt.Sprintf("%s\n%s\n%s\n%s", base, ownerID, name, hwid)))
	identKey := "legitauth.v3.identity." + sha256HexBytes([]byte(fmt.Sprintf("%s\n%s", base, hwid)))
	seedPath := filepath.Join(dir, sha256HexBytes([]byte(identKey))+".dat")
	var seed [32]byte
	if raw, err := os.ReadFile(seedPath); err == nil {
		if dec, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err2 == nil && len(dec) == 32 {
			copy(seed[:], dec)
		} else {
			_, _ = rand.Read(seed[:])
			_ = os.WriteFile(seedPath, []byte(base64.StdEncoding.EncodeToString(seed[:])), 0o600)
		}
	} else {
		_, _ = rand.Read(seed[:])
		_ = os.WriteFile(seedPath, []byte(base64.StdEncoding.EncodeToString(seed[:])), 0o600)
	}

	app.privKey = ed25519.NewKeyFromSeed(seed[:])
	pub := app.privKey.Public().(ed25519.PublicKey)
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	app.pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	app.installHash = sha256HexBytes(spki)
	return app
}

func (a *App) SetApiURL(u string) {
	a.ApiURL = normalizeBaseURL(u)
	a.storageName = "legitauth.v3." + sha256HexBytes([]byte(fmt.Sprintf("%s\n%s\n%s\n%s", a.ApiURL, a.OwnerID, a.Name, a.GetHWID())))
}

func (a *App) PinPublicKeyPEM(pemStr string) {
	if pub, kid, ok := keyIDFromPEM(pemStr); ok {
		a.responseKeys[kid] = pub
	}
}

func (a *App) GetHWID() string {
	if a.cachedHwid != "" {
		return a.cachedHwid
	}
	var parts []string
	switch runtime.GOOS {
	case "windows":
		if out, err := exec.Command("reg", "query", `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "MachineGuid") {
					fields := strings.Fields(line)
					if len(fields) >= 3 {
						parts = append(parts, fields[len(fields)-1])
						break
					}
				}
			}
		}
		if out, err := exec.Command("whoami", "/user").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "S-1-") {
					fields := strings.Fields(line)
					if len(fields) > 0 {
						parts = append(parts, strings.TrimSpace(fields[len(fields)-1]))
						break
					}
				}
			}
		}
		if out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			`$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; "$u|$b"`).Output(); err == nil {
			s := strings.TrimSpace(string(out))
			if s != "" && s != "|" {
				parts = append(parts, s)
			}
		}
	case "linux":
		if out, err := os.ReadFile("/etc/machine-id"); err == nil {
			parts = append(parts, strings.TrimSpace(string(out)))
		}
	case "darwin":
		if out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output(); err == nil {
			for _, l := range strings.Split(string(out), "\n") {
				if strings.Contains(l, "IOPlatformUUID") {
					p := strings.Split(l, "\"")
					if len(p) >= 4 {
						parts = append(parts, p[3])
						break
					}
				}
			}
		}
	}
	rawID := strings.Join(parts, "|")
	if rawID == "" {
		rawID = "FALLBACK_GO_HWID_" + runtime.GOARCH
	}
	a.cachedHwid = sha256HexBytes([]byte(rawID))
	return a.cachedHwid
}

func (a *App) trustedNowMs() int64 {
	if a.serverEpochMs == 0 {
		return time.Now().UnixMilli()
	}
	return a.serverEpochMs + time.Since(a.anchorMono).Milliseconds()
}

func (a *App) anchorClock(ms int64) {
	a.serverEpochMs = ms
	a.anchorMono = time.Now()
	a.anchorWallMs = time.Now().UnixMilli()
}

func (a *App) ensureServerKey() bool {
	if len(a.responseKeys) > 0 {
		return true
	}
	base := normalizeBaseURL(a.ApiURL)
	resp, err := a.httpClient.Get(base + apiPrefix + "/public-key")
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: "Unable to contact public-key endpoint", Code: "NETWORK_ERROR"}
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var doc struct {
		KeyID        string `json:"keyId"`
		PublicKeyPem string `json:"publicKeyPem"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return false
	}
	if pub, kid, ok := keyIDFromPEM(doc.PublicKeyPem); ok && kid == doc.KeyID {
		a.responseKeys[kid] = pub
		return true
	}
	a.Response = AuthResponse{Success: false, Message: "Invalid Ed25519 public key", Code: "RESPONSE_INVALID"}
	return false
}

func (a *App) sendSigned(path string, bodyObj interface{}, authenticated bool) (bool, map[string]interface{}, string) {
	if !a.ensureServerKey() {
		return false, nil, a.Response.Code
	}
	bodyBytes, _ := json.Marshal(bodyObj)
	if bodyObj == nil {
		bodyBytes = []byte("{}")
	}
	bodySha := sha256HexBytes(bodyBytes)
	nb := make([]byte, 24)
	_, _ = rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	ts := fmt.Sprintf("%d", a.trustedNowMs())

	base := normalizeBaseURL(a.ApiURL)
	req, err := http.NewRequest("POST", base+path, bytes.NewReader(bodyBytes))
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: err.Error(), Code: "NETWORK_ERROR"}
		return false, nil, "NETWORK_ERROR"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "LegitAuth-Go/3.0")
	req.Header.Set("X-LegitAuth-Nonce", nonce)

	if authenticated {
		if a.token == "" {
			a.Response = AuthResponse{Success: false, Message: "Sign in first", Code: "NOT_SIGNED_IN"}
			return false, nil, "NOT_SIGNED_IN"
		}
		proofBytes, _ := json.Marshal(reqProofPayload{
			Type: "legitauth.request.v3", Method: "POST", Path: path,
			BodySha256: bodySha, Nonce: nonce, Timestamp: ts, TokenHash: sha256HexBytes([]byte(a.token)),
		})
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(a.privKey, proofBytes))
		req.Header.Set("Authorization", "Bearer "+a.token)
		req.Header.Set("X-LegitAuth-Timestamp", ts)
		req.Header.Set("X-LegitAuth-Signature", sig)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		a.Response = AuthResponse{Success: false, Message: "Network connection error", Code: "NETWORK_ERROR"}
		return false, nil, "NETWORK_ERROR"
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)

	var outer map[string]interface{}
	if err := json.Unmarshal(raw, &outer); err != nil {
		a.Response = AuthResponse{Success: false, Message: "Non-JSON server response", Code: "RESPONSE_INVALID"}
		return false, nil, "RESPONSE_INVALID"
	}
	ver, _ := outer["verification"].(map[string]interface{})
	if ver == nil {
		a.Response = AuthResponse{Success: false, Message: "Missing Ed25519 verification", Code: "RESPONSE_INVALID"}
		return false, nil, "RESPONSE_INVALID"
	}
	keyID, _ := ver["keyId"].(string)
	signedPayload, _ := ver["signedPayload"].(string)
	sigB64, _ := ver["signature"].(string)
	pub := a.responseKeys[keyID]
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if pub == nil || err != nil || !ed25519.Verify(pub, []byte(signedPayload), sigBytes) {
		a.Response = AuthResponse{Success: false, Message: "Ed25519 signature verification failed", Code: "RESPONSE_INVALID"}
		return false, nil, "RESPONSE_INVALID"
	}

	var claims map[string]interface{}
	if err := json.Unmarshal([]byte(signedPayload), &claims); err != nil {
		a.Response = AuthResponse{Success: false, Message: "Corrupt signed payload", Code: "RESPONSE_INVALID"}
		return false, nil, "RESPONSE_INVALID"
	}
	outerCopy := make(map[string]interface{})
	for k, v := range outer {
		if k != "verification" {
			outerCopy[k] = v
		}
	}
	reqMeta, _ := claims["request"].(map[string]interface{})
	sResp, _ := claims["response"].(map[string]interface{})
	httpSt, _ := claims["httpStatus"].(float64)
	if claims["type"] != "legitauth.response.v3" || claims["keyId"] != keyID || int(httpSt) != resp.StatusCode ||
		reqMeta == nil || reqMeta["method"] != "POST" || reqMeta["path"] != path || reqMeta["nonce"] != nonce ||
		reqMeta["bodySha256"] != bodySha || sResp == nil || !reflect.DeepEqual(sResp, outerCopy) {
		a.Response = AuthResponse{Success: false, Message: "Signed response mismatch", Code: "RESPONSE_INVALID"}
		return false, nil, "RESPONSE_INVALID"
	}

	if stStr, ok := claims["serverTime"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, stStr); err == nil {
			a.anchorClock(t.UnixMilli())
		}
	}
	okFlag, _ := sResp["success"].(bool)
	codeStr, _ := sResp["code"].(string)
	msgStr, _ := sResp["message"].(string)
	dataMap, _ := sResp["data"].(map[string]interface{})
	if !okFlag || resp.StatusCode >= 400 {
		a.Response = AuthResponse{Success: false, Message: msgStr, Code: codeStr}
		return false, dataMap, codeStr
	}
	a.Response = AuthResponse{Success: true, Message: msgStr, Code: codeStr}
	return true, dataMap, codeStr
}

func (a *App) Init() bool {
	ok, data, _ := a.sendSigned(apiPrefix+"/initialize", map[string]string{
		"owner_id": a.OwnerID, "secret": a.Secret, "app_name": a.Name, "version": a.Version,
	}, false)
	if ok && data != nil {
		a.appID, _ = data["appId"].(string)
		a.DevMessage, _ = data["devMessage"].(string)
		a.ServerVersion, _ = data["version"].(string)
	}
	return ok
}

func (a *App) applyUser(d map[string]interface{}) {
	a.identityID, _ = d["identityId"].(string)
	a.UserData.IdentityID = a.identityID
	if id, ok := d["identity"].(map[string]interface{}); ok {
		t, _ := id["type"].(string)
		name, _ := id["name"].(string)
		lkey, _ := id["licenseKey"].(string)
		if lkey == "" && t == "license" {
			lkey = name
		}
		if t == "user" && name != "" {
			a.UserData.Username = name
		} else {
			a.UserData.Username = lkey
		}
		a.UserData.LicenseKey = lkey
		a.UserData.HWID, _ = id["hwid"].(string)
		a.UserData.IP, _ = id["ipAddress"].(string)
		a.UserData.Plan, _ = id["plan"].(string)
		a.UserData.Rank = a.UserData.Plan
		if exp, ok := id["expiry"].(string); ok && exp != "" {
			a.UserData.ExpiresAt = exp
		} else {
			a.UserData.ExpiresAt = "Lifetime"
		}
	}
}

func pbkdf2Sha256B64Iters(secret string, salt []byte, iterations int) string {
	rounds := iterations
	if rounds <= 0 {
		rounds = 120000
	}
	prf := func(k, d []byte) []byte {
		m := hmac.New(sha256.New, k)
		m.Write(d)
		return m.Sum(nil)
	}
	blk := append(append([]byte{}, salt...), 0, 0, 0, 1)
	u := prf([]byte(secret), blk)
	acc := append([]byte{}, u...)
	for i := 1; i < rounds; i++ {
		u = prf([]byte(secret), u)
		for j := range acc {
			acc[j] ^= u[j]
		}
	}
	return base64.StdEncoding.EncodeToString(acc)
}

func pbkdf2Sha256B64(secret string, salt []byte) string {
	return pbkdf2Sha256B64Iters(secret, salt, 120000)
}

func (a *App) authCore(kind, username, password, key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" || a.offlineSession {
		a.logoutLocked()
	}
	ok, ch, code := a.sendSigned(apiPrefix+"/challenge", map[string]string{
		"owner_id": a.OwnerID, "secret": a.Secret, "app_name": a.Name, "installationPublicKey": a.pubPEM,
	}, false)
	if !ok {
		if code == "NETWORK_ERROR" && kind != "register" {
			return a.tryOfflineLogin(kind, username, password, key)
		}
		return false
	}

	opType := "user"
	if kind == "license" {
		opType = "license"
	}
	host, _ := os.Hostname()
	opBytes, _ := json.Marshal(map[string]string{
		"type": opType, "owner_id": a.OwnerID, "secret": a.Secret, "app_name": a.Name,
		"version": a.Version, "hwid": a.GetHWID(), "pc_name": host,
		"username": username, "password": password, "license_key": key,
	})
	opRaw := string(opBytes)
	chPayload, _ := ch["payload"].(string)
	chID, _ := ch["challengeId"].(string)
	proofBytes, _ := json.Marshal(challengeProofPayload{Challenge: chPayload, Operation: opRaw})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(a.privKey, proofBytes))

	route := apiPrefix + "/login"
	if kind == "register" {
		route = apiPrefix + "/register"
	}
	ok2, data, _ := a.sendSigned(route, map[string]string{
		"challengeId": chID, "operationPayload": opRaw, "signature": sig,
	}, false)
	if !ok2 || data == nil {
		return false
	}

	a.token, _ = data["token"].(string)
	a.sessionID, _ = data["sessionId"].(string)
	a.appID, _ = data["application"].(string)
	a.DevMessage, _ = data["devMessage"].(string)
	a.ServerVersion, _ = data["appVersion"].(string)
	if dlStr, ok := data["accessDeadline"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, dlStr); err == nil {
			a.deadlineMs = t.UnixMilli()
		}
	}
	a.applyUser(data)
	a.identitySnapshot = map[string]interface{}{"identityId": a.identityID, "identity": data["identity"]}

	ck := "user"
	sec := password
	val := strings.ToLower(strings.TrimSpace(username))
	if kind == "license" {
		ck = "license"
		sec = key
		val = strings.TrimSpace(key)
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	a.credKind = ck
	a.credSalt = base64.StdEncoding.EncodeToString(salt)
	a.credVerifier = pbkdf2Sha256B64Iters(sec, salt, 120000)
	a.slot = sha256HexBytes([]byte(ck + "\n" + val))
	if hb, ok := data["heartbeatSeconds"].(float64); ok && hb >= 5 && hb <= 3600 {
		a.heartbeatSec = hb
	}
	if jt, ok := data["jitterSeconds"].(float64); ok && jt >= 0 && jt <= 15 {
		a.jitterSec = jt
	}
	a.offlineSession = false
	a.startHeartbeatLocked()
	return true
}

func (a *App) Login(username, password string) bool          { return a.authCore("user", username, password, "") }
func (a *App) License(key string) bool                       { return a.authCore("license", "", "", key) }
func (a *App) Register(username, password, key string) bool  { return a.authCore("register", username, password, key) }

func (a *App) HasAccess() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && a.deadlineMs > a.trustedNowMs() {
		return true
	}
	return a.offlineSession && a.validOfflineRecord(a.offlineRecord)
}

func (a *App) startHeartbeatLocked() {
	if !a.AutoHeartbeat || a.token == "" || a.hbStop != nil {
		return
	}
	stop := make(chan struct{})
	a.hbStop = stop
	go func() {
		for {
			rb := make([]byte, 2)
			_, _ = rand.Read(rb)
			frac := (float64((uint16(rb[0])<<8|uint16(rb[1]))%2000) / 1000.0) - 1.0
			waitS := a.heartbeatSec + frac*a.jitterSec
			if waitS < 5.0 {
				waitS = 5.0
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(waitS * float64(time.Second))):
				if !a.CheckSession() {
					return
				}
			}
		}
	}()
}

func (a *App) stopHeartbeatLocked() {
	if a.hbStop != nil {
		close(a.hbStop)
		a.hbStop = nil
	}
}

func (a *App) CheckSession() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/session/check", map[string]string{}, true)
	if ok && data != nil {
		if dlStr, ok2 := data["accessDeadline"].(string); ok2 {
			if t, err := time.Parse(time.RFC3339Nano, dlStr); err == nil {
				a.deadlineMs = t.UnixMilli()
			}
		}
		a.applyUser(data)
	}
	return ok
}

func (a *App) GetVariable(name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/data/get", map[string]string{"name": name}, true)
	if ok && data != nil {
		v, _ := data["value"].(string)
		return v
	}
	return ""
}

func (a *App) GetMetadata(key string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/metadata/get", map[string]string{"key": key}, true)
	if ok && data != nil {
		v, _ := data["value"].(string)
		return v
	}
	return ""
}

func (a *App) GetFlag(key string, defaultVal bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/flags/check", map[string]string{"key": key}, true)
	if ok && data != nil {
		if en, ok2 := data["enabled"].(bool); ok2 {
			return en
		}
	}
	return defaultVal
}

func (a *App) CheckFlag(key string, defaultVal bool) bool { return a.GetFlag(key, defaultVal) }

func (a *App) GetSignedScript(name string) (string, string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/scripts/get", map[string]string{"name": name}, true)
	if !ok || data == nil {
		return "", "", false
	}
	sp, _ := data["signedPayload"].(string)
	sigB64, _ := data["signature"].(string)
	var claims map[string]interface{}
	if json.Unmarshal([]byte(sp), &claims) != nil {
		a.Response = AuthResponse{Success: false, Message: "Invalid script payload", Code: "SCRIPT_INVALID"}
		return "", "", false
	}
	kid, _ := claims["keyId"].(string)
	pub := a.responseKeys[kid]
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if pub == nil || err != nil || !ed25519.Verify(pub, []byte(sp), sig) {
		a.Response = AuthResponse{Success: false, Message: "Signed script verification failed", Code: "SCRIPT_INVALID"}
		return "", "", false
	}
	content, _ := data["content"].(string)
	csha := sha256HexBytes([]byte(content))
	cApp, _ := claims["appId"].(string)
	if claims["type"] != "legitauth.script.v1" || claims["name"] != name || claims["sha256"] != csha || (a.appID != "" && cApp != a.appID) {
		a.Response = AuthResponse{Success: false, Message: "Signed script claim mismatch", Code: "SCRIPT_INVALID"}
		return "", "", false
	}
	rt, _ := claims["runtime"].(string)
	if rt == "" {
		rt, _ = data["runtime"].(string)
	}
	return content, rt, true
}

func (a *App) ChangePassword(currentPassword, newPassword string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, _, _ := a.sendSigned(apiPrefix+"/account/password", map[string]string{
		"currentPassword": currentPassword, "newPassword": newPassword,
	}, true)
	if ok && a.credKind == "user" {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		a.credSalt = base64.StdEncoding.EncodeToString(salt)
		a.credVerifier = pbkdf2Sha256B64Iters(newPassword, salt, 120000)
	}
	return ok
}

func (a *App) CheckUpdate() (map[string]interface{}, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/update/check", map[string]string{
		"owner_id": a.OwnerID, "secret": a.Secret, "app_name": a.Name, "version": a.Version,
	}, false)
	return data, ok
}

func (a *App) DeviceStart() (map[string]interface{}, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ok, data, _ := a.sendSigned(apiPrefix+"/device/start", map[string]string{
		"owner_id": a.OwnerID, "secret": a.Secret, "app_name": a.Name,
		"hwid": a.GetHWID(), "installationPublicKey": a.pubPEM,
	}, false)
	return data, ok
}

func (a *App) DevicePoll(deviceCode string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	proofBytes, _ := json.Marshal(struct {
		Action     string `json:"action"`
		DeviceCode string `json:"deviceCode"`
	}{Action: "devicePoll", DeviceCode: deviceCode})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(a.privKey, proofBytes))
	ok, data, _ := a.sendSigned(apiPrefix+"/device/poll", map[string]string{
		"deviceCode": deviceCode, "signature": sig,
	}, false)
	if ok && data != nil && data["status"] == "approved" {
		tok, _ := data["token"].(string)
		if tok != "" {
			a.token = tok
			a.sessionID, _ = data["sessionId"].(string)
			a.appID, _ = data["application"].(string)
			a.DevMessage, _ = data["devMessage"].(string)
			a.ServerVersion, _ = data["appVersion"].(string)
			if dlStr, ok2 := data["accessDeadline"].(string); ok2 {
				if t, err := time.Parse(time.RFC3339Nano, dlStr); err == nil {
					a.deadlineMs = t.UnixMilli()
				}
			}
			a.applyUser(data)
			a.identitySnapshot = map[string]interface{}{"identityId": a.identityID, "identity": data["identity"]}
			a.offlineSession = false
			a.startHeartbeatLocked()
			return true
		}
	}
	return false
}

func (a *App) SaveCredentials(username, password string) bool {
	raw, _ := json.Marshal(map[string]string{"username": username, "password": password})
	path := filepath.Join(a.storageDir, sha256HexBytes([]byte(a.storageName+".credentials"))+".dat")
	if runtime.GOOS == "windows" {
		b64In := base64.StdEncoding.EncodeToString(raw)
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			`Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'))`)
		cmd.Env = append(os.Environ(), "LA_IN="+b64In)
		if out, err := cmd.Output(); err == nil {
			enc := strings.TrimSpace(string(out))
			if enc != "" {
				return os.WriteFile(path, []byte("DPAPI1:"+enc), 0o600) == nil
			}
		}
	}
	return os.WriteFile(path, raw, 0o600) == nil
}

func (a *App) LoadCredentials() (string, string, bool) {
	path := filepath.Join(a.storageDir, sha256HexBytes([]byte(a.storageName+".credentials"))+".dat")
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	text := string(rawBytes)
	if strings.HasPrefix(text, "DPAPI1:") {
		if runtime.GOOS != "windows" {
			return "", "", false
		}
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			`Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))`)
		cmd.Env = append(os.Environ(), "LA_IN="+strings.TrimSpace(strings.TrimPrefix(text, "DPAPI1:")))
		out, err2 := cmd.Output()
		if err2 != nil {
			return "", "", false
		}
		text = string(out)
	}
	var doc map[string]string
	if json.Unmarshal([]byte(text), &doc) != nil || doc["username"] == "" {
		return "", "", false
	}
	return doc["username"], doc["password"], true
}

func (a *App) validOfflineRecord(rec map[string]interface{}) bool {
	if rec == nil {
		return false
	}
	nowWall := time.Now().UnixMilli()
	locT, _ := rec["localTime"].(float64)
	if nowWall < a.anchorWallMs || nowWall < int64(locT) {
		return false
	}
	permit, _ := rec["permit"].(map[string]interface{})
	if permit == nil {
		return false
	}
	sp, _ := permit["signedPayload"].(string)
	sigB64, _ := permit["signature"].(string)
	var claims map[string]interface{}
	if json.Unmarshal([]byte(sp), &claims) != nil {
		return false
	}
	kid, _ := claims["keyId"].(string)
	pub := a.responseKeys[kid]
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if pub == nil || err != nil || !ed25519.Verify(pub, []byte(sp), sig) {
		return false
	}
	trT, _ := rec["trustedTime"].(float64)
	recNow := a.trustedNowMs()
	if a.serverEpochMs == 0 {
		recNow = int64(trT) + nowWall - int64(locT)
	}
	issued, _ := claims["issuedAt"].(float64)
	expires, _ := claims["expiresAt"].(float64)
	return claims["type"] == "legitauth.offline.v1" &&
		claims["appId"] == rec["appId"] &&
		claims["subjectId"] == rec["identityId"] &&
		claims["installationKeyHash"] == a.installHash &&
		recNow+5000 >= int64(issued) &&
		recNow < int64(expires) &&
		(int64(expires)-int64(issued)) <= 2592000000
}

func (a *App) SaveOfflineAccess() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token == "" || a.credKind == "" {
		return false
	}
	ok, ch, _ := a.sendSigned(apiPrefix+"/offline/challenge", map[string]string{}, true)
	if !ok {
		return false
	}
	opBytes, _ := json.Marshal(struct {
		Action    string `json:"action"`
		SessionID string `json:"sessionId"`
	}{Action: "offlinePermit", SessionID: a.sessionID})
	chPayload, _ := ch["payload"].(string)
	chID, _ := ch["challengeId"].(string)
	proofBytes, _ := json.Marshal(challengeProofPayload{Challenge: chPayload, Operation: string(opBytes)})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(a.privKey, proofBytes))
	ok2, permitData, _ := a.sendSigned(apiPrefix+"/offline/permit", map[string]string{"challengeId": chID, "signature": sig}, true)
	if !ok2 {
		return false
	}
	rec := map[string]interface{}{
		"appId": a.appID, "identityId": a.identityID, "kind": a.credKind,
		"salt": a.credSalt, "verifier": a.credVerifier, "iterations": 120000, "permit": permitData,
		"trustedTime": a.trustedNowMs(), "localTime": time.Now().UnixMilli(), "user": a.identitySnapshot,
	}
	if !a.validOfflineRecord(rec) {
		return false
	}
	raw, _ := json.Marshal(rec)
	path := filepath.Join(a.storageDir, sha256HexBytes([]byte(a.storageName+".offline."+a.slot))+".dat")
	return os.WriteFile(path, raw, 0o600) == nil
}

func (a *App) tryOfflineLogin(kind, username, password, key string) bool {
	val := strings.ToLower(strings.TrimSpace(username))
	sec := password
	if kind == "license" {
		val = strings.TrimSpace(key)
		sec = key
	}
	slot := sha256HexBytes([]byte(kind + "\n" + val))
	path := filepath.Join(a.storageDir, sha256HexBytes([]byte(a.storageName+".offline."+slot))+".dat")
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var rec map[string]interface{}
	if json.Unmarshal(raw, &rec) != nil || !a.validOfflineRecord(rec) {
		return false
	}
	saltB64, _ := rec["salt"].(string)
	salt, _ := base64.StdEncoding.DecodeString(saltB64)
	iters := 60000
	if iv, ok := rec["iterations"].(float64); ok && iv > 0 {
		iters = int(iv)
	}
	if pbkdf2Sha256B64Iters(sec, salt, iters) != rec["verifier"] {
		a.Response = AuthResponse{Success: false, Message: "Incorrect offline credentials", Code: "INVALID_CREDENTIALS"}
		return false
	}
	a.offlineRecord = rec
	a.offlineSession = true
	if u, ok := rec["user"].(map[string]interface{}); ok {
		a.applyUser(u)
	}
	a.Response = AuthResponse{Success: true, Message: "Signed in offline", Code: "OFFLINE_ACCESS"}
	return true
}

func (a *App) Log(message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _, _ = a.sendSigned(apiPrefix+"/logs/add", map[string]string{"message": message}, true)
}

func (a *App) Logout() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.logoutLocked()
}

func (a *App) logoutLocked() {
	a.stopHeartbeatLocked()
	if a.token != "" {
		_, _, _ = a.sendSigned(apiPrefix+"/session/logout", map[string]string{}, true)
	}
	a.token = ""
	a.sessionID = ""
	a.deadlineMs = 0
	a.offlineSession = false
	a.UserData = UserData{}
}
