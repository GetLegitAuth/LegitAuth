# ============================================================================
# 🛡️ LegitAuth Official Ruby SDK (Ed25519 Cryptographic Edition)
# Pure Ruby RFC 8032 Ed25519 • Zero External Gems • Replay-Safe Nonces
# Rolling Leases • Remote Variables • Compatible with Ruby 2.7+
# ============================================================================

require 'net/http'
require 'uri'
require 'json'
require 'digest'
require 'base64'
require 'securerandom'
require 'rbconfig'
require 'socket'
require 'time'
require 'openssl'
require 'fileutils'

class LegitAuthUserData
  attr_accessor :username, :expires_at, :hwid, :rank, :ip, :license_key, :identity_id, :plan

  def initialize
    @username = ""
    @expires_at = ""
    @hwid = ""
    @rank = "Member"
    @ip = ""
    @license_key = ""
    @identity_id = ""
    @plan = "Member"
  end
end

class LegitAuthResponse
  attr_accessor :success, :message, :code

  def initialize(success = false, message = "", code = "")
    @success = success
    @message = message
    @code = code
  end
end

module LegitAuthEd25519
  Q = (1 << 255) - 19
  L = (1 << 252) + 27742317777372353535851937790883648493
  SPKI_PREFIX = ["302a300506032b6570032100"].pack("H*")

  def self.inv(z); (z % Q).pow(Q - 2, Q); end
  D = (-121665 * inv(121666)) % Q
  I = 2.pow((Q - 1) >> 2, Q)

  def self.xrecover(y)
    xx = ((y * y - 1) * inv(D * y * y + 1)) % Q
    x = xx.pow((Q + 3) >> 3, Q)
    x = (x * I) % Q if ((x * x - xx) % Q) != 0
    x = Q - x if x.odd?
    x
  end

  BY = (4 * inv(5)) % Q
  BX = xrecover(BY)
  BASE = [BX, BY, 1, (BX * BY) % Q].freeze

  def self.pt_add(p1, p2)
    x1, y1, z1, t1 = p1; x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % Q; b = ((y1 + x1) * (y2 + x2)) % Q
    c = (2 * D * t1 * t2) % Q; d = (2 * z1 * z2) % Q
    e = (b - a) % Q; f = (d - c) % Q; g = (d + c) % Q; h = (b + a) % Q
    [(e * f) % Q, (g * h) % Q, (f * g) % Q, (e * h) % Q]
  end

  def self.pt_double(p)
    x1, y1, z1, _ = p
    a = (x1 * x1) % Q; b = (y1 * y1) % Q; c = (2 * z1 * z1) % Q
    h = (a + b) % Q; e = (h - ((x1 + y1) * (x1 + y1))) % Q
    g = (a - b) % Q; f = (c + g) % Q
    [(e * f) % Q, (g * h) % Q, (f * g) % Q, (e * h) % Q]
  end

  def self.scalarmult(pt, e)
    res = [0, 1, 1, 0]; cur = pt
    while e > 0
      res = pt_add(res, cur) if (e & 1) == 1
      cur = pt_double(cur); e >>= 1
    end
    res
  end

  def self.from_le(bytes)
    res = 0
    bytes.each_byte.with_index { |b, i| res |= (b << (8 * i)) }
    res
  end

  def self.to_le32(v)
    out = String.new(encoding: 'BINARY')
    32.times { |i| out << ((v >> (8 * i)) & 0xff).chr }
    out
  end

  def self.encode_pt(pt)
    x, y, z, _ = pt
    zi = inv(z)
    xp = (x * zi) % Q; yp = (y * zi) % Q
    b = to_le32(yp).bytes
    b[31] |= 0x80 if xp.odd?
    b.pack('C*')
  end

  def self.decode_pt(s)
    return nil unless s.bytesize == 32
    y = from_le(s) & ((1 << 255) - 1)
    return nil if y >= Q
    x = xrecover(y)
    x = Q - x if (x & 1) != ((s.getbyte(31) >> 7) & 1)
    return nil unless ((-x * x + y * y) % Q) == ((1 + D * x * x * y * y) % Q)
    [x, y, 1, (x * y) % Q]
  end

  def self.clamp_scalar(h)
    b = h.byteslice(0, 32).bytes
    b[0] &= 248; b[31] = (b[31] & 127) | 64
    from_le(b.pack('C*'))
  end

  def self.public_pem_from_seed(seed32)
    a = clamp_scalar(Digest::SHA512.digest(seed32))
    pub32 = encode_pt(scalarmult(BASE, a))
    der = SPKI_PREFIX + pub32
    "-----BEGIN PUBLIC KEY-----\n#{Base64.strict_encode64(der)}\n-----END PUBLIC KEY-----\n"
  end

  def self.key_id_from_pem(pem)
    body = pem.gsub("-----BEGIN PUBLIC KEY-----", "").gsub("-----END PUBLIC KEY-----", "").gsub(/\s+/, "")
    Digest::SHA256.hexdigest(Base64.decode64(body))
  end

  def self.sign(seed32, msg)
    h = Digest::SHA512.digest(seed32)
    a = clamp_scalar(h); pf = h.byteslice(32, 32); pub = encode_pt(scalarmult(BASE, a))
    r = from_le(Digest::SHA512.digest(pf + msg)) % L
    r_enc = encode_pt(scalarmult(BASE, r))
    k = from_le(Digest::SHA512.digest(r_enc + pub + msg)) % L
    s = (r + k * a) % L
    Base64.strict_encode64(r_enc + to_le32(s))
  end

  def self.verify_pem(pem, msg, sig_b64)
    der = Base64.decode64(pem.gsub("-----BEGIN PUBLIC KEY-----", "").gsub("-----END PUBLIC KEY-----", "").gsub(/\s+/, ""))
    return false unless der.bytesize == 44 && der.byteslice(0, 12) == SPKI_PREFIX
    pub = der.byteslice(12, 32); sig = Base64.decode64(sig_b64.strip)
    return false unless sig.bytesize == 64
    r_b = sig.byteslice(0, 32); s = from_le(sig.byteslice(32, 32))
    return false if s >= L
    pt_a = decode_pt(pub); pt_r = decode_pt(r_b)
    return false unless pt_a && pt_r
    k = from_le(Digest::SHA512.digest(r_b + pub + msg)) % L
    lhs = scalarmult(BASE, s); rhs = pt_add(pt_r, scalarmult(pt_a, k))
    ((lhs[0] * rhs[2] - rhs[0] * lhs[2]) % Q) == 0 && ((lhs[1] * rhs[2] - rhs[1] * lhs[2]) % Q) == 0
  rescue
    false
  end
end

class LegitAuthApp
  PINNED_KEY_ID = "__LEGITAUTH_ED25519_KEY_ID__"
  PINNED_PUBLIC_PEM = "__LEGITAUTH_ED25519_PUBLIC_PEM__"
  API_PREFIX = "/api/client/v3"

  attr_reader :name, :owner_id, :secret, :version, :api_url, :user_data, :response, :dev_message, :server_version
  attr_accessor :auto_heartbeat

  def initialize(name, owner_id, secret, version = "1.0.0", api_url = "https://legitauth.site")
    @name = name; @owner_id = owner_id; @secret = secret; @version = version
    clean = api_url.to_s.strip.chomp('/')
    clean = clean[0...-14] if clean.end_with?('/api/client/v3')
    clean = clean[0...-11] if clean.end_with?('/api/client')
    @api_url = clean
    @user_data = LegitAuthUserData.new
    @response = LegitAuthResponse.new(true, "Initialized Successfully", "OK")
    @dev_message = ""; @server_version = ""
    @response_keys = {}
    if !PINNED_PUBLIC_PEM.start_with?("__LEGITAUTH") && !PINNED_PUBLIC_PEM.strip.empty?
      pin_public_key_pem(PINNED_PUBLIC_PEM.gsub("\\n", "\n"))
    end
    base_dir = ENV['LOCALAPPDATA'] || Dir.home
    @storage_dir = File.join(base_dir, ".legitauth", "v3")
    FileUtils.mkdir_p(@storage_dir)
    hwid = get_hwid
    @storage_name = "legitauth.v3.#{Digest::SHA256.hexdigest("#{@api_url}\n#{@owner_id}\n#{@name}\n#{hwid}")}"
    ident_key = "legitauth.v3.identity.#{Digest::SHA256.hexdigest("#{@api_url}\n#{hwid}")}"
    saved_seed = store_load(ident_key)
    if saved_seed && !saved_seed.empty?
      @seed = Base64.decode64(saved_seed)
      @seed = SecureRandom.random_bytes(32) if @seed.bytesize != 32
    else
      @seed = SecureRandom.random_bytes(32)
      store_save(ident_key, Base64.strict_encode64(@seed))
    end
    @public_pem = LegitAuthEd25519.public_pem_from_seed(@seed)
    @install_hash = LegitAuthEd25519.key_id_from_pem(@public_pem)
    @token = ""; @session_id = ""; @identity_id = ""; @app_id = ""; @slot = ""
    @cred_kind = ""; @cred_salt = ""; @cred_verifier = ""
    @identity_snapshot = {}; @offline_record = nil; @offline_session = false
    @deadline_ms = 0; @server_epoch_ms = 0; @anchor_mono = 0.0; @anchor_wall_ms = 0
    @heartbeat_sec = 60.0; @jitter_sec = 5.0; @auto_heartbeat = true; @hb_thread = nil; @hb_stop = false
  end

  def pin_public_key_pem(pem)
    @response_keys[LegitAuthEd25519.key_id_from_pem(pem)] = pem
  end

  def get_hwid
    return @cached_hwid if @cached_hwid && !@cached_hwid.empty?
    parts = []
    os = RbConfig::CONFIG['host_os']
    if os =~ /mswin|msys|mingw|cygwin/
      out = `reg query HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid 2>nul` rescue ""
      out.each_line { |l| parts << l.strip.split(/\s+/).last if l.include?("MachineGuid") }
      who = `whoami /user 2>nul` rescue ""
      who.each_line { |l| if l.include?("S-1-") then parts << l.strip.split(/\s+/).last; break; end }
      sm = `powershell.exe -NoProfile -NonInteractive -Command "$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; \\"$u|$b\\"" 2>nul`.strip rescue ""
      parts << sm if !sm.empty? && sm != "|"
    elsif File.exist?('/etc/machine-id')
      parts << File.read('/etc/machine-id').strip
    elsif os =~ /darwin/
      out = `ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null` rescue ""
      out.each_line { |l| if l =~ /"IOPlatformUUID"\s*=\s*"([^"]+)"/ then parts << $1; break; end }
    end
    raw = parts.empty? ? "FALLBACK_RUBY_HWID_#{Socket.gethostname}" : parts.join("|")
    @cached_hwid = Digest::SHA256.hexdigest(raw)
  end

  def trusted_now_ms
    @server_epoch_ms == 0 ? (Time.now.to_f * 1000).to_i : @server_epoch_ms + ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - @anchor_mono) * 1000).to_i
  end

  def raw_http(method, path, body = "", headers = {})
    uri = URI.parse("#{@api_url}#{path}")
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == 'https')
    http.open_timeout = 15; http.read_timeout = 15
    req = method == "GET" ? Net::HTTP::Get.new(uri.request_uri) : Net::HTTP::Post.new(uri.request_uri)
    req['Content-Type'] = 'application/json'
    req['User-Agent'] = 'LegitAuth-Ruby/3.0'
    headers.each { |k, v| req[k] = v }
    req.body = body unless method == "GET"
    res = http.request(req)
    [res.code.to_i, res.body.to_s]
  rescue => e
    [0, e.message]
  end

  def ensure_server_key
    return true unless @response_keys.empty?
    sc, raw = raw_http("GET", "#{API_PREFIX}/public-key")
    return false unless sc == 200
    doc = JSON.parse(raw)
    return false unless LegitAuthEd25519.key_id_from_pem(doc['publicKeyPem']) == doc['keyId']
    @response_keys[doc['keyId']] = doc['publicKeyPem']
    true
  rescue
    @response = LegitAuthResponse.new(false, "Unable to fetch Ed25519 public key.", "NETWORK_ERROR")
    false
  end

  def send_signed(path, body_hash, authenticated = false)
    return [false, nil] unless ensure_server_key
    body_json = body_hash.to_json
    body_sha = Digest::SHA256.hexdigest(body_json)
    nonce = SecureRandom.hex(24)
    ts = trusted_now_ms.to_s
    hdrs = { 'X-LegitAuth-Nonce' => nonce }
    if authenticated
      return [false, nil] if @token.empty?
      proof = {
        'type' => 'legitauth.request.v3', 'method' => 'POST', 'path' => path,
        'bodySha256' => body_sha, 'nonce' => nonce, 'timestamp' => ts,
        'tokenHash' => Digest::SHA256.hexdigest(@token)
      }.to_json
      hdrs['Authorization'] = "Bearer #{@token}"
      hdrs['X-LegitAuth-Timestamp'] = ts
      hdrs['X-LegitAuth-Signature'] = LegitAuthEd25519.sign(@seed, proof)
    end
    sc, raw = raw_http("POST", path, body_json, hdrs)
    if sc == 0
      @response = LegitAuthResponse.new(false, "Network connection error.", "NETWORK_ERROR")
      return [false, nil]
    end
    outer = JSON.parse(raw)
    ver = outer['verification'] || {}
    pem = @response_keys[ver['keyId']]
    raise "Ed25519 verify failed" unless pem && LegitAuthEd25519.verify_pem(pem, ver['signedPayload'].to_s, ver['signature'].to_s)
    claims = JSON.parse(ver['signedPayload'])
    outer_copy = outer.reject { |k, _| k == 'verification' }
    req_m = claims['request'] || {}
    raise "Claim mismatch" unless claims['type'] == 'legitauth.response.v3' && claims['httpStatus'].to_i == sc &&
      req_m['path'] == path && req_m['nonce'] == nonce && req_m['bodySha256'] == body_sha && claims['response'] == outer_copy
    @server_epoch_ms = (Time.iso8601(claims['serverTime']).to_f * 1000).to_i rescue @server_epoch_ms
    @anchor_mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    @anchor_wall_ms = (Time.now.to_f * 1000).to_i
    v = claims['response']
    ok = v['success'] == true && sc < 400
    @response = LegitAuthResponse.new(ok, v['message'].to_s, v['code'].to_s)
    [ok, v['data']]
  rescue => e
    @response = LegitAuthResponse.new(false, e.message, "RESPONSE_INVALID")
    [false, nil]
  end

  def apply_user(d)
    return unless d.is_a?(Hash)
    @identity_id = d['identityId'].to_s
    @user_data.identity_id = @identity_id
    id = d['identity'] || {}
    t = id['type'].to_s
    uname = t == 'user' ? id['name'].to_s : ""
    lkey = id['licenseKey'].to_s
    lkey = id['name'].to_s if lkey.empty? && t == 'license'
    @user_data.username = uname.empty? ? lkey : uname
    @user_data.license_key = lkey
    @user_data.hwid = id['hwid'].to_s
    @user_data.ip = id['ipAddress'].to_s
    @user_data.plan = id['plan'].to_s
    @user_data.rank = @user_data.plan.empty? ? "Member" : @user_data.plan
    @user_data.expires_at = id['expiry'].to_s.empty? ? "Lifetime" : id['expiry'].to_s
  end

  def store_save(key, val)
    p = File.join(@storage_dir, "#{Digest::SHA256.hexdigest(key)}.dat")
    out = val
    if RbConfig::CONFIG['host_os'] =~ /mswin|msys|mingw|cygwin/
      old = ENV['LA_IN']
      ENV['LA_IN'] = Base64.strict_encode64(val)
      enc = `powershell.exe -NoProfile -NonInteractive -Command "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'))"`.strip rescue ""
      ENV['LA_IN'] = old
      out = "DPAPI1:#{enc}" unless enc.empty?
    end
    File.write(p, out)
    File.chmod(0600, p) rescue nil
    true
  rescue
    false
  end

  def store_load(key)
    p = File.join(@storage_dir, "#{Digest::SHA256.hexdigest(key)}.dat")
    return nil unless File.exist?(p)
    raw = File.read(p)
    if raw.start_with?("DPAPI1:")
      return nil unless RbConfig::CONFIG['host_os'] =~ /mswin|msys|mingw|cygwin/
      old = ENV['LA_IN']
      ENV['LA_IN'] = raw[7..].strip
      dec = `powershell.exe -NoProfile -NonInteractive -Command "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))"` rescue nil
      ENV['LA_IN'] = old
      return dec
    end
    raw
  rescue
    nil
  end

  def pbkdf2_b64(secret_val, salt_bytes, iterations = 120_000)
    rounds = iterations.to_i > 0 ? iterations.to_i : 120_000
    Base64.strict_encode64(OpenSSL::PKCS5.pbkdf2_hmac(secret_val.to_s, salt_bytes, rounds, 32, 'sha256'))
  end

  def slot_of(kind, v)
    norm = kind == 'user' ? v.to_s.strip.downcase : v.to_s.strip
    Digest::SHA256.hexdigest("#{kind}\n#{norm}")
  end

  def has_access?
    return true if !@token.empty? && @deadline_ms > trusted_now_ms
    @offline_session && valid_offline_record?(@offline_record)
  end
  alias has_access has_access?

  def start_heartbeat
    stop_heartbeat
    return unless @auto_heartbeat && !@token.empty?
    @hb_stop = false
    @hb_thread = Thread.new do
      until @hb_stop || @token.empty?
        jitter = (rand * 2.0 - 1.0) * @jitter_sec
        wait_s = [@heartbeat_sec + jitter, 5.0].max
        sleep(wait_s)
        break if @hb_stop || @token.empty?
        check_session
      end
    end
  end

  def stop_heartbeat
    @hb_stop = true
    @hb_thread&.wakeup rescue nil
    @hb_thread = nil
  end

  def auth_core(kind, username = "", password = "", key = "")
    logout unless @token.empty? && !@offline_session
    ok, ch = send_signed("#{API_PREFIX}/challenge", {
      'owner_id' => @owner_id, 'secret' => @secret, 'app_name' => @name, 'installationPublicKey' => @public_pem
    }, false)
    unless ok && ch
      return try_offline_login(kind, username, password, key) if @response.code == "NETWORK_ERROR" && kind != 'register'
      return false
    end
    op_raw = {
      'type' => kind == 'license' ? 'license' : 'user', 'owner_id' => @owner_id, 'secret' => @secret,
      'app_name' => @name, 'version' => @version, 'hwid' => get_hwid, 'pc_name' => Socket.gethostname,
      'username' => username, 'password' => password, 'license_key' => key
    }.to_json
    proof = { 'challenge' => ch['payload'], 'operation' => op_raw }.to_json
    sig = LegitAuthEd25519.sign(@seed, proof)
    route = kind == 'register' ? "#{API_PREFIX}/register" : "#{API_PREFIX}/login"
    ok2, d = send_signed(route, { 'challengeId' => ch['challengeId'], 'operationPayload' => op_raw, 'signature' => sig }, false)
    return false unless ok2 && d
    @token = d['token'].to_s; @session_id = d['sessionId'].to_s; @app_id = d['application'].to_s
    @dev_message = d['devMessage'].to_s; @server_version = d['appVersion'].to_s
    @deadline_ms = (Time.iso8601(d['accessDeadline'].to_s).to_f * 1000).to_i rescue 0
    @heartbeat_sec = [[d['heartbeatSeconds'].to_f, 5.0].max, 3600.0].min if d['heartbeatSeconds']
    @jitter_sec = [[d['jitterSeconds'].to_f, 0.0].max, 15.0].min if d['jitterSeconds']
    apply_user(d)
    @identity_snapshot = { 'identityId' => @identity_id, 'identity' => d['identity'] }
    @cred_kind = kind == 'license' ? 'license' : 'user'
    sec = @cred_kind == 'user' ? password : key
    salt = SecureRandom.random_bytes(16)
    @cred_salt = Base64.strict_encode64(salt)
    @cred_verifier = pbkdf2_b64(sec, salt, 120_000)
    @slot = slot_of(@cred_kind, @cred_kind == 'user' ? username : key)
    @offline_session = false
    start_heartbeat
    true
  end

  def login(username, password); auth_core('user', username, password, ""); end
  def license(key); auth_core('license', "", "", key); end
  def register(username, password, key); auth_core('register', username, password, key); end
  def check_session
    ok, d = send_signed("#{API_PREFIX}/session/check", {}, true)
    if ok && d
      @deadline_ms = (Time.iso8601(d['accessDeadline'].to_s).to_f * 1000).to_i rescue @deadline_ms
      apply_user(d)
    end
    ok
  end
  def get_var(name); ok, d = send_signed("#{API_PREFIX}/data/get", { 'name' => name }, true); ok && d ? d['value'] : nil; end
  def get_metadata(key = nil)
    body = (key && !key.empty?) ? { 'key' => key } : {}
    ok, d = send_signed("#{API_PREFIX}/metadata/get", body, true)
    return nil unless ok && d
    (key && !key.empty?) ? d['value'] : d['items']
  end
  def get_flag(key, default_val = false)
    ok, d = send_signed("#{API_PREFIX}/flags/check", { 'key' => key }, true)
    ok && d && d.key?('enabled') ? !!d['enabled'] : default_val
  end
  alias check_flag get_flag
  def get_script(name)
    ok, d = send_signed("#{API_PREFIX}/scripts/get", { 'name' => name }, true)
    return nil unless ok && d
    sp = d['signedPayload'].to_s; sig = d['signature'].to_s
    claims = JSON.parse(sp) rescue nil
    pem = claims && @response_keys[claims['keyId']]
    unless claims && pem && LegitAuthEd25519.verify_pem(pem, sp, sig)
      @response = LegitAuthResponse.new(false, "Signed script verification failed.", "SCRIPT_INVALID")
      return nil
    end
    content = d['content'].to_s; csha = Digest::SHA256.hexdigest(content)
    unless claims['type'] == 'legitauth.script.v1' && claims['name'] == name && claims['sha256'] == csha && (@app_id.empty? || claims['appId'] == @app_id)
      @response = LegitAuthResponse.new(false, "Signed script claim mismatch.", "SCRIPT_INVALID")
      return nil
    end
    { 'name' => claims['name'], 'runtime' => claims['runtime'] || d['runtime'] || 'text', 'content' => content, 'sha256' => csha }
  end
  def change_password(current_password, new_password)
    ok, _ = send_signed("#{API_PREFIX}/account/password", { 'currentPassword' => current_password, 'newPassword' => new_password }, true)
    if ok && @cred_kind == 'user'
      salt = SecureRandom.random_bytes(16)
      @cred_salt = Base64.strict_encode64(salt)
      @cred_verifier = pbkdf2_b64(new_password, salt, 120_000)
    end
    ok
  end
  def check_update
    ok, d = send_signed("#{API_PREFIX}/update/check", { 'owner_id' => @owner_id, 'secret' => @secret, 'app_name' => @name, 'version' => @version }, false)
    ok ? d : nil
  end
  def device_start
    ok, d = send_signed("#{API_PREFIX}/device/start", { 'owner_id' => @owner_id, 'secret' => @secret, 'app_name' => @name, 'hwid' => get_hwid, 'installationPublicKey' => @public_pem }, false)
    ok ? d : nil
  end
  def device_poll(device_code)
    proof = { 'action' => 'devicePoll', 'deviceCode' => device_code }.to_json
    sig = LegitAuthEd25519.sign(@seed, proof)
    ok, d = send_signed("#{API_PREFIX}/device/poll", { 'deviceCode' => device_code, 'signature' => sig }, false)
    if ok && d && d['status'] == 'approved' && !d['token'].to_s.empty?
      @token = d['token'].to_s; @session_id = d['sessionId'].to_s; @app_id = d['application'].to_s
      @dev_message = d['devMessage'].to_s; @server_version = d['appVersion'].to_s
      @deadline_ms = (Time.iso8601(d['accessDeadline'].to_s).to_f * 1000).to_i rescue 0
      apply_user(d)
      @identity_snapshot = { 'identityId' => @identity_id, 'identity' => d['identity'] }
      @offline_session = false
      start_heartbeat
      return true
    end
    false
  end
  def save_credentials(username, password = "")
    store_save("#{@storage_name}.credentials", { 'username' => username, 'password' => password }.to_json)
  end
  def load_credentials
    raw = store_load("#{@storage_name}.credentials")
    return nil unless raw
    doc = JSON.parse(raw) rescue nil
    doc && !doc['username'].to_s.empty? ? [doc['username'], doc['password'].to_s] : nil
  end
  def save_offline
    return false if @token.empty? || @cred_kind.empty?
    ok, ch = send_signed("#{API_PREFIX}/offline/challenge", {}, true)
    return false unless ok && ch
    op = { 'action' => 'offlinePermit', 'sessionId' => @session_id }.to_json
    proof = { 'challenge' => ch['payload'], 'operation' => op }.to_json
    sig = LegitAuthEd25519.sign(@seed, proof)
    ok2, perm = send_signed("#{API_PREFIX}/offline/permit", { 'challengeId' => ch['challengeId'], 'signature' => sig }, true)
    return false unless ok2 && perm
    rec = {
      'appId' => @app_id, 'identityId' => @identity_id, 'kind' => @cred_kind,
      'salt' => @cred_salt, 'verifier' => @cred_verifier, 'iterations' => 120_000, 'permit' => perm,
      'trustedTime' => trusted_now_ms, 'localTime' => (Time.now.to_f * 1000).to_i, 'user' => @identity_snapshot
    }
    valid_offline_record?(rec) && store_save("#{@storage_name}.offline.#{@slot}", rec.to_json)
  end
  def valid_offline_record?(rec)
    return false unless rec.is_a?(Hash)
    wall = (Time.now.to_f * 1000).to_i
    return false if wall < @anchor_wall_ms || wall < rec['localTime'].to_i
    permit = rec['permit'] || {}
    sp = permit['signedPayload'].to_s; sig = permit['signature'].to_s
    claims = JSON.parse(sp) rescue nil
    pem = claims && @response_keys[claims['keyId']]
    return false unless claims && pem && LegitAuthEd25519.verify_pem(pem, sp, sig)
    rec_now = @server_epoch_ms == 0 ? (rec['trustedTime'].to_i + wall - rec['localTime'].to_i) : trusted_now_ms
    claims['type'] == 'legitauth.offline.v1' && claims['appId'] == rec['appId'] &&
      claims['subjectId'] == rec['identityId'] && claims['installationKeyHash'] == @install_hash &&
      rec_now + 5000 >= claims['issuedAt'].to_i && rec_now < claims['expiresAt'].to_i
  end
  def try_offline_login(kind, username, password, key)
    s = slot_of(kind, kind == 'user' ? username : key)
    raw = store_load("#{@storage_name}.offline.#{s}")
    return false unless raw
    rec = JSON.parse(raw) rescue nil
    return false unless valid_offline_record?(rec)
    sec = kind == 'user' ? password : key
    iters = rec['iterations'].to_i > 0 ? rec['iterations'].to_i : 60_000
    if pbkdf2_b64(sec, Base64.decode64(rec['salt'].to_s), iters) != rec['verifier'].to_s
      @response = LegitAuthResponse.new(false, "Incorrect offline credentials.", "INVALID_CREDENTIALS")
      return false
    end
    @slot = s; @offline_record = rec; @offline_session = true
    apply_user(rec['user']) if rec['user'].is_a?(Hash)
    @response = LegitAuthResponse.new(true, "Signed in offline.", "OFFLINE_ACCESS")
    true
  end
  def log(message); send_signed("#{API_PREFIX}/logs/add", { 'message' => message }, true); end
  def logout
    stop_heartbeat
    send_signed("#{API_PREFIX}/session/logout", {}, true) unless @token.empty?
    @token = ""; @session_id = ""; @deadline_ms = 0; @offline_session = false; @user_data = LegitAuthUserData.new
  end
end
