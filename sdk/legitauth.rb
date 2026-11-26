# ============================================================================
# 🛡️ LegitAuth Official Ruby SDK (v2.5)
# CLI Tools • Automation Scripts • Cryptographic User & License Auth
# Compatible with Ruby 2.7+ • Built-in Net::HTTP & JSON
# ============================================================================

require 'net/http'
require 'uri'
require 'json'
require 'digest'
require 'rbconfig'

class LegitAuthUserData
  attr_accessor :username, :expires_at, :hwid, :rank, :ip

  def initialize
    @username = ""
    @expires_at = ""
    @hwid = ""
    @rank = "Member"
    @ip = ""
  end
end

class LegitAuthResponse
  attr_accessor :success, :message

  def initialize(success = false, message = "")
    @success = success
    @message = message
  end
end

class LegitAuthApp
  attr_reader :name, :owner_id, :secret, :version, :api_url, :user_data, :response

  def initialize(name, owner_id, secret, version = "1.0.0", api_url = "https://legitauth.site/api/client")
    @name = name
    @owner_id = owner_id
    @secret = secret
    @version = version
    @api_url = api_url.chomp('/')
    @user_data = LegitAuthUserData.new
    @response = LegitAuthResponse.new(true, "Initialized Successfully")
  end

  def get_hwid
    raw = ""
    os = RbConfig::CONFIG['host_os']

    if os =~ /mswin|msys|mingw|cygwin/
      begin
        out = `reg query HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid 2>nul`
        out.each_line do |line|
          if line.include?("MachineGuid")
            parts = line.strip.split(/\s+/)
            raw = parts.last if parts.any?
          end
        end
      rescue
      end
    elsif os =~ /linux/
      raw = File.read('/etc/machine-id').strip if File.exist?('/etc/machine-id')
    elsif os =~ /darwin/
      begin
        out = `ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null`
        out.each_line do |l|
          if l.include?("IOPlatformUUID")
            parts = l.split('"')
            raw = parts[3] if parts.length >= 4
          end
        end
      rescue
      end
    end

    raw = "FALLBACK_RUBY_HWID_#{Socket.gethostname}" if raw.nil? || raw.empty?
    Digest::SHA256.hexdigest(raw)
  end

  def post(endpoint, payload)
    uri = URI.parse("#{@api_url}#{endpoint}")
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == 'https')
    http.open_timeout = 10
    http.read_timeout = 10

    req = Net::HTTP::Post.new(uri.path, {
      'Content-Type' => 'application/json',
      'User-Agent' => 'LegitAuth-Ruby/2.5'
    })
    req.body = payload.to_json

    begin
      res = http.request(req)
      data = JSON.parse(res.body) rescue {}

      success = data['success'] == true
      msg = data['message'] || data['detail'] || "HTTP #{res.code}"
      @response.success = success
      @response.message = msg

      if success
        user = data['user'] || {}
        @user_data.username = user['username'] || payload['username'] || ""
        @user_data.expires_at = user['expires_at'] || "Lifetime"
        @user_data.hwid = user['hwid'] || payload['hwid'] || ""
        return true
      end
      false
    rescue => e
      @response.success = false
      @response.message = "Network error: #{e.message}"
      false
    end
  end

  def login(username, password)
    post('/login', {
      'owner_id' => @owner_id,
      'secret' => @secret,
      'app_name' => @name,
      'username' => username,
      'password' => password,
      'hwid' => get_hwid
    })
  end

  def license(key)
    post('/login', {
      'owner_id' => @owner_id,
      'secret' => @secret,
      'app_name' => @name,
      'license_key' => key,
      'hwid' => get_hwid
    })
  end

  def register(username, password, key)
    post('/register', {
      'owner_id' => @owner_id,
      'secret' => @secret,
      'app_name' => @name,
      'username' => username,
      'password' => password,
      'license_key' => key,
      'hwid' => get_hwid
    })
  end

  def check_session
    post('/session-check', {
      'owner_id' => @owner_id,
      'secret' => @secret,
      'app_name' => @name,
      'username' => @user_data.username,
      'hwid' => get_hwid
    })
  end

  def log(message)
    post('/log', {
      'owner_id' => @owner_id,
      'secret' => @secret,
      'app_name' => @name,
      'username' => @user_data.username,
      'message' => message
    })
  end
end
