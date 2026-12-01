// ============================================================================
// 🛡️ LegitAuth Official Dart & Flutter SDK (Ed25519 Cryptographic Edition)
// Zero Pub Packages • Pure Dart SHA-256/512 & RFC 8032 Ed25519 • Dart 3.0+
// Anti-Replay Nonces • Rolling Leases • Remote Variables
// ============================================================================

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

class UserData {
  String username = "";
  String expiresAt = "";
  String hwid = "";
  String rank = "Member";
  String ip = "";
  String licenseKey = "";
  String identityId = "";
  String plan = "Member";
}

class AuthResponse {
  bool success = false;
  String message = "";
  String code = "";
  AuthResponse({this.success = false, this.message = "", this.code = ""});
}

class LegitAuthApp {
  static const String _pinnedPublicPem = "__LEGITAUTH_ED25519_PUBLIC_PEM__";
  static const String _apiPrefix = "/api/client/v3";

  final String name;
  final String ownerId;
  final String secret;
  final String version;
  late final String apiUrl;
  String devMessage = "";
  String serverVersion = "";
  UserData userData = UserData();
  AuthResponse response = AuthResponse(success: true, message: "Initialized Successfully", code: "OK");

  final Map<String, String> _responseKeys = {};
  late final Uint8List _seed;
  late final String _publicPem;
  late final String _installHash;
  late final String _storageDir;
  late final String _storageName;
  String _cachedHwid = "";
  String _token = "";
  String _sessionId = "";
  String _identityId = "";
  String _appId = "";
  String _slot = "";
  String _credKind = "";
  String _credSalt = "";
  String _credVerifier = "";
  Map<String, dynamic> _identitySnapshot = {};
  Map<String, dynamic>? _offlineRecord;
  bool _offlineSession = false;
  int _deadlineMs = 0;
  int _serverEpochMs = 0;
  int _anchorWallMs = 0;
  final Stopwatch _anchorSw = Stopwatch();
  double _heartbeatSec = 60.0;
  double _jitterSec = 5.0;
  bool autoHeartbeat = true;
  Timer? _hbTimer;

  LegitAuthApp({
    required this.name,
    required this.ownerId,
    required this.secret,
    this.version = "1.0.0",
    String apiUrl = "https://legitauth.site",
  }) {
    var clean = apiUrl.trim().replaceAll(RegExp(r'/+$'), '');
    if (clean.endsWith('/api/client/v3')) clean = clean.substring(0, clean.length - 14);
    else if (clean.endsWith('/api/client')) clean = clean.substring(0, clean.length - 11);
    this.apiUrl = clean;

    if (!_pinnedPublicPem.startsWith("__LEGITAUTH") && _pinnedPublicPem.trim().isNotEmpty) {
      pinPublicKeyPem(_pinnedPublicPem.replaceAll(r'\n', '\n'));
    }
    final home = Platform.environment['LOCALAPPDATA'] ?? Platform.environment['HOME'] ?? Directory.systemTemp.path;
    _storageDir = "$home${Platform.pathSeparator}.legitauth${Platform.pathSeparator}v3";
    try { Directory(_storageDir).createSync(recursive: true); } catch (_) {}
    final hw = getHWID();
    _storageName = "legitauth.v3.${_Ed25519.sha256Hex(utf8.encode("$clean\n$ownerId\n$name\n$hw"))}";
    final identKey = "legitauth.v3.identity.${_Ed25519.sha256Hex(utf8.encode("$clean\n$hw"))}";
    Uint8List? loadedSeed;
    final savedSeedB64 = _storeLoad(identKey);
    if (savedSeedB64 != null) {
      try {
        final dec = base64Decode(savedSeedB64.trim());
        if (dec.length == 32) loadedSeed = Uint8List.fromList(dec);
      } catch (_) {}
    }
    if (loadedSeed == null) {
      final rnd = Random.secure();
      loadedSeed = Uint8List.fromList(List<int>.generate(32, (_) => rnd.nextInt(256)));
      _storeSave(identKey, base64Encode(loadedSeed));
    }
    _seed = loadedSeed;
    _publicPem = _Ed25519.publicPemFromSeed(_seed);
    _installHash = _Ed25519.keyIdFromPem(_publicPem);
  }

  void pinPublicKeyPem(String pem) {
    _responseKeys[_Ed25519.keyIdFromPem(pem)] = pem;
  }

  String getHWID() {
    if (_cachedHwid.isNotEmpty) return _cachedHwid;
    try {
      final parts = <String>[];
      if (Platform.isWindows) {
        final r = Process.runSync('reg', ['query', r'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography', '/v', 'MachineGuid']);
        if (r.exitCode == 0) {
          for (final l in r.stdout.toString().split('\n')) {
            if (l.contains('MachineGuid')) {
              final ps = l.trim().split(RegExp(r'\s+'));
              if (ps.isNotEmpty) { parts.add(ps.last); break; }
            }
          }
        }
        final who = Process.runSync('whoami', ['/user']);
        if (who.exitCode == 0) {
          for (final l in who.stdout.toString().split('\n')) {
            if (l.contains('S-1-')) {
              final ps = l.trim().split(RegExp(r'\s+'));
              if (ps.isNotEmpty) { parts.add(ps.last); break; }
            }
          }
        }
        final sm = Process.runSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', r'$u=(Get-CimInstance Win32_ComputerSystemProduct).UUID; $b=(Get-CimInstance Win32_BaseBoard).SerialNumber; "$u|$b"']);
        if (sm.exitCode == 0) {
          final s = sm.stdout.toString().trim();
          if (s.isNotEmpty && s != '|') parts.add(s);
        }
      } else if (Platform.isLinux) {
        final f = File('/etc/machine-id');
        if (f.existsSync()) parts.add(f.readAsStringSync().trim());
      } else if (Platform.isMacOS) {
        final r = Process.runSync('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
        if (r.exitCode == 0) {
          final m = RegExp(r'"IOPlatformUUID"\s*=\s*"([^"]+)"').firstMatch(r.stdout.toString());
          if (m != null && m.group(1) != null) parts.add(m.group(1)!);
        }
      }
      final raw = parts.isNotEmpty ? parts.join('|') : "DART_${Platform.operatingSystem}_${Platform.localHostname}";
      _cachedHwid = _Ed25519.sha256Hex(utf8.encode(raw));
      return _cachedHwid;
    } catch (_) {}
    return _Ed25519.sha256Hex(utf8.encode("DART_${Platform.operatingSystem}_${Platform.localHostname}"));
  }

  int _trustedNowMs() {
    if (_serverEpochMs == 0) return DateTime.now().toUtc().millisecondsSinceEpoch;
    return _serverEpochMs + _anchorSw.elapsedMilliseconds;
  }

  bool get hasAccess {
    if (_token.isNotEmpty && _deadlineMs > _trustedNowMs()) return true;
    return _offlineSession && _validOfflineRecord(_offlineRecord);
  }

  Future<(int, String)> _rawHttp(String method, String path, {String? body, Map<String, String>? headers}) async {
    final client = HttpClient();
    try {
      final req = await client.openUrl(method, Uri.parse("$apiUrl$path"));
      req.headers.contentType = ContentType.json;
      req.headers.set('User-Agent', 'LegitAuth-Dart/3.0');
      headers?.forEach((k, v) => req.headers.set(k, v));
      if (body != null) req.write(body);
      final res = await req.close();
      final text = await res.transform(utf8.decoder).join();
      return (res.statusCode, text);
    } catch (e) {
      return (0, e.toString());
    } finally {
      client.close();
    }
  }

  Future<bool> _ensureServerKey() async {
    if (_responseKeys.isNotEmpty) return true;
    final (sc, text) = await _rawHttp('GET', '$_apiPrefix/public-key');
    if (sc != 200) {
      response = AuthResponse(success: false, message: "Unable to contact public-key endpoint.", code: "NETWORK_ERROR");
      return false;
    }
    try {
      final doc = jsonDecode(text) as Map<String, dynamic>;
      final pem = doc['publicKeyPem'] as String;
      final kid = doc['keyId'] as String;
      if (_Ed25519.keyIdFromPem(pem) != kid) return false;
      _responseKeys[kid] = pem;
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<Map<String, dynamic>?> _sendSigned(String path, Map<String, dynamic> bodyObj, bool authenticated) async {
    if (!(await _ensureServerKey())) return null;
    final bodyJson = jsonEncode(bodyObj);
    final bodySha = _Ed25519.sha256Hex(utf8.encode(bodyJson));
    final rnd = Random.secure();
    final nonce = List<int>.generate(24, (_) => rnd.nextInt(256)).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    final ts = _trustedNowMs().toString();
    final hdrs = <String, String>{'X-LegitAuth-Nonce': nonce};

    if (authenticated) {
      if (_token.isEmpty) {
        response = AuthResponse(success: false, message: "Sign in first.", code: "NOT_SIGNED_IN");
        return null;
      }
      final proof = jsonEncode({
        'type': 'legitauth.request.v3', 'method': 'POST', 'path': path,
        'bodySha256': bodySha, 'nonce': nonce, 'timestamp': ts,
        'tokenHash': _Ed25519.sha256Hex(utf8.encode(_token)),
      });
      hdrs['Authorization'] = 'Bearer $_token';
      hdrs['X-LegitAuth-Timestamp'] = ts;
      hdrs['X-LegitAuth-Signature'] = _Ed25519.sign(_seed, utf8.encode(proof));
    }

    final (sc, text) = await _rawHttp('POST', path, body: bodyJson, headers: hdrs);
    if (sc == 0) {
      response = AuthResponse(success: false, message: text, code: "NETWORK_ERROR");
      return null;
    }

    try {
      final outer = jsonDecode(text) as Map<String, dynamic>;
      final ver = outer['verification'] as Map<String, dynamic>;
      final kid = ver['keyId'] as String;
      final sp = ver['signedPayload'] as String;
      final sig = ver['signature'] as String;
      final pem = _responseKeys[kid];
      if (pem == null || _Ed25519.keyIdFromPem(pem) != kid || !_Ed25519.verifyPem(pem, utf8.encode(sp), sig)) {
        throw Exception("Ed25519 signature invalid");
      }
      final claims = jsonDecode(sp) as Map<String, dynamic>;
      final reqMeta = claims['request'] as Map<String, dynamic>;
      final sResp = claims['response'] as Map<String, dynamic>;
      final outerCopy = Map<String, dynamic>.from(outer)..remove('verification');
      if (claims['type'] != 'legitauth.response.v3' || claims['keyId'] != kid ||
          claims['httpStatus'] != sc || reqMeta['method'] != 'POST' ||
          reqMeta['path'] != path || reqMeta['nonce'] != nonce || reqMeta['bodySha256'] != bodySha ||
          !_deepEq(sResp, outerCopy)) {
        throw Exception("Signed claim mismatch");
      }

      _serverEpochMs = DateTime.parse(claims['serverTime'] as String).toUtc().millisecondsSinceEpoch;
      _anchorWallMs = DateTime.now().toUtc().millisecondsSinceEpoch;
      _anchorSw..reset()..start();
      final ok = sResp['success'] == true && sc < 400;
      response = AuthResponse(success: ok, message: (sResp['message'] ?? '').toString(), code: (sResp['code'] ?? '').toString());
      return ok ? (sResp['data'] as Map<String, dynamic>? ?? {}) : null;
    } catch (e) {
      response = AuthResponse(success: false, message: e.toString(), code: "RESPONSE_INVALID");
      return null;
    }
  }

  static bool _deepEq(dynamic a, dynamic b) {
    if (a == b) return true;
    if (a is List && b is List) return a.length == b.length && List.generate(a.length, (i) => i).every((i) => _deepEq(a[i], b[i]));
    if (a is Map && b is Map) return a.length == b.length && a.keys.every((k) => b.containsKey(k) && _deepEq(a[k], b[k]));
    return false;
  }

  void _applyUser(Map<String, dynamic> d) {
    _identityId = (d['identityId'] ?? '').toString();
    userData.identityId = _identityId;
    final id = d['identity'] as Map<String, dynamic>? ?? {};
    final t = (id['type'] ?? '').toString();
    final uname = t == 'user' ? (id['name'] ?? '').toString() : '';
    final lkey = (id['licenseKey'] ?? '').toString().isNotEmpty ? id['licenseKey'].toString() : (t == 'license' ? (id['name'] ?? '').toString() : '');
    userData.username = uname.isNotEmpty ? uname : lkey;
    userData.licenseKey = lkey;
    userData.hwid = (id['hwid'] ?? '').toString();
    userData.ip = (id['ipAddress'] ?? '').toString();
    userData.plan = (id['plan'] ?? 'Member').toString();
    userData.rank = userData.plan;
    userData.expiresAt = (id['expiry'] ?? '').toString().isEmpty ? 'Lifetime' : id['expiry'].toString();
  }

  bool _storeSave(String key, String val) {
    try {
      final path = "$_storageDir${Platform.pathSeparator}${_Ed25519.sha256Hex(utf8.encode(key))}.dat";
      var out = val;
      if (Platform.isWindows) {
        final r = Process.runSync(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', r"Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($b,$null,'CurrentUser'))"],
          environment: {'LA_IN': base64Encode(utf8.encode(val))},
        );
        if (r.exitCode == 0 && r.stdout.toString().trim().isNotEmpty) {
          out = "DPAPI1:${r.stdout.toString().trim()}";
        }
      }
      File(path).writeAsStringSync(out);
      return true;
    } catch (_) { return false; }
  }

  String? _storeLoad(String key) {
    try {
      final path = "$_storageDir${Platform.pathSeparator}${_Ed25519.sha256Hex(utf8.encode(key))}.dat";
      final f = File(path);
      if (!f.existsSync()) return null;
      final raw = f.readAsStringSync();
      if (raw.startsWith("DPAPI1:")) {
        if (!Platform.isWindows) return null;
        final r = Process.runSync(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', r"Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:LA_IN); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))"],
          environment: {'LA_IN': raw.substring(7).trim()},
        );
        return r.exitCode == 0 ? r.stdout.toString() : null;
      }
      return raw;
    } catch (_) { return null; }
  }

  String _slotOf(String kind, String v) {
    final norm = kind == 'user' ? v.trim().toLowerCase() : v.trim();
    return _Ed25519.sha256Hex(utf8.encode("$kind\n$norm"));
  }

  void _startHeartbeat() {
    _hbTimer?.cancel();
    _hbTimer = null;
    if (!autoHeartbeat || _token.isEmpty) return;
    final frac = Random().nextDouble() * 2.0 - 1.0;
    final secs = (_heartbeatSec + frac * _jitterSec).clamp(5.0, 3600.0);
    _hbTimer = Timer(Duration(milliseconds: (secs * 1000).round()), () async {
      if (_token.isNotEmpty && await checkSession()) {
        _startHeartbeat();
      }
    });
  }

  Future<bool> _authCore(String kind, {String username = "", String password = "", String key = ""}) async {
    if (_token.isNotEmpty || _offlineSession) await logout();
    final ch = await _sendSigned('$_apiPrefix/challenge', {
      'owner_id': ownerId, 'secret': secret, 'app_name': name, 'installationPublicKey': _publicPem,
    }, false);
    if (ch == null) {
      if (response.code == "NETWORK_ERROR" && kind != 'register') {
        return _tryOfflineLogin(kind, username: username, password: password, key: key);
      }
      return false;
    }
    final opRaw = jsonEncode({
      'type': kind == 'license' ? 'license' : 'user', 'owner_id': ownerId, 'secret': secret,
      'app_name': name, 'version': version, 'hwid': getHWID(), 'pc_name': Platform.localHostname,
      'username': username, 'password': password, 'license_key': key,
    });
    final proof = jsonEncode({'challenge': ch['payload'], 'operation': opRaw});
    final sig = _Ed25519.sign(_seed, utf8.encode(proof));
    final route = kind == 'register' ? '$_apiPrefix/register' : '$_apiPrefix/login';
    final d = await _sendSigned(route, {'challengeId': ch['challengeId'], 'operationPayload': opRaw, 'signature': sig}, false);
    if (d == null) return false;
    _token = (d['token'] ?? '').toString();
    _sessionId = (d['sessionId'] ?? '').toString();
    _appId = (d['application'] ?? '').toString();
    devMessage = (d['devMessage'] ?? '').toString();
    serverVersion = (d['appVersion'] ?? '').toString();
    try { _deadlineMs = DateTime.parse((d['accessDeadline'] ?? '').toString()).toUtc().millisecondsSinceEpoch; } catch (_) {}
    if (d['heartbeatSeconds'] is num) _heartbeatSec = (d['heartbeatSeconds'] as num).toDouble().clamp(5.0, 3600.0);
    if (d['jitterSeconds'] is num) _jitterSec = (d['jitterSeconds'] as num).toDouble().clamp(0.0, 15.0);
    _applyUser(d);
    _identitySnapshot = {'identityId': _identityId, 'identity': d['identity']};

    final ck = kind == 'license' ? 'license' : 'user';
    final sec = ck == 'user' ? password : key;
    final rnd = Random.secure();
    final salt = Uint8List.fromList(List<int>.generate(16, (_) => rnd.nextInt(256)));
    _credKind = ck;
    _credSalt = base64Encode(salt);
    _credVerifier = _Ed25519.pbkdf2Sha256B64(utf8.encode(sec), salt, 120000);
    _slot = _slotOf(ck, ck == 'user' ? username : key);
    _offlineSession = false;
    _startHeartbeat();
    return true;
  }

  Future<bool> login(String username, String password) => _authCore('user', username: username, password: password);
  Future<bool> license(String key) => _authCore('license', key: key);
  Future<bool> register(String username, String password, String key) => _authCore('register', username: username, password: password, key: key);
  Future<bool> checkSession() async {
    final d = await _sendSigned('$_apiPrefix/session/check', {}, true);
    if (d != null) {
      try { _deadlineMs = DateTime.parse((d['accessDeadline'] ?? '').toString()).toUtc().millisecondsSinceEpoch; } catch (_) {}
      _applyUser(d);
    }
    return d != null;
  }
  Future<String?> getVariable(String varName) async { final d = await _sendSigned('$_apiPrefix/data/get', {'name': varName}, true); return d?['value']?.toString(); }
  Future<dynamic> getMetadata([String? key]) async {
    final d = await _sendSigned('$_apiPrefix/metadata/get', key != null && key.isNotEmpty ? {'key': key} : {}, true);
    if (d == null) return null;
    return (key != null && key.isNotEmpty) ? d['value'] : d['items'];
  }
  Future<bool> getFlag(String key, {bool defaultVal = false}) async {
    final d = await _sendSigned('$_apiPrefix/flags/check', {'key': key}, true);
    return (d != null && d['enabled'] is bool) ? d['enabled'] as bool : defaultVal;
  }
  Future<bool> checkFlag(String key, {bool defaultVal = false}) => getFlag(key, defaultVal: defaultVal);
  Future<Map<String, dynamic>?> getSignedScript(String name) async {
    final d = await _sendSigned('$_apiPrefix/scripts/get', {'name': name}, true);
    if (d == null) return null;
    try {
      final sp = (d['signedPayload'] ?? '').toString();
      final sig = (d['signature'] ?? '').toString();
      final claims = jsonDecode(sp) as Map<String, dynamic>;
      final kid = (claims['keyId'] ?? '').toString();
      final pem = _responseKeys[kid];
      if (pem == null || _Ed25519.keyIdFromPem(pem) != kid || !_Ed25519.verifyPem(pem, utf8.encode(sp), sig)) {
        response = AuthResponse(success: false, message: "Signed script verification failed.", code: "SCRIPT_INVALID");
        return null;
      }
      final content = (d['content'] ?? '').toString();
      final csha = _Ed25519.sha256Hex(utf8.encode(content));
      if (claims['type'] != 'legitauth.script.v1' || claims['name'] != name || claims['sha256'] != csha || (_appId.isNotEmpty && claims['appId'] != _appId)) {
        response = AuthResponse(success: false, message: "Signed script claim mismatch.", code: "SCRIPT_INVALID");
        return null;
      }
      return {'name': claims['name'], 'runtime': claims['runtime'] ?? d['runtime'] ?? 'text', 'content': content, 'sha256': csha};
    } catch (e) {
      response = AuthResponse(success: false, message: e.toString(), code: "SCRIPT_INVALID");
      return null;
    }
  }
  Future<bool> changePassword(String currentPassword, String newPassword) async {
    final d = await _sendSigned('$_apiPrefix/account/password', {'currentPassword': currentPassword, 'newPassword': newPassword}, true);
    if (d != null && _credKind == 'user') {
      final rnd = Random.secure();
      final salt = Uint8List.fromList(List<int>.generate(16, (_) => rnd.nextInt(256)));
      _credSalt = base64Encode(salt);
      _credVerifier = _Ed25519.pbkdf2Sha256B64(utf8.encode(newPassword), salt, 120000);
    }
    return d != null;
  }
  Future<Map<String, dynamic>?> checkUpdate() => _sendSigned('$_apiPrefix/update/check', {
    'owner_id': ownerId, 'secret': secret, 'app_name': name, 'version': version,
  }, false);
  Future<Map<String, dynamic>?> deviceStart() => _sendSigned('$_apiPrefix/device/start', {
    'owner_id': ownerId, 'secret': secret, 'app_name': name, 'hwid': getHWID(), 'installationPublicKey': _publicPem,
  }, false);
  Future<bool> devicePoll(String deviceCode) async {
    final proof = jsonEncode({'action': 'devicePoll', 'deviceCode': deviceCode});
    final sig = _Ed25519.sign(_seed, utf8.encode(proof));
    final d = await _sendSigned('$_apiPrefix/device/poll', {'deviceCode': deviceCode, 'signature': sig}, false);
    if (d != null && d['status'] == 'approved' && (d['token'] ?? '').toString().isNotEmpty) {
      _token = d['token'].toString(); _sessionId = (d['sessionId'] ?? '').toString();
      _appId = (d['application'] ?? '').toString(); devMessage = (d['devMessage'] ?? '').toString();
      serverVersion = (d['appVersion'] ?? '').toString();
      try { _deadlineMs = DateTime.parse((d['accessDeadline'] ?? '').toString()).toUtc().millisecondsSinceEpoch; } catch (_) {}
      _applyUser(d);
      _identitySnapshot = {'identityId': _identityId, 'identity': d['identity']};
      _offlineSession = false;
      _startHeartbeat();
      return true;
    }
    return false;
  }
  bool saveCredentials(String username, [String password = ""]) =>
      _storeSave("$_storageName.credentials", jsonEncode({'username': username, 'password': password}));
  (String, String)? loadCredentials() {
    final raw = _storeLoad("$_storageName.credentials");
    if (raw == null) return null;
    try {
      final doc = jsonDecode(raw) as Map<String, dynamic>;
      final u = (doc['username'] ?? '').toString();
      return u.isEmpty ? null : (u, (doc['password'] ?? '').toString());
    } catch (_) { return null; }
  }
  Future<bool> saveOffline() async {
    if (_token.isEmpty || _credKind.isEmpty) return false;
    final ch = await _sendSigned('$_apiPrefix/offline/challenge', {}, true);
    if (ch == null) return false;
    final op = jsonEncode({'action': 'offlinePermit', 'sessionId': _sessionId});
    final proof = jsonEncode({'challenge': ch['payload'], 'operation': op});
    final sig = _Ed25519.sign(_seed, utf8.encode(proof));
    final perm = await _sendSigned('$_apiPrefix/offline/permit', {'challengeId': ch['challengeId'], 'signature': sig}, true);
    if (perm == null) return false;
    final rec = {
      'appId': _appId, 'identityId': _identityId, 'kind': _credKind,
      'salt': _credSalt, 'verifier': _credVerifier, 'iterations': 120000, 'permit': perm,
      'trustedTime': _trustedNowMs(), 'localTime': DateTime.now().toUtc().millisecondsSinceEpoch, 'user': _identitySnapshot,
    };
    return _validOfflineRecord(rec) && _storeSave("$_storageName.offline.$_slot", jsonEncode(rec));
  }
  bool _validOfflineRecord(Map<String, dynamic>? rec) {
    if (rec == null) return false;
    try {
      final wall = DateTime.now().toUtc().millisecondsSinceEpoch;
      if (wall < _anchorWallMs || wall < ((rec['localTime'] as num?)?.toInt() ?? 0)) return false;
      final perm = rec['permit'] as Map<String, dynamic>;
      final sp = (perm['signedPayload'] ?? '').toString();
      final sig = (perm['signature'] ?? '').toString();
      final claims = jsonDecode(sp) as Map<String, dynamic>;
      final kid = (claims['keyId'] ?? '').toString();
      final pem = _responseKeys[kid];
      if (pem == null || _Ed25519.keyIdFromPem(pem) != kid || !_Ed25519.verifyPem(pem, utf8.encode(sp), sig)) return false;
      final recNow = _serverEpochMs == 0 ? ((rec['trustedTime'] as num).toInt() + wall - (rec['localTime'] as num).toInt()) : _trustedNowMs();
      return claims['type'] == 'legitauth.offline.v1' && claims['appId'] == rec['appId'] &&
          claims['subjectId'] == rec['identityId'] && claims['installationKeyHash'] == _installHash &&
          recNow + 5000 >= (claims['issuedAt'] as num).toInt() && recNow < (claims['expiresAt'] as num).toInt();
    } catch (_) { return false; }
  }
  bool _tryOfflineLogin(String kind, {String username = "", String password = "", String key = ""}) {
    final s = _slotOf(kind, kind == 'user' ? username : key);
    final raw = _storeLoad("$_storageName.offline.$s");
    if (raw == null) return false;
    try {
      final rec = jsonDecode(raw) as Map<String, dynamic>;
      if (!_validOfflineRecord(rec)) return false;
      final sec = kind == 'user' ? password : key;
      final salt = base64Decode((rec['salt'] ?? '').toString());
      final iters = (rec['iterations'] as num?)?.toInt() ?? 60000;
      if (_Ed25519.pbkdf2Sha256B64(utf8.encode(sec), salt, iters) != rec['verifier']) {
        response = AuthResponse(success: false, message: "Incorrect offline credentials.", code: "INVALID_CREDENTIALS");
        return false;
      }
      _slot = s; _offlineRecord = rec; _offlineSession = true;
      if (rec['user'] is Map<String, dynamic>) _applyUser(rec['user'] as Map<String, dynamic>);
      response = AuthResponse(success: true, message: "Signed in offline.", code: "OFFLINE_ACCESS");
      return true;
    } catch (_) { return false; }
  }
  Future<void> log(String message) async { await _sendSigned('$_apiPrefix/logs/add', {'message': message}, true); }
  Future<void> logout() async {
    _hbTimer?.cancel(); _hbTimer = null;
    if (_token.isNotEmpty) await _sendSigned('$_apiPrefix/session/logout', {}, true);
    _token = ""; _sessionId = ""; _deadlineMs = 0; _offlineSession = false; userData = UserData();
  }
}

class _Ed25519 {
  static final BigInt _q = (BigInt.one << 255) - BigInt.from(19);
  static final BigInt _l = (BigInt.one << 252) + BigInt.parse("27742317777372353535851937790883648493");
  static final BigInt _d = (BigInt.from(-121665) * _inv(BigInt.from(121666))) % _q;
  static final BigInt _i = BigInt.from(2).modPow((_q - BigInt.one) >> 2, _q);
  static final List<int> _spki = [0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
  static final List<BigInt> _b = () {
    final by = (BigInt.from(4) * _inv(BigInt.from(5))) % _q;
    final bx = _xrecover(by);
    return [bx, by, BigInt.one, (bx * by) % _q];
  }();

  static BigInt _inv(BigInt z) => (z % _q).modPow(_q - BigInt.two, _q);
  static BigInt _xrecover(BigInt y) {
    final xx = ((y * y - BigInt.one) * _inv(_d * y * y + BigInt.one)) % _q;
    var x = xx.modPow((_q + BigInt.from(3)) >> 3, _q);
    if ((x * x - xx) % _q != BigInt.zero) x = (x * _i) % _q;
    if (x.isOdd) x = _q - x;
    return x;
  }

  static List<BigInt> _add(List<BigInt> p1, List<BigInt> p2) {
    final a = ((p1[1] - p1[0]) * (p2[1] - p2[0])) % _q, b = ((p1[1] + p1[0]) * (p2[1] + p2[0])) % _q;
    final c = (BigInt.two * _d * p1[3] * p2[3]) % _q, d = (BigInt.two * p1[2] * p2[2]) % _q;
    final e = (b - a) % _q, f = (d - c) % _q, g = (d + c) % _q, h = (b + a) % _q;
    return [(e * f) % _q, (g * h) % _q, (f * g) % _q, (e * h) % _q];
  }
  static List<BigInt> _dbl(List<BigInt> p) {
    final a = (p[0] * p[0]) % _q, b = (p[1] * p[1]) % _q, c = (BigInt.two * p[2] * p[2]) % _q;
    final h = (a + b) % _q, e = (h - ((p[0] + p[1]) * (p[0] + p[1]))) % _q, g = (a - b) % _q, f = (c + g) % _q;
    return [(e * f) % _q, (g * h) % _q, (f * g) % _q, (e * h) % _q];
  }
  static List<BigInt> _mult(List<BigInt> pt, BigInt e) {
    var r = [BigInt.zero, BigInt.one, BigInt.one, BigInt.zero], c = pt;
    while (e > BigInt.zero) { if (e.isOdd) r = _add(r, c); c = _dbl(c); e >>= 1; }
    return r;
  }
  static BigInt _fromLe(List<int> b) { var r = BigInt.zero; for (var i = 0; i < b.length; i++) r |= BigInt.from(b[i]) << (8 * i); return r; }
  static Uint8List _toLe32(BigInt v) => Uint8List.fromList(List<int>.generate(32, (i) => ((v >> (8 * i)) & BigInt.from(0xff)).toInt()));
  static BigInt _clamp(Uint8List h) { final k = Uint8List.fromList(h.sublist(0, 32)); k[0] &= 248; k[31] = (k[31] & 127) | 64; return _fromLe(k); }
  static Uint8List _enc(List<BigInt> pt) {
    final zi = _inv(pt[2]), xp = (pt[0] * zi) % _q, yp = (pt[1] * zi) % _q;
    final o = _toLe32(yp); if (xp.isOdd) o[31] |= 0x80; return o;
  }
  static List<BigInt>? _dec(List<int> s) {
    if (s.length != 32) return null;
    final y = _fromLe(s) & ((BigInt.one << 255) - BigInt.one); if (y >= _q) return null;
    var x = _xrecover(y); if ((x.isOdd ? 1 : 0) != ((s[31] >> 7) & 1)) x = _q - x;
    return [x, y, BigInt.one, (x * y) % _q];
  }
  static String publicPemFromSeed(Uint8List seed) {
    final h = _sha512(seed), pub = _enc(_mult(_b, _clamp(h)));
    return "-----BEGIN PUBLIC KEY-----\n${base64Encode([..._spki, ...pub])}\n-----END PUBLIC KEY-----\n";
  }
  static String keyIdFromPem(String pem) {
    final b = pem.replaceAll("-----BEGIN PUBLIC KEY-----", "").replaceAll("-----END PUBLIC KEY-----", "").replaceAll(RegExp(r'\s+'), "");
    return sha256Hex(base64Decode(b));
  }
  static String sign(Uint8List seed, List<int> msg) {
    final h = _sha512(seed), a = _clamp(h), pf = h.sublist(32, 64), pub = _enc(_mult(_b, a));
    final r = _fromLe(_sha512([...pf, ...msg])) % _l, rEnc = _enc(_mult(_b, r));
    final k = _fromLe(_sha512([...rEnc, ...pub, ...msg])) % _l, s = (r + k * a) % _l;
    return base64Encode([...rEnc, ..._toLe32(s)]);
  }
  static bool verifyPem(String pem, List<int> msg, String sigB64) {
    try {
      final der = base64Decode(pem.replaceAll("-----BEGIN PUBLIC KEY-----", "").replaceAll("-----END PUBLIC KEY-----", "").replaceAll(RegExp(r'\s+'), ""));
      if (der.length != 44) return false;
      final pub = der.sublist(12, 44), sig = base64Decode(sigB64.trim());
      if (sig.length != 64) return false;
      final rB = sig.sublist(0, 32), s = _fromLe(sig.sublist(32, 64));
      if (s >= _l) return false;
      final ptA = _dec(pub), ptR = _dec(rB); if (ptA == null || ptR == null) return false;
      final k = _fromLe(_sha512([...rB, ...pub, ...msg])) % _l;
      final lhs = _mult(_b, s), rhs = _add(ptR, _mult(ptA, k));
      return ((lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _q) == BigInt.zero && ((lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _q) == BigInt.zero;
    } catch (_) { return false; }
  }

  static String sha256Hex(List<int> msg) => _sha256(msg).map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  static Uint8List _hmacSha256(List<int> key, List<int> data) {
    final k = List<int>.filled(64, 0);
    final kb = key.length > 64 ? _sha256(key) : key;
    for (var i = 0; i < kb.length; i++) k[i] = kb[i];
    final ik = List<int>.generate(64, (i) => k[i] ^ 0x36)..addAll(data);
    final inner = _sha256(ik);
    final ok = List<int>.generate(64, (i) => k[i] ^ 0x5c)..addAll(inner);
    return _sha256(ok);
  }
  static String pbkdf2Sha256B64(List<int> pw, List<int> salt, int iterations) {
    final rounds = iterations > 0 ? iterations : 120000;
    final blk = [...salt, 0, 0, 0, 1];
    var u = _hmacSha256(pw, blk);
    final acc = Uint8List.fromList(u);
    for (var i = 1; i < rounds; i++) {
      u = _hmacSha256(pw, u);
      for (var j = 0; j < 32; j++) acc[j] ^= u[j];
    }
    return base64Encode(acc);
  }
  static Uint8List _sha256(List<int> msg) {
    const k = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    final h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    final buf = List<int>.from(msg)..add(0x80); while (buf.length % 64 != 56) buf.add(0);
    final bl = msg.length * 8; for (var i = 7; i >= 0; i--) buf.add((bl >> (i * 8)) & 0xff);
    int ror(int x, int n) => ((x & 0xffffffff) >> n) | ((x << (32 - n)) & 0xffffffff);
    for (var off = 0; off < buf.length; off += 64) {
      final w = List<int>.filled(64, 0);
      for (var i = 0; i < 16; i++) w[i] = (buf[off+i*4]<<24)|(buf[off+i*4+1]<<16)|(buf[off+i*4+2]<<8)|buf[off+i*4+3];
      for (var i = 16; i < 64; i++) w[i] = (w[i-16] + (ror(w[i-15],7)^ror(w[i-15],18)^((w[i-15]&0xffffffff)>>3)) + w[i-7] + (ror(w[i-2],17)^ror(w[i-2],19)^((w[i-2]&0xffffffff)>>10))) & 0xffffffff;
      var a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
      for (var i = 0; i < 64; i++) {
        final t1 = (hh + (ror(e,6)^ror(e,11)^ror(e,25)) + ((e&f)^((~e)&g)) + k[i] + w[i]) & 0xffffffff;
        final t2 = ((ror(a,2)^ror(a,13)^ror(a,22)) + ((a&b)^(a&c)^(b&c))) & 0xffffffff;
        hh=g; g=f; f=e; e=(d+t1)&0xffffffff; d=c; c=b; b=a; a=(t1+t2)&0xffffffff;
      }
      final vals = [a,b,c,d,e,f,g,hh]; for (var i=0;i<8;i++) h[i] = (h[i]+vals[i])&0xffffffff;
    }
    final out = Uint8List(32); for (var i=0;i<8;i++) { out[i*4]=(h[i]>>24)&0xff; out[i*4+1]=(h[i]>>16)&0xff; out[i*4+2]=(h[i]>>8)&0xff; out[i*4+3]=h[i]&0xff; } return out;
  }
  static Uint8List _sha512(List<int> msg) {
    final k = [0x428a2f98d728ae22,0x7137449123ef65cd,0xb5c0fbcfec4d3b2f,0xe9b5dba58189dbbc,0x3956c25bf348b538,0x59f111f1b605d019,0x923f82a4af194f9b,0xab1c5ed5da6d8118,0xd807aa98a3030242,0x12835b0145706fbe,0x243185be4ee4b28c,0x550c7dc3d5ffb4e2,0x72be5d74f27b896f,0x80deb1fe3b1696b1,0x9bdc06a725c71235,0xc19bf174cf692694,0xe49b69c19ef14ad2,0xefbe4786384f25e3,0x0fc19dc68b8cd5b5,0x240ca1cc77ac9c65,0x2de92c6f592b0275,0x4a7484aa6ea6e483,0x5cb0a9dcbd41fbd4,0x76f988da831153b5,0x983e5152ee66dfab,0xa831c66d2db43210,0xb00327c898fb213f,0xbf597fc7beef0ee4,0xc6e00bf33da88fc2,0xd5a79147930aa725,0x06ca6351e003826f,0x142929670a0e6e70,0x27b70a8546d22ffc,0x2e1b21385c26c926,0x4d2c6dfc5ac42aed,0x53380d139d95b3df,0x650a73548baf63de,0x766a0abb3c77b2a8,0x81c2c92e47edaee6,0x92722c851482353b,0xa2bfe8a14cf10364,0xa81a664bbc423001,0xc24b8b70d0f89791,0xc76c51a30654be30,0xd192e819d6ef5218,0xd69906245565a910,0xf40e35855771202a,0x106aa07032bbd1b8,0x19a4c116b8d2d0c8,0x1e376c085141ab53,0x2748774cdf8eeb99,0x34b0bcb5e19b48a8,0x391c0cb3c5c95a63,0x4ed8aa4ae3418acb,0x5b9cca4f7763e373,0x682e6ff3d6b2b8a3,0x748f82ee5defb2fc,0x78a5636f43172f60,0x84c87814a1f0ab72,0x8cc702081a6439ec,0x90befffa23631e28,0xa4506cebde82bde9,0xbef9a3f7b2c67915,0xc67178f2e372532b,0xca273eceea26619c,0xd186b8c721c0c207,0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178,0x06f067aa72176fba,0x0a637dc5a2c898a6,0x113f9804bef90dae,0x1b710b35131c471b,0x28db77f523047d84,0x32caab7b40c72493,0x3c9ebe0a15c9bebc,0x431d67c49c100d4c,0x4cc5d4becb3e42b6,0x597f299cfc657e2a,0x5fcb6fab3ad6faec,0x6c44198c4a475817];
    final h = [0x6a09e667f3bcc908,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1,0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179];
    final buf = List<int>.from(msg)..add(0x80); while (buf.length % 128 != 112) buf.add(0);
    for (var i = 0; i < 8; i++) buf.add(0);
    final bl = msg.length * 8; for (var i = 7; i >= 0; i--) buf.add((bl >> (i * 8)) & 0xff);
    int ror(int x, int n) => (x >>> n) | (x << (64 - n));
    for (var off = 0; off < buf.length; off += 128) {
      final w = List<int>.filled(80, 0);
      for (var i = 0; i < 16; i++) { var v = 0; for (var b = 0; b < 8; b++) v = (v << 8) | buf[off+i*8+b]; w[i] = v; }
      for (var i = 16; i < 80; i++) w[i] = w[i-16] + (ror(w[i-15],1)^ror(w[i-15],8)^(w[i-15]>>>7)) + w[i-7] + (ror(w[i-2],19)^ror(w[i-2],61)^(w[i-2]>>>6));
      var a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
      for (var i = 0; i < 80; i++) {
        final t1 = hh + (ror(e,14)^ror(e,18)^ror(e,41)) + ((e&f)^((~e)&g)) + k[i] + w[i];
        final t2 = (ror(a,28)^ror(a,34)^ror(a,39)) + ((a&b)^(a&c)^(b&c));
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
      }
      final vals = [a,b,c,d,e,f,g,hh]; for (var i=0;i<8;i++) h[i] += vals[i];
    }
    final out = Uint8List(64); for (var i=0;i<8;i++) for (var b=0;b<8;b++) out[i*8+b]=(h[i]>>>((7-b)*8))&0xff; return out;
  }
}
