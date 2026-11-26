// ============================================================================
// 🛡️ LegitAuth Official Dart & Flutter SDK (v2.5)
// Cross-Platform Mobile & Desktop Licensing & HWID Verification
// Compatible with Dart 3.0+ & Flutter 3.x • Clean JSON Model
// ============================================================================

import 'dart:convert';
import 'dart:io';

class UserData {
  String username = "";
  String expiresAt = "";
  String hwid = "";
  String rank = "Member";
  String ip = "";
}

class AuthResponse {
  bool success = false;
  String message = "";
  AuthResponse({this.success = false, this.message = ""});
}

class LegitAuthApp {
  final String name;
  final String ownerId;
  final String secret;
  final String version;
  final String apiUrl;
  UserData userData = UserData();
  AuthResponse response = AuthResponse(success: true, message: "Initialized Successfully");

  LegitAuthApp({
    required this.name,
    required this.ownerId,
    required this.secret,
    this.version = "1.0.0",
    this.apiUrl = "https://legitauth.site/api/client",
  });

  String getHWID() {
    try {
      if (Platform.isWindows) {
        final result = Process.runSync('reg', [
          'query',
          r'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography',
          '/v',
          'MachineGuid'
        ]);
        if (result.exitCode == 0) {
          final lines = result.stdout.toString().split('\n');
          for (var l in lines) {
            if (l.contains('MachineGuid')) {
              final parts = l.trim().split(RegExp(r'\s+'));
              if (parts.isNotEmpty) return parts.last;
            }
          }
        }
      }
    } catch (_) {}
    return "DART_CLIENT_${Platform.operatingSystem}_${Platform.localHostname}";
  }

  Future<bool> _post(String endpoint, Map<String, dynamic> payload) async {
    final client = HttpClient();
    try {
      final uri = Uri.parse("${apiUrl.replaceAll(RegExp(r'/+$'), '')}$endpoint");
      final req = await client.postUrl(uri);
      req.headers.contentType = ContentType.json;
      req.headers.set('User-Agent', 'LegitAuth-Dart/2.5');
      req.write(jsonEncode(payload));

      final res = await req.close();
      final resBody = await res.transform(utf8.decoder).join();
      final data = jsonDecode(resBody) as Map<String, dynamic>;

      final success = data['success'] == true;
      final msg = data['message'] ?? data['detail'] ?? "Server response code: ${res.statusCode}";

      response = AuthResponse(success: success, message: msg.toString());

      if (success) {
        if (data['user'] is Map<String, dynamic>) {
          final u = data['user'] as Map<String, dynamic>;
          userData.username = (u['username'] ?? payload['username'] ?? "").toString();
          userData.expiresAt = (u['expires_at'] ?? "Lifetime").toString();
          userData.hwid = (u['hwid'] ?? payload['hwid'] ?? "").toString();
        }
        return true;
      }
      return false;
    } catch (e) {
      response = AuthResponse(success: false, message: e.toString());
      return false;
    } finally {
      client.close();
    }
  }

  Future<bool> login(String username, String password) async {
    return _post('/login', {
      'owner_id': ownerId,
      'secret': secret,
      'app_name': name,
      'username': username,
      'password': password,
      'hwid': getHWID(),
    });
  }

  Future<bool> license(String key) async {
    return _post('/login', {
      'owner_id': ownerId,
      'secret': secret,
      'app_name': name,
      'license_key': key,
      'hwid': getHWID(),
    });
  }

  Future<bool> register(String username, String password, String key) async {
    return _post('/register', {
      'owner_id': ownerId,
      'secret': secret,
      'app_name': name,
      'username': username,
      'password': password,
      'license_key': key,
      'hwid': getHWID(),
    });
  }

  Future<bool> checkSession() async {
    return _post('/session-check', {
      'owner_id': ownerId,
      'secret': secret,
      'app_name': name,
      'username': userData.username,
      'hwid': getHWID(),
    });
  }
}
