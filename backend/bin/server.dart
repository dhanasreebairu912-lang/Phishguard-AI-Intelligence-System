import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as io;
import 'package:shelf_router/shelf_router.dart';

import '../lib/security/data_masker.dart';
import '../lib/security/session_manager.dart';

/// PhishGuard Dart Shelf API Gateway (hardened).
/// Preserves all existing analysis, QR, and review routes while adding
/// session verification, inactivity timeout, RBAC guards, rate limiting,
/// and strict HTTPS enforcement guidance for production deployments.
Future<void> main() async {
  final port = int.parse(Platform.environment['DART_BACKEND_PORT'] ?? '8080');
  final isProduction = Platform.environment['ENV'] == 'production';
  final n8nAnalyzeUrl = Platform.environment['N8N_WEBHOOK_URL'] ??
      'http://localhost:5678/webhook/phishguard-analyze';
  final n8nReviewUrl = Platform.environment['N8N_REVIEW_WEBHOOK_URL'] ??
      'http://localhost:5678/webhook/phishguard-review';
  final n8nSecret = Platform.environment['N8N_WEBHOOK_SECRET'] ?? '';
  final fileProcessorUrl = Platform.environment['FILE_PROCESSOR_URL'] ??
      'http://localhost:8090';

  final sessions = SessionManager(
    sessionTtl: const Duration(hours: 8),
    inactivityTimeout: Duration(
      seconds: int.tryParse(Platform.environment['SESSION_INACTIVITY_SEC'] ?? '900') ?? 900,
    ),
  );

  // Per-IP sliding window rate limiter for auth endpoints
  final authAttempts = <String, List<DateTime>>{};
  bool allowAuthRequest(String key, {int maxPerMinute = 10}) {
    final now = DateTime.now().toUtc();
    final window = authAttempts.putIfAbsent(key, () => []);
    window.removeWhere((t) => now.difference(t) > const Duration(minutes: 1));
    if (window.length >= maxPerMinute) return false;
    window.add(now);
    return true;
  }

  SessionRecord? authenticate(Request req) {
    final header = req.headers['authorization'] ?? '';
    if (!header.startsWith('Bearer ')) return null;
    final token = header.substring(7).trim();
    if (token.isEmpty) return null;
    return sessions.validateAccessToken(token);
  }

  Response jsonResponse(int status, Map<String, dynamic> body) {
    return Response(
      status,
      body: jsonEncode(body),
      headers: {
        'content-type': 'application/json',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
        if (isProduction)
          'strict-transport-security': 'max-age=31536000; includeSubDomains',
      },
    );
  }

  final router = Router();

  router.get('/health', (Request req) {
    return jsonResponse(200, {
      'status': 'ok',
      'service': 'phishguard-dart-backend',
      'timestamp': DateTime.now().toUtc().toIso8601String(),
    });
  });

  // Token rotation endpoint (detects refresh-token replay)
  router.post('/api/auth/refresh', (Request req) async {
    final ip = (req.headers['x-forwarded-for'] ?? 'local').split(',').first.trim();
    if (!allowAuthRequest('refresh:$ip', maxPerMinute: 20)) {
      return jsonResponse(429, {'error': 'Too many requests. Try again shortly.'});
    }
    final raw = await req.readAsString();
    final body = jsonDecode(raw) as Map<String, dynamic>;
    final refreshToken = (body['refresh_token'] ?? '').toString();
    final rotated = sessions.rotateRefreshToken(refreshToken);
    if (rotated == null) {
      return jsonResponse(401, {'error': 'Session expired or invalid.'});
    }
    return jsonResponse(200, {
      'session_id': rotated.sessionId,
      'access_token': rotated.accessToken,
      'refresh_token': rotated.refreshToken,
      'expires_at': rotated.expiresAt.toIso8601String(),
    });
  });

  router.post('/api/auth/logout', (Request req) {
    final session = authenticate(req);
    if (session != null) {
      sessions.revokeSession(session.id, reason: 'user_logout');
    }
    return jsonResponse(200, {'status': 'logged_out'});
  });

  router.post('/api/auth/logout-all', (Request req) {
    final session = authenticate(req);
    if (session == null) {
      return jsonResponse(401, {'error': 'Authentication required.'});
    }
    final revoked = sessions.revokeAllForUser(session.userId);
    return jsonResponse(200, {'status': 'ok', 'revoked_sessions': revoked});
  });

  // Preserved endpoint: POST /api/analyze
  router.post('/api/analyze', (Request req) async {
    final raw = await req.readAsString();
    final Map<String, dynamic> body;
    try {
      body = jsonDecode(raw) as Map<String, dynamic>;
    } catch (_) {
      return jsonResponse(400, {'error': 'Invalid JSON payload.'});
    }

    final content = (body['content'] ?? '').toString().trim();
    if (content.isEmpty) {
      return jsonResponse(400, {'error': 'Field "content" is required.'});
    }

    try {
      final upstream = await http
          .post(
            Uri.parse(n8nAnalyzeUrl),
            headers: {
              'Content-Type': 'application/json',
              if (n8nSecret.isNotEmpty) 'X-PhishGuard-Secret': n8nSecret,
            },
            body: jsonEncode({
              'input_category': body['input_category'] ?? 'message',
              'sanitized_content': content,
              'headers': body['headers'],
              'consent_third_party_ai': body['consent_third_party_ai'] == true,
            }),
          )
          .timeout(const Duration(seconds: 40));

      if (upstream.statusCode >= 400) {
        return jsonResponse(502, {
          'verdict': 'UNVERIFIED_REPORT',
          'requires_human_review': true,
          'error':
              'Automation workflow returned HTTP ${upstream.statusCode}. Never treat failed checks as safe.',
        });
      }

      return Response.ok(
        upstream.body,
        headers: {'content-type': 'application/json'},
      );
    } catch (err) {
      return jsonResponse(504, {
        'verdict': 'UNVERIFIED_REPORT',
        'requires_human_review': true,
        'error': 'Analysis workflow unavailable or timed out.',
      });
    }
  });

  // Preserved endpoint: POST /api/qr/scan
  router.post('/api/qr/scan', (Request req) async {
    final raw = await req.readAsString();
    final body = jsonDecode(raw) as Map<String, dynamic>;
    final payload = (body['payload'] ?? '').toString().trim();
    if (payload.isEmpty) {
      return jsonResponse(400, {'error': 'QR payload is required.'});
    }

    return jsonResponse(200, {
      'status': 'forwarded_for_inspection',
      'decoded_payload': payload,
      'auto_opened': false,
      'file_processor_url_configured': fileProcessorUrl.isNotEmpty,
    });
  });

  // Preserved endpoint with server-side RBAC check: POST /api/reports/<id>/review
  router.post('/api/reports/<id>/review', (Request req, String id) async {
    final session = authenticate(req);
    if (session == null ||
        (session.role != 'reviewer' && session.role != 'admin')) {
      return jsonResponse(403, {'error': 'Authorized reviewer access required.'});
    }

    final raw = await req.readAsString();
    final body = jsonDecode(raw) as Map<String, dynamic>;
    final decision = (body['decision'] ?? '').toString();
    if (decision != 'CONFIRMED_SCAM' && decision != 'NOT_CONFIRMED') {
      return jsonResponse(400, {
        'error': 'Decision must be CONFIRMED_SCAM or NOT_CONFIRMED.',
      });
    }

    final upstream = await http
        .post(
          Uri.parse(n8nReviewUrl),
          headers: {
            'Content-Type': 'application/json',
            if (n8nSecret.isNotEmpty) 'X-PhishGuard-Secret': n8nSecret,
          },
          body: jsonEncode({...body, 'report_id': id}),
        )
        .timeout(const Duration(seconds: 15));

    return Response(
      upstream.statusCode,
      body: upstream.body,
      headers: {'content-type': 'application/json'},
    );
  });

  // RBAC-enforced Admin overview route (masks personal identifiers)
  router.get('/api/admin/overview', (Request req) {
    final session = authenticate(req);
    if (session == null || session.role != 'admin') {
      return jsonResponse(403, {'error': 'Administrator role required.'});
    }
    final clientIp =
        (req.headers['x-forwarded-for'] ?? '127.0.0.1').split(',').first.trim();
    return jsonResponse(200, {
      'requester_ip_masked': DataMasker.maskIp(clientIp),
      'database_status': 'configured_via_server_env',
      'n8n_configured': n8nAnalyzeUrl.isNotEmpty,
      'file_processor_configured': fileProcessorUrl.isNotEmpty,
    });
  });

  // Enforce HTTPS behind reverse proxy in production
  Middleware httpsEnforcement() => (Handler inner) => (Request req) {
        if (isProduction) {
          final proto = (req.headers['x-forwarded-proto'] ?? 'http').toLowerCase();
          if (proto != 'https') {
            return jsonResponse(403, {'error': 'HTTPS is required in production.'});
          }
        }
        return inner(req);
      };

  final handler = const Pipeline()
      .addMiddleware(logRequests())
      .addMiddleware(httpsEnforcement())
      .addHandler(router.call);

  final server = await io.serve(handler, InternetAddress.anyIPv4, port);
  print('PhishGuard Dart backend listening on http://${server.address.host}:${server.port}');
}
