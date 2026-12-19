import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

class SessionRecord {
  final String id;
  final String userId;
  final String role;
  String accessTokenHash;
  String refreshTokenHash;
  String? previousRefreshHash;
  final DateTime createdAt;
  DateTime lastActivityAt;
  final DateTime expiresAt;
  final Duration inactivityTimeout;
  DateTime? revokedAt;
  String? revocationReason;

  SessionRecord({
    required this.id,
    required this.userId,
    required this.role,
    required this.accessTokenHash,
    required this.refreshTokenHash,
    required this.createdAt,
    required this.lastActivityAt,
    required this.expiresAt,
    required this.inactivityTimeout,
  });

  bool get isActive {
    final now = DateTime.now().toUtc();
    if (revokedAt != null) return false;
    if (now.isAfter(expiresAt)) return false;
    if (now.difference(lastActivityAt) > inactivityTimeout) return false;
    return true;
  }
}

class IssuedSessionTokens {
  final String sessionId;
  final String accessToken;
  final String refreshToken;
  final DateTime expiresAt;

  const IssuedSessionTokens({
    required this.sessionId,
    required this.accessToken,
    required this.refreshToken,
    required this.expiresAt,
  });
}

/// Manages server-side sessions with opaque tokens (only SHA-256 hashes stored),
/// inactivity timeout, refresh-token rotation with replay detection,
/// single-session revocation, and logout-all-devices.
/// Swap the internal map for PostgreSQL `user_sessions` queries in production clusters.
class SessionManager {
  final Duration sessionTtl;
  final Duration inactivityTimeout;
  final Random _random = Random.secure();
  final Map<String, SessionRecord> _byId = {};
  final Map<String, String> _byAccessHash = {};
  final Map<String, String> _byRefreshHash = {};

  SessionManager({
    this.sessionTtl = const Duration(hours: 8),
    this.inactivityTimeout = const Duration(minutes: 15),
  });

  String _generateToken() {
    final bytes = List<int>.generate(32, (_) => _random.nextInt(256));
    return base64Url.encode(bytes).replaceAll('=', '');
  }

  String _sha256(String token) =>
      sha256.convert(utf8.encode(token)).toString();

  IssuedSessionTokens createSession({
    required String userId,
    required String role,
  }) {
    final id = _generateToken().substring(0, 16);
    final accessToken = _generateToken();
    final refreshToken = _generateToken();
    final accessHash = _sha256(accessToken);
    final refreshHash = _sha256(refreshToken);
    final now = DateTime.now().toUtc();
    final expiresAt = now.add(sessionTtl);

    final record = SessionRecord(
      id: id,
      userId: userId,
      role: role,
      accessTokenHash: accessHash,
      refreshTokenHash: refreshHash,
      createdAt: now,
      lastActivityAt: now,
      expiresAt: expiresAt,
      inactivityTimeout: inactivityTimeout,
    );

    _byId[id] = record;
    _byAccessHash[accessHash] = id;
    _byRefreshHash[refreshHash] = id;

    return IssuedSessionTokens(
      sessionId: id,
      accessToken: accessToken,
      refreshToken: refreshToken,
      expiresAt: expiresAt,
    );
  }

  SessionRecord? validateAccessToken(String token) {
    final hash = _sha256(token);
    final id = _byAccessHash[hash];
    if (id == null) return null;
    final record = _byId[id];
    if (record == null || !record.isActive) {
      if (record != null && record.revokedAt == null) {
        record.revokedAt = DateTime.now().toUtc();
        record.revocationReason = 'expired_or_inactivity';
      }
      return null;
    }
    record.lastActivityAt = DateTime.now().toUtc();
    return record;
  }

  /// Rotates both access and refresh tokens. Replaying a previous refresh token
  /// immediately revokes the entire session family.
  IssuedSessionTokens? rotateRefreshToken(String refreshToken) {
    final hash = _sha256(refreshToken);
    final id = _byRefreshHash[hash];
    if (id == null) {
      // Detect replay against previous rotated hashes
      for (final rec in _byId.values) {
        if (rec.previousRefreshHash == hash) {
          revokeSession(rec.id, reason: 'refresh_token_replay_detected');
          break;
        }
      }
      return null;
    }

    final record = _byId[id];
    if (record == null || !record.isActive) return null;

    _byAccessHash.remove(record.accessTokenHash);
    _byRefreshHash.remove(record.refreshTokenHash);

    final nextAccess = _generateToken();
    final nextRefresh = _generateToken();
    record.previousRefreshHash = record.refreshTokenHash;
    record.accessTokenHash = _sha256(nextAccess);
    record.refreshTokenHash = _sha256(nextRefresh);
    record.lastActivityAt = DateTime.now().toUtc();

    _byAccessHash[record.accessTokenHash] = record.id;
    _byRefreshHash[record.refreshTokenHash] = record.id;

    return IssuedSessionTokens(
      sessionId: record.id,
      accessToken: nextAccess,
      refreshToken: nextRefresh,
      expiresAt: record.expiresAt,
    );
  }

  void revokeSession(String sessionId, {String reason = 'user_logout'}) {
    final record = _byId[sessionId];
    if (record == null) return;
    record.revokedAt = DateTime.now().toUtc();
    record.revocationReason = reason;
    _byAccessHash.remove(record.accessTokenHash);
    _byRefreshHash.remove(record.refreshTokenHash);
  }

  int revokeAllForUser(String userId, {String reason = 'logout_all_devices'}) {
    var count = 0;
    for (final record in _byId.values) {
      if (record.userId == userId && record.revokedAt == null) {
        revokeSession(record.id, reason: reason);
        count++;
      }
    }
    return count;
  }
}
