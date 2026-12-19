import 'dart:async';
import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:local_auth/local_auth.dart';

class BiometricCapability {
  final bool deviceSupported;
  final bool enrolled;
  final bool hasFingerprint;
  final String message;

  const BiometricCapability({
    required this.deviceSupported,
    required this.enrolled,
    required this.hasFingerprint,
    required this.message,
  });
}

class AuthOutcome {
  final bool success;
  final bool timedOut;
  final String message;
  final String? accessToken;

  const AuthOutcome({
    required this.success,
    required this.message,
    this.timedOut = false,
    this.accessToken,
  });
}

/// Manages password + OS-local biometric 2FA binding.
/// Security notes:
/// - Fingerprint verification is performed strictly by the trusted OS.
/// - PhishGuard never collects, uploads, or stores fingerprint images or templates.
/// - Local biometric success unlocks a platform-protected refresh token that is
///   ALWAYS validated server-side against the Dart backend before granting access.
class AuthService {
  final String baseUrl;
  final Duration verificationTimeout;
  final LocalAuthentication _localAuth = LocalAuthentication();
  final FlutterSecureStorage _secureStorage = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
  );

  static const _refreshTokenKey = 'pg_biometric_bound_refresh';
  static const _consentKey = 'pg_biometric_consent_granted';

  String? _inMemoryAccessToken;

  AuthService({
    required this.baseUrl,
    this.verificationTimeout = const Duration(seconds: 30),
  });

  String? get accessToken => _inMemoryAccessToken;

  Future<BiometricCapability> checkBiometricCapability() async {
    final supported = await _localAuth.isDeviceSupported();
    if (!supported) {
      return const BiometricCapability(
        deviceSupported: false,
        enrolled: false,
        hasFingerprint: false,
        message: 'This device does not support biometric verification.',
      );
    }
    final canCheck = await _localAuth.canCheckBiometrics;
    final available = await _localAuth.getAvailableBiometrics();
    final hasFingerprint = available.contains(BiometricType.fingerprint) ||
        available.contains(BiometricType.strong);
    if (!canCheck || available.isEmpty) {
      return const BiometricCapability(
        deviceSupported: true,
        enrolled: false,
        hasFingerprint: false,
        message: 'No biometrics are enrolled on this device.',
      );
    }
    return BiometricCapability(
      deviceSupported: true,
      enrolled: true,
      hasFingerprint: hasFingerprint,
      message: hasFingerprint
          ? 'Fingerprint verification is available through the device OS.'
          : 'Biometric authentication is enrolled on this device.',
    );
  }

  /// First factor: verifies password against the Dart backend with timeout.
  Future<AuthOutcome> loginWithPassword({
    required String email,
    required String password,
    bool enableBiometricConsent = false,
  }) async {
    try {
      final response = await http
          .post(
            Uri.parse('$baseUrl/api/auth/login'),
            headers: const {'Content-Type': 'application/json'},
            body: jsonEncode({'email': email.trim(), 'password': password}),
          )
          .timeout(verificationTimeout);

      if (response.statusCode != 200) {
        // Always return generic auth errors to prevent account enumeration.
        return const AuthOutcome(
          success: false,
          message: 'Unable to sign in with the supplied credentials.',
        );
      }

      final data = jsonDecode(response.body) as Map<String, dynamic>;
      _inMemoryAccessToken = data['access_token'] as String?;
      final refreshToken = data['refresh_token'] as String?;

      if (enableBiometricConsent && refreshToken != null) {
        await _secureStorage.write(key: _refreshTokenKey, value: refreshToken);
        await _secureStorage.write(key: _consentKey, value: 'true');
      }

      return AuthOutcome(
        success: true,
        message: 'Signed in.',
        accessToken: _inMemoryAccessToken,
      );
    } on TimeoutException {
      _inMemoryAccessToken = null;
      return const AuthOutcome(
        success: false,
        timedOut: true,
        message: 'Verification timed out. Please restart sign-in.',
      );
    } catch (_) {
      _inMemoryAccessToken = null;
      return const AuthOutcome(
        success: false,
        message: 'Network error during verification. No access was granted.',
      );
    }
  }

  /// Second factor: prompts OS biometric check with explicit timeout, then
  /// exchanges the protected refresh token with the Dart backend.
  Future<AuthOutcome> unlockWithBiometrics() async {
    final consent = await _secureStorage.read(key: _consentKey);
    final protectedRefresh = await _secureStorage.read(key: _refreshTokenKey);
    if (consent != 'true' || protectedRefresh == null || protectedRefresh.isEmpty) {
      return const AuthOutcome(
        success: false,
        message: 'Sign in with your password and enable fingerprint unlock first.',
      );
    }

    final capability = await checkBiometricCapability();
    if (!capability.deviceSupported || !capability.enrolled) {
      return AuthOutcome(success: false, message: capability.message);
    }

    try {
      final verified = await _localAuth
          .authenticate(
            localizedReason: 'Verify your identity to unlock your PhishGuard session',
            options: const AuthenticationOptions(
              biometricOnly: true,
              stickyAuth: false,
              useErrorDialogs: true,
            ),
          )
          .timeout(verificationTimeout);

      if (!verified) {
        return const AuthOutcome(
          success: false,
          message: 'Biometric verification was canceled or not recognized.',
        );
      }

      // Exchange protected refresh token with the Dart backend (never trust local check alone)
      final response = await http
          .post(
            Uri.parse('$baseUrl/api/auth/refresh'),
            headers: const {'Content-Type': 'application/json'},
            body: jsonEncode({'refresh_token': protectedRefresh}),
          )
          .timeout(verificationTimeout);

      if (response.statusCode != 200) {
        await clearLocalSession();
        return const AuthOutcome(
          success: false,
          message: 'Your server session expired. Sign in again with your password.',
        );
      }

      final data = jsonDecode(response.body) as Map<String, dynamic>;
      _inMemoryAccessToken = data['access_token'] as String?;
      final nextRefresh = data['refresh_token'] as String?;
      if (nextRefresh != null) {
        await _secureStorage.write(key: _refreshTokenKey, value: nextRefresh);
      }

      return AuthOutcome(
        success: true,
        message: 'Session unlocked.',
        accessToken: _inMemoryAccessToken,
      );
    } on TimeoutException {
      return const AuthOutcome(
        success: false,
        timedOut: true,
        message: 'Fingerprint verification timed out. Please try again.',
      );
    } catch (_) {
      return const AuthOutcome(
        success: false,
        message: 'Biometric verification failed. Use your password instead.',
      );
    }
  }

  Future<void> clearLocalSession() async {
    _inMemoryAccessToken = null;
    await _secureStorage.delete(key: _refreshTokenKey);
    await _secureStorage.delete(key: _consentKey);
  }
}
