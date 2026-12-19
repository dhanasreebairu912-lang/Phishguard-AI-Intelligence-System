import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';

/// Authenticated AES-256-GCM encryption for sensitive PII at rest.
/// Keys are loaded strictly from environment variables (never hardcoded)
/// and versioned to support seamless key rotation.
class DataEncryptor {
  final AesGcm _aesGcm = AesGcm.with256bits();
  final Map<int, SecretKey> _keys;
  final int activeVersion;

  DataEncryptor._(this._keys, this.activeVersion);

  factory DataEncryptor.fromEnvironment() {
    final activeRaw = Platform.environment['DATA_ENCRYPTION_KEY_B64']?.trim();
    if (activeRaw == null || activeRaw.isEmpty) {
      throw StateError(
        'DATA_ENCRYPTION_KEY_B64 must be set to a base64-encoded 32-byte key.',
      );
    }
    final activeVersion =
        int.tryParse(Platform.environment['DATA_ENCRYPTION_KEY_VERSION'] ?? '1') ?? 1;
    final keys = <int, SecretKey>{
      activeVersion: _decodeKey(activeRaw),
    };

    // Optional previous key for zero-downtime key rotation reads
    final prevRaw = Platform.environment['DATA_ENCRYPTION_KEY_PREV_B64']?.trim();
    if (prevRaw != null && prevRaw.isNotEmpty) {
      keys[activeVersion - 1] = _decodeKey(prevRaw);
    }
    return DataEncryptor._(keys, activeVersion);
  }

  static SecretKey _decodeKey(String b64) {
    final bytes = base64Decode(b64);
    if (bytes.length != 32) {
      throw ArgumentError('AES-256-GCM encryption key must decode to 32 bytes.');
    }
    return SecretKey(bytes);
  }

  Future<String> encrypt(String plaintext) async {
    final key = _keys[activeVersion]!;
    final nonce = _aesGcm.newNonce();
    final secretBox = await _aesGcm.encrypt(
      utf8.encode(plaintext),
      secretKey: key,
      nonce: nonce,
    );
    return jsonEncode({
      'v': activeVersion,
      'n': base64Encode(secretBox.nonce),
      'c': base64Encode(secretBox.cipherText),
      'm': base64Encode(secretBox.mac.bytes),
    });
  }

  Future<String> decrypt(String envelope) async {
    final parsed = jsonDecode(envelope) as Map<String, dynamic>;
    final version = parsed['v'] as int? ?? 1;
    final key = _keys[version];
    if (key == null) {
      throw StateError('Missing decryption key for version $version.');
    }
    final box = SecretBox(
      base64Decode(parsed['c'] as String),
      nonce: base64Decode(parsed['n'] as String),
      mac: Mac(base64Decode(parsed['m'] as String)),
    );
    final clear = await _aesGcm.decrypt(box, secretKey: key);
    return utf8.decode(clear);
  }
}
