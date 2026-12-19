import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';

/// Hashes and verifies passwords using Argon2id.
/// Encodes parameters, salt, and hash in a single PHC-style string so future
/// cost upgrades stay backward-compatible.
class PasswordHasher {
  static const int _memoryKiB = 65536; // 64 MiB
  static const int _iterations = 3;
  static const int _parallelism = 2;
  static const int _hashLength = 32;

  final Random _secureRandom = Random.secure();

  Future<String> hashPassword(String plainPassword) async {
    final salt = List<int>.generate(16, (_) => _secureRandom.nextInt(256));
    final algorithm = Argon2id(
      memory: _memoryKiB,
      iterations: _iterations,
      parallelism: _parallelism,
      hashLength: _hashLength,
    );
    final secretKey = await algorithm.deriveKeyFromPassword(
      password: plainPassword,
      nonce: salt,
    );
    final hashBytes = await secretKey.extractBytes();
    final saltB64 = base64Url.encode(salt).replaceAll('=', '');
    final hashB64 = base64Url.encode(hashBytes).replaceAll('=', '');
    return '\$argon2id\$v=19\$m=$_memoryKiB,t=$_iterations,p=$_parallelism\$$saltB64\$$hashB64';
  }

  Future<bool> verifyPassword(String plainPassword, String encoded) async {
    final parts = encoded.split('\$');
    if (parts.length != 6 || parts[1] != 'argon2id') return false;

    final paramPairs = <String, int>{};
    for (final kv in parts[3].split(',')) {
      final split = kv.split('=');
      if (split.length != 2) return false;
      final parsed = int.tryParse(split[1]);
      if (parsed == null) return false;
      paramPairs[split[0]] = parsed;
    }

    final memory = paramPairs['m'];
    final iterations = paramPairs['t'];
    final parallelism = paramPairs['p'];
    if (memory == null || iterations == null || parallelism == null) return false;

    final salt = base64Url.decode(_padBase64(parts[4]));
    final expected = base64Url.decode(_padBase64(parts[5]));

    final algorithm = Argon2id(
      memory: memory,
      iterations: iterations,
      parallelism: parallelism,
      hashLength: expected.length,
    );
    final secretKey = await algorithm.deriveKeyFromPassword(
      password: plainPassword,
      nonce: salt,
    );
    final actual = await secretKey.extractBytes();
    return _constantTimeEquals(actual, expected);
  }

  bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  String _padBase64(String input) {
    final mod = input.length % 4;
    if (mod == 0) return input;
    return input + ('=' * (4 - mod));
  }
}
