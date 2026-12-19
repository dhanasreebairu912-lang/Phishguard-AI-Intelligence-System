/// Consistent personal data masking utilities for Dart backend API responses,
/// audit logs, and error messages. Does not mutate original stored records.
class DataMasker {
  static String maskEmail(String email) {
    final trimmed = email.trim();
    final atIndex = trimmed.indexOf('@');
    if (atIndex <= 0 || atIndex == trimmed.length - 1) return '*****';
    final local = trimmed.substring(0, atIndex);
    final domain = trimmed.substring(atIndex);
    if (local.length <= 2) {
      return '${local[0]}***$domain';
    }
    if (local.length <= 4) {
      return '${local.substring(0, 1)}***${local.substring(local.length - 1)}$domain';
    }
    final maskedLen = (local.length - 4).clamp(3, 8);
    return '${local.substring(0, 2)}${'*' * maskedLen}${local.substring(local.length - 2)}$domain';
  }

  static String maskMobile(String mobile) {
    final digits = mobile.replaceAll(RegExp(r'\D'), '');
    if (digits.length < 4) return '******';
    final lastFour = digits.substring(digits.length - 4);
    return '${'*' * (digits.length - 4).clamp(4, 10)}$lastFour';
  }

  static String maskIp(String ip) {
    if (ip.contains(':')) return '****:****';
    final parts = ip.split('.');
    if (parts.length != 4) return '***.***.***.***';
    return '${parts[0]}.${parts[1]}.***.***';
  }
}
