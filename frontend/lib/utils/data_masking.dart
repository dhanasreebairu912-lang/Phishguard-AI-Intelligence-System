/// Client-side personal data masking helpers mirroring backend rules.
/// Always preserves original backend values untouched.
class DataMasking {
  static String maskEmail(String email) {
    final trimmed = email.trim();
    final at = trimmed.indexOf('@');
    if (at <= 0 || at == trimmed.length - 1) return '*****';
    final local = trimmed.substring(0, at);
    final domain = trimmed.substring(at);
    if (local.length <= 2) return '${local[0]}***$domain';
    if (local.length <= 4) {
      return '${local[0]}***${local[local.length - 1]}$domain';
    }
    return '${local.substring(0, 2)}*****${local.substring(local.length - 2)}$domain';
  }

  static String maskMobile(String mobile) {
    final digits = mobile.replaceAll(RegExp(r'\D'), '');
    if (digits.length < 4) return '******';
    return '******${digits.substring(digits.length - 4)}';
  }

  static String maskPassword() => '••••••••••••';
}
