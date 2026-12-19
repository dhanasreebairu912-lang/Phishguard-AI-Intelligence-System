import 'package:flutter/material.dart';

/// Professional navy & dark-blue cybersecurity design system for PhishGuard.
/// Provides accessible light and dark themes with consistent spacing, borders,
/// and semantic status colors (always paired with explicit text labels in UI).
class PhishGuardTheme {
  static const Color navyPrimary = Color(0xFF0F294A);
  static const Color navyAccent = Color(0xFF1E3A5F);
  static const Color crimsonRisk = Color(0xFFB91C1C);
  static const Color amberWarn = Color(0xFFB45309);
  static const Color neutralSlate = Color(0xFF475569);

  static ThemeData light() {
    const scheme = ColorScheme.light(
      primary: navyAccent,
      onPrimary: Colors.white,
      secondary: navyPrimary,
      onSecondary: Colors.white,
      surface: Colors.white,
      onSurface: Color(0xFF0F172A),
      error: crimsonRisk,
      onError: Colors.white,
      outline: Color(0xFFE2E8F0),
    );
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      scaffoldBackgroundColor: const Color(0xFFF6F8FA),
      appBarTheme: const AppBarTheme(
        backgroundColor: Colors.white,
        foregroundColor: Color(0xFF0F172A),
        elevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      cardTheme: CardThemeData(
        color: Colors.white,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: const BorderSide(color: Color(0xFFE2E8F0)),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: Colors.white,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: Color(0xFFCBD5E1)),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: Color(0xFFCBD5E1)),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: navyAccent, width: 1.5),
        ),
      ),
    );
  }

  static ThemeData dark() {
    const scheme = ColorScheme.dark(
      primary: Color(0xFF60A5FA),
      onPrimary: Color(0xFF0B1524),
      secondary: Color(0xFF1E3A5F),
      onSecondary: Color(0xFFF8FAFC),
      surface: Color(0xFF0F1D32),
      onSurface: Color(0xFFE2E8F0),
      error: Color(0xFFF87171),
      onError: Color(0xFF0B1524),
      outline: Color(0xFF1E3352),
    );
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      scaffoldBackgroundColor: const Color(0xFF081220),
      appBarTheme: const AppBarTheme(
        backgroundColor: Color(0xFF0F1D32),
        foregroundColor: Color(0xFFF1F5F9),
        elevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      cardTheme: CardThemeData(
        color: const Color(0xFF0F1D32),
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: const BorderSide(color: Color(0xFF1E3352)),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: const Color(0xFF0B1626),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: Color(0xFF284166)),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: Color(0xFF284166)),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: Color(0xFF60A5FA), width: 1.5),
        ),
      ),
    );
  }
}
