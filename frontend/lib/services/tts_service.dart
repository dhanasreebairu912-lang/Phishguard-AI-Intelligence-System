import 'package:flutter_tts/flutter_tts.dart';

enum VoiceLanguage { english, telugu }

class TtsAvailabilityResult {
  final bool supported;
  final String message;

  const TtsAvailabilityResult({required this.supported, required this.message});
}

/// Manages English and Telugu voice output with explicit availability checks
/// so the UI can warn users if Telugu speech packs are missing on the device.
class PhishGuardTtsService {
  final FlutterTts _tts = FlutterTts();

  Future<TtsAvailabilityResult> checkLanguageSupport(VoiceLanguage lang) async {
    final code = lang == VoiceLanguage.telugu ? 'te-IN' : 'en-US';
    final available = await _tts.isLanguageAvailable(code);
    if (available == true) {
      return TtsAvailabilityResult(
        supported: true,
        message: lang == VoiceLanguage.telugu
            ? 'Telugu voice engine is available.'
            : 'English voice engine is available.',
      );
    }
    return TtsAvailabilityResult(
      supported: false,
      message: lang == VoiceLanguage.telugu
          ? 'Telugu speech engine (te-IN) is not installed on this device. Enable Telugu TTS in system speech settings or switch to English.'
          : 'English speech engine (en-US) is unavailable on this device.',
    );
  }

  Future<TtsAvailabilityResult> speak({
    required VoiceLanguage language,
    required String text,
  }) async {
    final support = await checkLanguageSupport(language);
    if (!support.supported) {
      return support;
    }

    await _tts.stop();
    await _tts.setLanguage(language == VoiceLanguage.telugu ? 'te-IN' : 'en-US');
    await _tts.setSpeechRate(0.46);
    await _tts.setPitch(1.0);
    await _tts.speak(text);
    return support;
  }

  Future<void> stop() async {
    await _tts.stop();
  }
}
