export type VoiceLang = 'en' | 'te';

export interface VoiceAvailability {
  supported: boolean;
  hasSpeechApi: boolean;
  voiceName?: string;
  message: string;
}

export function checkVoiceAvailability(lang: VoiceLang): VoiceAvailability {
  if (typeof window === 'undefined' || !('speechSynthesis' in window)) {
    return {
      supported: false,
      hasSpeechApi: false,
      message: 'Speech synthesis is not supported by this browser.',
    };
  }

  const voices = window.speechSynthesis.getVoices();
  if (lang === 'te') {
    const teluguVoice = voices.find(
      (v) => v.lang.toLowerCase().startsWith('te') || v.name.toLowerCase().includes('telugu')
    );
    if (teluguVoice) {
      return {
        supported: true,
        hasSpeechApi: true,
        voiceName: teluguVoice.name,
        message: `Telugu speech voice ready (${teluguVoice.name}).`,
      };
    }
    return {
      supported: false,
      hasSpeechApi: true,
      message:
        'Telugu speech engine (te-IN) is unavailable on this browser or device. Install a Telugu system voice or switch voice output to English.',
    };
  }

  const englishVoice =
    voices.find((v) => v.lang.toLowerCase() === 'en-in') ||
    voices.find((v) => v.lang.toLowerCase().startsWith('en'));

  return {
    supported: true,
    hasSpeechApi: true,
    voiceName: englishVoice?.name ?? 'Browser default English voice',
    message: `English voice ready (${englishVoice?.name ?? 'default'}).`,
  };
}

export function speakAlert(
  lang: VoiceLang,
  text: string,
  onEnd?: () => void
): VoiceAvailability {
  const availability = checkVoiceAvailability(lang);
  if (!availability.supported || !availability.hasSpeechApi) {
    return availability;
  }

  window.speechSynthesis.cancel();
  const utterance = new SpeechSynthesisUtterance(text);
  utterance.lang = lang === 'te' ? 'te-IN' : 'en-US';
  utterance.rate = 0.94;
  utterance.pitch = 1.0;

  const voices = window.speechSynthesis.getVoices();
  const matched =
    lang === 'te'
      ? voices.find((v) => v.lang.toLowerCase().startsWith('te') || v.name.toLowerCase().includes('telugu'))
      : voices.find((v) => v.lang.toLowerCase() === 'en-in') ||
        voices.find((v) => v.lang.toLowerCase().startsWith('en'));

  if (matched) {
    utterance.voice = matched;
  }

  utterance.onend = () => onEnd?.();
  utterance.onerror = () => onEnd?.();
  window.speechSynthesis.speak(utterance);
  return availability;
}

export function stopSpeaking(): void {
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    window.speechSynthesis.cancel();
  }
}
