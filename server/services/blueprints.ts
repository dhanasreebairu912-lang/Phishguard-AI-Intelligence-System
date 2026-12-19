import fs from 'fs';
import path from 'path';
import type { BlueprintFile } from '../../src/types/phishguard.ts';

const BLUEPRINT_CATALOG: Array<{
  path: string;
  category: BlueprintFile['category'];
  description: string;
}> = [
  {
    path: 'database/schema.sql',
    category: 'Database',
    description: 'Complete PostgreSQL schema with users, reports, files, indicators, intel, AI, memory matches, human reviews, verified scam patterns, and audit logs.',
  },
  {
    path: 'n8n/workflows/phishguard_analyze.json',
    category: 'n8n Workflow',
    description: 'Importable n8n workflow running parallel VirusTotal, Google Safe Browsing, and URLhaus checks, Hindsight Recall, Ollama analysis, risk scoring, and error branches.',
  },
  {
    path: 'n8n/workflows/phishguard_review.json',
    category: 'n8n Workflow',
    description: 'Importable n8n workflow for authorized human-review outcomes and verified scam pattern retention in Hindsight.',
  },
  {
    path: 'docker-compose.yml',
    category: 'Docker',
    description: 'Multi-service Docker Compose stack wiring PostgreSQL, n8n, Ollama, Hindsight, ClamAV, Python file processor, and Dart Shelf backend.',
  },
  {
    path: 'file_processor/app.py',
    category: 'Python Processor',
    description: 'Isolated FastAPI file-processing microservice with magic-byte checks, ZIP-bomb guards, EML/MSG/PDF/DOCX extraction, QR decoding, and OCR.',
  },
  {
    path: 'file_processor/requirements.txt',
    category: 'Python Processor',
    description: 'Pinned Python dependencies for the isolated file-processing service.',
  },
  {
    path: 'backend/pubspec.yaml',
    category: 'Dart Backend',
    description: 'Dart Shelf backend dependencies and SDK constraints.',
  },
  {
    path: 'backend/bin/server.dart',
    category: 'Dart Backend',
    description: 'Dart Shelf API gateway implementing /health, /api/analyze, /api/upload, /api/qr/scan, /api/reports, and /api/reports/{id}/review.',
  },
  {
    path: 'frontend/lib/services/tts_service.dart',
    category: 'Flutter App',
    description: 'Flutter TTS service supporting English and Telugu voice playback with Telugu engine availability check and stop control.',
  },
  {
    path: 'frontend/lib/screens/home_screen.dart',
    category: 'Flutter App',
    description: 'Flutter home screen presenting the four primary input categories: QR code, email, message, and document/image.',
  },
  {
    path: 'database/migrations/002_security_and_auth.sql',
    category: 'Database',
    description: 'Backward-compatible migration adding encrypted PII columns, user_sessions, verification_tokens, and auth_security_events.',
  },
  {
    path: 'backend/lib/security/password_hasher.dart',
    category: 'Dart Backend',
    description: 'Argon2id password hashing and constant-time verification for the Dart Shelf backend.',
  },
  {
    path: 'backend/lib/security/data_encryptor.dart',
    category: 'Dart Backend',
    description: 'AES-256-GCM authenticated encryption at rest with key version rotation support.',
  },
  {
    path: 'backend/lib/security/data_masker.dart',
    category: 'Dart Backend',
    description: 'PII masking utilities for email, mobile, and IP addresses in API responses and logs.',
  },
  {
    path: 'backend/lib/security/session_manager.dart',
    category: 'Dart Backend',
    description: 'Server-side session lifecycle with inactivity timeout, refresh-token rotation, replay detection, and logout-all.',
  },
  {
    path: 'frontend/pubspec.yaml',
    category: 'Flutter App',
    description: 'Flutter dependencies including local_auth, flutter_secure_storage, flutter_tts, and mobile_scanner.',
  },
  {
    path: 'frontend/lib/theme/phishguard_theme.dart',
    category: 'Flutter App',
    description: 'Professional navy and dark-blue Light and Dark ThemeData design system.',
  },
  {
    path: 'frontend/lib/services/auth_service.dart',
    category: 'Flutter App',
    description: 'Password + OS-local biometric binding (local_auth + flutter_secure_storage) with explicit timeouts.',
  },
  {
    path: 'frontend/lib/widgets/session_timeout_guard.dart',
    category: 'Flutter App',
    description: 'Automatic inactivity timeout lock widget clearing sensitive views.',
  },
  {
    path: 'frontend/lib/screens/login_screen.dart',
    category: 'Flutter App',
    description: 'Redesigned Flutter login screen with password toggle, biometric consent, and fingerprint unlock.',
  },
  {
    path: 'frontend/lib/screens/register_screen.dart',
    category: 'Flutter App',
    description: 'Flutter registration screen with password strength indicator and verification consent.',
  },
  {
    path: 'frontend/lib/screens/dashboard_screen.dart',
    category: 'Flutter App',
    description: 'Real-data Flutter dashboard showing scan totals and quick scan actions.',
  },
  {
    path: 'docs/SECURITY_AND_API.md',
    category: 'Documentation',
    description: 'API reference, third-party key setup, commercial-use notes, rate limits, and security hardening guide.',
  },
  {
    path: 'docs/SAMPLE_TEST_CASES.md',
    category: 'Documentation',
    description: 'Structured test scenarios covering false positives, false negatives, conflicting evidence, and Telugu voice checks.',
  },
];

const ROOT_DIR = path.resolve(process.cwd());

export function listBlueprintFiles(): BlueprintFile[] {
  const results: BlueprintFile[] = [];
  for (const item of BLUEPRINT_CATALOG) {
    const fullPath = path.resolve(ROOT_DIR, item.path);
    if (!fullPath.startsWith(ROOT_DIR + path.sep)) continue;
    if (fs.existsSync(fullPath)) {
      const stat = fs.statSync(fullPath);
      results.push({
        ...item,
        size_bytes: stat.size,
      });
    }
  }
  return results;
}

export function readBlueprintFile(relPath: string): { path: string; content: string } | null {
  const allowed = BLUEPRINT_CATALOG.find((c) => c.path === relPath);
  if (!allowed) return null;
  const fullPath = path.resolve(ROOT_DIR, allowed.path);
  if (!fullPath.startsWith(ROOT_DIR + path.sep)) return null;
  if (!fs.existsSync(fullPath)) return null;
  return {
    path: allowed.path,
    content: fs.readFileSync(fullPath, 'utf8'),
  };
}
