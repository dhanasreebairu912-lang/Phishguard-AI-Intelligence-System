import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export type UserRole = 'user' | 'reviewer' | 'admin';

export interface StoredUserRecord {
  id: string;
  full_name: string;
  email_lookup_hash: string; // HMAC/SHA-256 lookup index (lowercased)
  email_enc: string; // AES-256-GCM encrypted envelope
  email_masked: string;
  mobile_enc?: string; // AES-256-GCM encrypted envelope
  mobile_masked?: string;
  password_hash: string; // scrypt PHC string
  role: UserRole;
  email_verified: boolean;
  mobile_verified: boolean;
  biometric_enabled: boolean;
  consent_terms_at: string;
  failed_login_attempts: number;
  locked_until?: string;
  last_login_at?: string;
  encryption_key_version: number;
  created_at: string;
  updated_at: string;
}

export interface StoredSessionRecord {
  id: string;
  user_id: string;
  role: UserRole;
  access_token_hash: string;
  refresh_token_hash: string;
  previous_refresh_hash?: string;
  device_label: string;
  ip_masked: string;
  created_at: string;
  last_activity_at: string;
  expires_at: string;
  inactivity_timeout_sec: number;
  revoked_at?: string;
  revocation_reason?: string;
}

export interface AuthSecurityEvent {
  id: string;
  user_id?: string;
  masked_email?: string;
  event_type:
    | 'ADMIN_CLAIMED'
    | 'REGISTER_STARTED'
    | 'EMAIL_VERIFIED'
    | 'LOGIN_SUCCESS'
    | 'LOGIN_FAILED'
    | 'LOGIN_LOCKED'
    | 'RATE_LIMITED'
    | 'PASSWORD_RESET_REQUESTED'
    | 'PASSWORD_CHANGED'
    | 'SESSION_CREATED'
    | 'SESSION_REFRESHED'
    | 'SESSION_REPLAY_DETECTED'
    | 'SESSION_REVOKED'
    | 'LOGOUT_ALL_DEVICES'
    | 'SESSION_EXPIRED_INACTIVITY'
    | 'VERIFICATION_TIMEOUT'
    | 'UNAUTHORIZED_ACCESS';
  ip_masked: string;
  detail: string;
  created_at: string;
}

interface SecurityState {
  users: StoredUserRecord[];
  sessions: StoredSessionRecord[];
  events: AuthSecurityEvent[];
  verification_tokens: Array<{
    id: string;
    user_id: string;
    purpose: 'email_verify' | 'password_reset';
    token_hash: string;
    expires_at: string;
    consumed_at?: string;
  }>;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const SECURITY_FILE = path.join(DATA_DIR, 'phishguard_security.json');
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 10 * 60 * 1000; // 10 minutes

export function getInactivityTimeoutSec(): number {
  const configured = Number(process.env.SESSION_INACTIVITY_SEC);
  if (Number.isFinite(configured) && configured >= 60 && configured <= 86400) {
    return Math.round(configured);
  }
  return 900; // 15 minutes default
}

export function getVerificationTimeoutSec(): number {
  const configured = Number(process.env.VERIFICATION_TIMEOUT_SEC);
  if (Number.isFinite(configured) && configured >= 10 && configured <= 180) {
    return Math.round(configured);
  }
  return 30;
}

// Encryption key strictly from env (with ephemeral in-memory fallback for unconfigured preview)
let cachedEphemeralKey: Buffer | null = null;
function getActiveEncryptionKey(): { key: Buffer; version: number; ephemeral: boolean } {
  const envB64 = process.env.DATA_ENCRYPTION_KEY_B64?.trim();
  const version = Number(process.env.DATA_ENCRYPTION_KEY_VERSION) || 1;
  if (envB64) {
    const decoded = Buffer.from(envB64, 'base64');
    if (decoded.length === 32) {
      return { key: decoded, version, ephemeral: false };
    }
  }
  if (!cachedEphemeralKey) {
    cachedEphemeralKey = crypto.randomBytes(32);
  }
  return { key: cachedEphemeralKey, version, ephemeral: true };
}

export function encryptField(plaintext: string): { envelope: string; version: number } {
  const { key, version } = getActiveEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    version,
    envelope: JSON.stringify({
      v: version,
      n: iv.toString('base64'),
      c: ciphertext.toString('base64'),
      m: authTag.toString('base64'),
    }),
  };
}

export function maskEmail(email: string): string {
  const trimmed = email.trim();
  const at = trimmed.indexOf('@');
  if (at <= 0 || at === trimmed.length - 1) return '*****';
  const local = trimmed.slice(0, at);
  const domain = trimmed.slice(at);
  if (local.length <= 2) return `${local[0]}***${domain}`;
  if (local.length <= 4) return `${local[0]}***${local[local.length - 1]}${domain}`;
  return `${local.slice(0, 2)}${'*'.repeat(Math.min(8, Math.max(3, local.length - 4)))}${local.slice(-2)}${domain}`;
}

export function maskMobile(mobile?: string): string | undefined {
  if (!mobile) return undefined;
  const digits = mobile.replace(/\D/g, '');
  if (digits.length < 4) return '******';
  return `${'*'.repeat(Math.min(10, Math.max(4, digits.length - 4)))}${digits.slice(-4)}`;
}

export function maskIp(rawIp: string): string {
  const ip = rawIp.split(',')[0].trim();
  if (ip.includes(':')) return '****:****';
  const parts = ip.split('.');
  if (parts.length !== 4) return '***.***.***.***';
  return `${parts[0]}.${parts[1]}.***.***`;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function hashPassword(password: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16);
    const n = 16384;
    const r = 8;
    const p = 1;
    crypto.scrypt(password, salt, 32, { N: n, r, p }, (err, derived) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(`$scrypt$n=${n},r=${r},p=${p}$${salt.toString('base64url')}$${derived.toString('base64url')}`);
    });
  });
}

export function verifyPassword(password: string, encoded: string): Promise<boolean> {
  return new Promise((resolve) => {
    const parts = encoded.split('$');
    if (parts.length !== 5 || parts[1] !== 'scrypt') {
      resolve(false);
      return;
    }
    const params = Object.fromEntries(
      parts[2].split(',').map((kv) => {
        const [k, v] = kv.split('=');
        return [k, Number(v)];
      })
    );
    const salt = Buffer.from(parts[3], 'base64url');
    const expected = Buffer.from(parts[4], 'base64url');
    crypto.scrypt(
      password,
      salt,
      expected.length,
      { N: params.n || 16384, r: params.r || 8, p: params.p || 1 },
      (err, derived) => {
        if (err || derived.length !== expected.length) {
          resolve(false);
          return;
        }
        resolve(crypto.timingSafeEqual(derived, expected));
      }
    );
  });
}

class SecurityStore {
  private state: SecurityState;

  constructor() {
    this.state = this.load();
  }

  private load(): SecurityState {
    try {
      if (fs.existsSync(SECURITY_FILE)) {
        const parsed = JSON.parse(fs.readFileSync(SECURITY_FILE, 'utf8')) as SecurityState;
        if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.sessions)) {
          return parsed;
        }
      }
    } catch (err) {
      console.error('Failed to read security store; starting fresh:', err);
    }
    return {
      users: [],
      sessions: [],
      events: [],
      verification_tokens: [],
    };
  }

  private save(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      const tmp = `${SECURITY_FILE}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
      fs.renameSync(tmp, SECURITY_FILE);
    } catch (err) {
      console.error('Failed to persist security store:', err);
    }
  }

  hasAnyAdmin(): boolean {
    return this.state.users.some((u) => u.role === 'admin');
  }

  isEncryptionKeyConfigured(): boolean {
    return !getActiveEncryptionKey().ephemeral;
  }

  getActiveEncryptionKeyVersion(): number {
    return getActiveEncryptionKey().version;
  }

  publicUserView(user: StoredUserRecord) {
    return {
      id: user.id,
      full_name: user.full_name,
      email_masked: user.email_masked,
      mobile_masked: user.mobile_masked ?? 'Not provided',
      role: user.role,
      email_verified: user.email_verified,
      mobile_verified: user.mobile_verified,
      biometric_enabled: user.biometric_enabled,
      encryption_key_version: user.encryption_key_version,
      failed_login_attempts: user.failed_login_attempts,
      locked_until: user.locked_until,
      last_login_at: user.last_login_at,
      created_at: user.created_at,
    };
  }

  logEvent(
    eventType: AuthSecurityEvent['event_type'],
    ipMasked: string,
    detail: string,
    user?: Pick<StoredUserRecord, 'id' | 'email_masked'>
  ): void {
    this.state.events.unshift({
      id: `EVT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      user_id: user?.id,
      masked_email: user?.email_masked,
      event_type: eventType,
      ip_masked: ipMasked,
      detail,
      created_at: new Date().toISOString(),
    });
    if (this.state.events.length > 400) {
      this.state.events = this.state.events.slice(0, 400);
    }
    this.save();
  }

  private findByEmail(email: string): StoredUserRecord | undefined {
    const hash = sha256Hex(email.trim().toLowerCase());
    return this.state.users.find((u) => u.email_lookup_hash === hash);
  }

  async claimInitialAdmin(params: {
    fullName: string;
    email: string;
    mobile?: string;
    password: string;
    ipRaw: string;
  }): Promise<StoredUserRecord> {
    if (this.hasAnyAdmin()) {
      throw new Error('Administrator account has already been claimed.');
    }
    const now = new Date().toISOString();
    const normalizedEmail = params.email.trim().toLowerCase();
    const encEmail = encryptField(normalizedEmail);
    const encMobile = params.mobile?.trim() ? encryptField(params.mobile.trim()) : undefined;
    const passwordHash = await hashPassword(params.password);

    const admin: StoredUserRecord = {
      id: `USR-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      full_name: params.fullName.trim(),
      email_lookup_hash: sha256Hex(normalizedEmail),
      email_enc: encEmail.envelope,
      email_masked: maskEmail(normalizedEmail),
      mobile_enc: encMobile?.envelope,
      mobile_masked: maskMobile(params.mobile),
      password_hash: passwordHash,
      role: 'admin',
      email_verified: true,
      mobile_verified: false,
      biometric_enabled: false,
      consent_terms_at: now,
      failed_login_attempts: 0,
      encryption_key_version: encEmail.version,
      created_at: now,
      updated_at: now,
    };
    this.state.users.push(admin);
    this.logEvent('ADMIN_CLAIMED', maskIp(params.ipRaw), 'Initial administrator account claimed.', admin);
    return admin;
  }

  async registerUser(params: {
    fullName: string;
    email: string;
    mobile?: string;
    password: string;
    ipRaw: string;
  }): Promise<{ user: StoredUserRecord; verificationCodePreview: string }> {
    const normalizedEmail = params.email.trim().toLowerCase();
    if (this.findByEmail(normalizedEmail)) {
      throw new Error('An account could not be registered with that email address.');
    }
    const now = new Date().toISOString();
    const encEmail = encryptField(normalizedEmail);
    const encMobile = params.mobile?.trim() ? encryptField(params.mobile.trim()) : undefined;
    const passwordHash = await hashPassword(params.password);

    const user: StoredUserRecord = {
      id: `USR-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      full_name: params.fullName.trim(),
      email_lookup_hash: sha256Hex(normalizedEmail),
      email_enc: encEmail.envelope,
      email_masked: maskEmail(normalizedEmail),
      mobile_enc: encMobile?.envelope,
      mobile_masked: maskMobile(params.mobile),
      password_hash: passwordHash,
      role: 'user',
      email_verified: false,
      mobile_verified: false,
      biometric_enabled: false,
      consent_terms_at: now,
      failed_login_attempts: 0,
      encryption_key_version: encEmail.version,
      created_at: now,
      updated_at: now,
    };
    this.state.users.push(user);

    const verifyCode = String(crypto.randomInt(100000, 999999));
    this.state.verification_tokens.push({
      id: `TOK-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      user_id: user.id,
      purpose: 'email_verify',
      token_hash: sha256Hex(verifyCode),
      expires_at: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
    });

    this.logEvent(
      'REGISTER_STARTED',
      maskIp(params.ipRaw),
      'User registered; awaiting email verification before verified status.',
      user
    );
    return { user, verificationCodePreview: verifyCode };
  }

  verifyEmailCode(email: string, code: string, ipRaw: string): StoredUserRecord | null {
    const user = this.findByEmail(email);
    if (!user) return null;
    const codeHash = sha256Hex(code.trim());
    const nowMs = Date.now();
    const token = this.state.verification_tokens.find(
      (t) =>
        t.user_id === user.id &&
        t.purpose === 'email_verify' &&
        !t.consumed_at &&
        t.token_hash === codeHash &&
        new Date(t.expires_at).getTime() > nowMs
    );
    if (!token) return null;
    token.consumed_at = new Date().toISOString();
    user.email_verified = true;
    user.updated_at = new Date().toISOString();
    this.logEvent('EMAIL_VERIFIED', maskIp(ipRaw), 'Email verification completed.', user);
    return user;
  }

  async authenticate(email: string, password: string, ipRaw: string): Promise<{
    ok: boolean;
    error?: string;
    user?: StoredUserRecord;
  }> {
    const ipMasked = maskIp(ipRaw);
    const user = this.findByEmail(email);
    if (!user) {
      this.logEvent('LOGIN_FAILED', ipMasked, 'Failed authentication attempt.');
      return { ok: false, error: 'Unable to sign in with the supplied credentials.' };
    }

    if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
      this.logEvent('LOGIN_LOCKED', ipMasked, 'Blocked login attempt while account locked.', user);
      return { ok: false, error: 'Unable to sign in right now. Please try again later.' };
    }

    const valid = await verifyPassword(password, user.password_hash);
    if (!valid) {
      user.failed_login_attempts += 1;
      if (user.failed_login_attempts >= MAX_FAILED_ATTEMPTS) {
        user.locked_until = new Date(Date.now() + LOCKOUT_MS).toISOString();
        this.logEvent('LOGIN_LOCKED', ipMasked, 'Account temporarily locked after repeated failures.', user);
      } else {
        this.logEvent('LOGIN_FAILED', ipMasked, 'Invalid credentials supplied.', user);
      }
      user.updated_at = new Date().toISOString();
      this.save();
      return { ok: false, error: 'Unable to sign in with the supplied credentials.' };
    }

    user.failed_login_attempts = 0;
    user.locked_until = undefined;
    user.last_login_at = new Date().toISOString();
    user.updated_at = user.last_login_at;
    this.logEvent('LOGIN_SUCCESS', ipMasked, 'Password factor verified.', user);
    return { ok: true, user };
  }

  createSession(user: StoredUserRecord, deviceLabel: string, ipRaw: string) {
    const now = Date.now();
    const accessToken = crypto.randomBytes(32).toString('base64url');
    const refreshToken = crypto.randomBytes(32).toString('base64url');
    const timeoutSec = getInactivityTimeoutSec();

    const session: StoredSessionRecord = {
      id: `SES-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      user_id: user.id,
      role: user.role,
      access_token_hash: sha256Hex(accessToken),
      refresh_token_hash: sha256Hex(refreshToken),
      device_label: deviceLabel.slice(0, 80) || 'Web console',
      ip_masked: maskIp(ipRaw),
      created_at: new Date(now).toISOString(),
      last_activity_at: new Date(now).toISOString(),
      expires_at: new Date(now + SESSION_TTL_MS).toISOString(),
      inactivity_timeout_sec: timeoutSec,
    };

    this.state.sessions.unshift(session);
    this.logEvent('SESSION_CREATED', session.ip_masked, `Issued session ${session.id}.`, user);

    return {
      session_id: session.id,
      access_token: accessToken,
      refresh_token: refreshToken,
      expires_at: session.expires_at,
      inactivity_timeout_sec: timeoutSec,
      user: this.publicUserView(user),
    };
  }

  validateAccessToken(token: string): { session: StoredSessionRecord; user: StoredUserRecord } | null {
    const hash = sha256Hex(token);
    const session = this.state.sessions.find((s) => s.access_token_hash === hash);
    if (!session || session.revoked_at) return null;

    const now = Date.now();
    if (new Date(session.expires_at).getTime() <= now) {
      session.revoked_at = new Date(now).toISOString();
      session.revocation_reason = 'session_expired';
      this.save();
      return null;
    }

    const inactiveMs = now - new Date(session.last_activity_at).getTime();
    if (inactiveMs > session.inactivity_timeout_sec * 1000) {
      session.revoked_at = new Date(now).toISOString();
      session.revocation_reason = 'inactivity_timeout';
      const user = this.state.users.find((u) => u.id === session.user_id);
      this.logEvent('SESSION_EXPIRED_INACTIVITY', session.ip_masked, `Session ${session.id} expired after inactivity.`, user);
      return null;
    }

    const user = this.state.users.find((u) => u.id === session.user_id);
    if (!user) return null;

    session.last_activity_at = new Date(now).toISOString();
    this.save();
    return { session, user };
  }

  rotateRefreshToken(refreshToken: string, ipRaw: string) {
    const hash = sha256Hex(refreshToken);
    const session = this.state.sessions.find((s) => s.refresh_token_hash === hash);
    if (!session) {
      const replayed = this.state.sessions.find((s) => s.previous_refresh_hash === hash);
      if (replayed && !replayed.revoked_at) {
        replayed.revoked_at = new Date().toISOString();
        replayed.revocation_reason = 'refresh_token_replay_detected';
        const user = this.state.users.find((u) => u.id === replayed.user_id);
        this.logEvent('SESSION_REPLAY_DETECTED', maskIp(ipRaw), `Revoked ${replayed.id} due to replay.`, user);
      }
      return null;
    }

    if (session.revoked_at || new Date(session.expires_at).getTime() <= Date.now()) {
      return null;
    }

    const user = this.state.users.find((u) => u.id === session.user_id);
    if (!user) return null;

    const nextAccess = crypto.randomBytes(32).toString('base64url');
    const nextRefresh = crypto.randomBytes(32).toString('base64url');
    session.previous_refresh_hash = session.refresh_token_hash;
    session.access_token_hash = sha256Hex(nextAccess);
    session.refresh_token_hash = sha256Hex(nextRefresh);
    session.last_activity_at = new Date().toISOString();
    this.logEvent('SESSION_REFRESHED', maskIp(ipRaw), `Rotated session ${session.id}.`, user);

    return {
      session_id: session.id,
      access_token: nextAccess,
      refresh_token: nextRefresh,
      expires_at: session.expires_at,
      inactivity_timeout_sec: session.inactivity_timeout_sec,
      user: this.publicUserView(user),
    };
  }

  revokeSession(sessionId: string, reason: string, actor?: StoredUserRecord): boolean {
    const session = this.state.sessions.find((s) => s.id === sessionId);
    if (!session || session.revoked_at) return false;
    session.revoked_at = new Date().toISOString();
    session.revocation_reason = reason;
    this.logEvent('SESSION_REVOKED', session.ip_masked, `Session ${session.id} revoked (${reason}).`, actor);
    return true;
  }

  revokeAllUserSessions(userId: string, actor?: StoredUserRecord): number {
    let count = 0;
    const now = new Date().toISOString();
    for (const s of this.state.sessions) {
      if (s.user_id === userId && !s.revoked_at) {
        s.revoked_at = now;
        s.revocation_reason = 'logout_all_devices';
        count += 1;
      }
    }
    this.logEvent('LOGOUT_ALL_DEVICES', 'local', `Revoked ${count} active session(s).`, actor);
    return count;
  }

  getAdminSnapshot() {
    return {
      users: this.state.users.map((u) => this.publicUserView(u)),
      sessions: this.state.sessions.slice(0, 50).map((s) => {
        const u = this.state.users.find((usr) => usr.id === s.user_id);
        return {
          id: s.id,
          user_id: s.user_id,
          masked_email: u?.email_masked ?? 'unknown',
          role: s.role,
          device_label: s.device_label,
          ip_masked: s.ip_masked,
          created_at: s.created_at,
          last_activity_at: s.last_activity_at,
          expires_at: s.expires_at,
          revoked_at: s.revoked_at,
          revocation_reason: s.revocation_reason,
        };
      }),
      events: this.state.events.slice(0, 80),
      security_posture: {
        encryption_algorithm: 'AES-256-GCM',
        encryption_key_from_env: this.isEncryptionKeyConfigured(),
        encryption_key_version: this.getActiveEncryptionKeyVersion(),
        password_hash_algorithm: 'scrypt (Dart backend: Argon2id)',
        inactivity_timeout_sec: getInactivityTimeoutSec(),
        verification_timeout_sec: getVerificationTimeoutSec(),
        active_sessions_count: this.state.sessions.filter((s) => !s.revoked_at).length,
      },
    };
  }

  updateUserRole(userId: string, role: UserRole, actor: StoredUserRecord) {
    const target = this.state.users.find((u) => u.id === userId);
    if (!target) return null;
    target.role = role;
    target.updated_at = new Date().toISOString();
    this.save();
    this.logEvent('SESSION_REVOKED', 'admin', `Updated role of ${target.email_masked} to ${role}.`, actor);
    return this.publicUserView(target);
  }
}

export const securityStore = new SecurityStore();
