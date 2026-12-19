import { useState } from 'react';
import { Eye, EyeOff, Fingerprint, Moon, Shield, Sun } from 'lucide-react';
import type { AuthSessionBundle, AuthStatusInfo } from '../types/auth';

interface AuthGateProps {
  status: AuthStatusInfo;
  darkMode: boolean;
  onToggleDarkMode: () => void;
  sessionNotice?: string | null;
  onAuthenticated: (bundle: AuthSessionBundle) => void;
}

function measurePasswordStrength(pw: string): { score: number; label: string } {
  let score = 0;
  if (pw.length >= 10) score += 25;
  if (/[A-Z]/.test(pw)) score += 20;
  if (/[a-z]/.test(pw)) score += 20;
  if (/\d/.test(pw)) score += 20;
  if (/[^A-Za-z0-9]/.test(pw)) score += 15;
  if (score >= 85) return { score, label: 'Strong' };
  if (score >= 60) return { score, label: 'Moderate' };
  if (score >= 35) return { score, label: 'Weak' };
  return { score, label: 'Too weak' };
}

export function AuthGate({
  status,
  darkMode,
  onToggleDarkMode,
  sessionNotice,
  onAuthenticated,
}: AuthGateProps) {
  const [mode, setMode] = useState<'setup' | 'login' | 'register' | 'verify'>(
    status.needs_admin_setup ? 'setup' : 'login'
  );
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [mobile, setMobile] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [verifyCode, setVerifyCode] = useState('');
  const [previewVerifyCode, setPreviewVerifyCode] = useState<string | null>(null);
  const [consent, setConsent] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [biometricNotice, setBiometricNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(sessionNotice ?? null);
  const [loading, setLoading] = useState(false);

  const strength = measurePasswordStrength(password);

  async function postWithTimeout(url: string, body: Record<string, unknown>) {
    const controller = new AbortController();
    const timeoutMs = status.verification_timeout_sec * 1000;
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      const data = await res.json();
      return { res, data };
    } finally {
      window.clearTimeout(timer);
    }
  }

  async function handleSetupAdmin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    if (!consent) {
      setError('Confirm the terms and security notice to continue.');
      return;
    }
    setLoading(true);
    try {
      const { res, data } = await postWithTimeout('/api/auth/bootstrap-admin', {
        full_name: fullName.trim(),
        email: email.trim(),
        mobile: mobile.trim() || undefined,
        password,
        consent: true,
      });
      if (!res.ok) throw new Error(data.error || 'Could not complete administrator setup.');
      setPassword('');
      setConfirmPassword('');
      onAuthenticated(data as AuthSessionBundle);
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        setError('Verification timed out. Restart the setup attempt.');
      } else {
        setError(err instanceof Error ? err.message : 'Setup failed.');
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo('Verifying credentials...');
    setBiometricNotice(null);
    setLoading(true);
    try {
      const { res, data } = await postWithTimeout('/api/auth/login', {
        email: email.trim(),
        password,
        device_label: 'Web Console Session',
      });
      if (!res.ok) throw new Error(data.error || 'Unable to sign in with the supplied credentials.');
      setPassword('');
      setInfo(null);
      onAuthenticated(data as AuthSessionBundle);
    } catch (err) {
      setInfo(null);
      if (err instanceof Error && err.name === 'AbortError') {
        setError('Verification timed out. Restart sign-in.');
      } else {
        setError(err instanceof Error ? err.message : 'Authentication failed.');
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfo(null);
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    if (!consent) {
      setError('Please accept the terms and privacy notice.');
      return;
    }
    setLoading(true);
    try {
      const { res, data } = await postWithTimeout('/api/auth/register', {
        full_name: fullName.trim(),
        email: email.trim(),
        mobile: mobile.trim() || undefined,
        password,
        consent: true,
      });
      if (!res.ok) throw new Error(data.error || 'Registration failed.');
      setPreviewVerifyCode(data.preview_verification_code ?? null);
      setInfo('Registration created as unverified. Enter the verification code to verify your email.');
      setMode('verify');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyEmail(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const { res, data } = await postWithTimeout('/api/auth/verify-email', {
        email: email.trim(),
        code: verifyCode.trim(),
      });
      if (!res.ok) throw new Error(data.error || 'Verification failed.');
      setPreviewVerifyCode(null);
      setVerifyCode('');
      setMode('login');
      setInfo('Email verified. You can now sign in with your password.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setLoading(false);
    }
  }

  function handleFingerprintInfo() {
    setBiometricNotice(
      'Hardware fingerprint verification is performed exclusively by the mobile OS via Flutter local_auth (see frontend/lib/services/auth_service.dart). This browser preview never simulates biometric approval or uploads fingerprint data.'
    );
  }

  return (
    <div className="min-h-screen bg-[#F6F8FA] dark:bg-[#081220] text-[#0F172A] dark:text-[#E2E8F0] flex flex-col">
      <header className="h-14 px-6 border-b border-[#E2E8F0] dark:border-[#1E3352] bg-white dark:bg-[#0F1D32] flex items-center justify-between">
        <div className="flex items-center gap-2.5 font-bold tracking-tight text-base">
          <Shield className="w-5 h-5 text-[#1E3A5F] dark:text-[#60A5FA]" />
          <span>PhishGuard</span>
        </div>
        <button
          type="button"
          onClick={onToggleDarkMode}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#CBD5E1] dark:border-[#284166] text-[#334155] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#172A46] cursor-pointer"
        >
          {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          {darkMode ? 'Light mode' : 'Dark mode'}
        </button>
      </header>

      <main className="flex-1 flex items-center justify-center px-4 py-12">
        <div className="w-full max-w-lg">
          <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-8 space-y-6">
            <div className="space-y-1">
              <h2 className="text-xl font-semibold">
                {mode === 'setup'
                  ? 'Initial administrator setup'
                  : mode === 'register'
                    ? 'Create account'
                    : mode === 'verify'
                      ? 'Verify email address'
                      : 'Sign in'}
              </h2>
              <p className="text-sm text-[#64748B] dark:text-[#94A3B8]">
                {mode === 'setup'
                  ? 'Claim the first administrator account. This setup form locks permanently once completed.'
                  : mode === 'register'
                    ? 'Accounts remain unverified until email verification succeeds.'
                    : mode === 'verify'
                      ? 'Enter the 6-digit verification code sent for your account.'
                      : 'Sign in with your verified credentials. Session tokens remain in memory only.'}
              </p>
            </div>

            {info && (
              <div className="p-3 rounded-md border border-[#CBD5E1] dark:border-[#284166] bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#334155] dark:text-[#CBD5E1]">
                {info}
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="p-3 rounded-md border border-[#FECACA] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#450A0A]/40 text-xs text-[#991B1B] dark:text-[#FCA5A5]"
              >
                {error}
              </div>
            )}

            {(mode === 'setup' || mode === 'register') && (
              <form onSubmit={mode === 'setup' ? handleSetupAdmin : handleRegister} className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium mb-1.5" htmlFor="auth-name">
                      Full name
                    </label>
                    <input
                      id="auth-name"
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1.5" htmlFor="auth-mobile">
                      Mobile number (masked in views)
                    </label>
                    <input
                      id="auth-mobile"
                      type="tel"
                      value={mobile}
                      onChange={(e) => setMobile(e.target.value)}
                      placeholder="Optional"
                      className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium mb-1.5" htmlFor="auth-email-reg">
                    Email address
                  </label>
                  <input
                    id="auth-email-reg"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium mb-1.5" htmlFor="auth-pw-reg">
                      Password
                    </label>
                    <div className="relative">
                      <input
                        id="auth-pw-reg"
                        type={showPassword ? 'text' : 'password'}
                        required
                        minLength={10}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className="w-full px-3 py-2 pr-10 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((v) => !v)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] cursor-pointer"
                        aria-label="Toggle password visibility"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-medium mb-1.5" htmlFor="auth-pw-confirm">
                      Confirm password
                    </label>
                    <input
                      id="auth-pw-confirm"
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex justify-between text-xs text-[#64748B] dark:text-[#94A3B8]">
                    <span>Password strength</span>
                    <span>{strength.label}</span>
                  </div>
                  <div className="h-1.5 w-full bg-[#E2E8F0] dark:bg-[#1E3352] rounded overflow-hidden">
                    <div
                      className={`h-full transition-all ${
                        strength.score >= 85
                          ? 'bg-[#1E3A5F] dark:bg-[#60A5FA]'
                          : strength.score >= 60
                            ? 'bg-[#B45309]'
                            : 'bg-[#B91C1C]'
                      }`}
                      style={{ width: `${strength.score}%` }}
                    />
                  </div>
                </div>

                <label className="flex items-start gap-2.5 text-xs text-[#475569] dark:text-[#CBD5E1] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={consent}
                    onChange={(e) => setConsent(e.target.checked)}
                    className="mt-0.5 rounded border-[#CBD5E1]"
                  />
                  <span>
                    I acknowledge the terms and privacy notice. Passwords are stored strictly as
                    salted hashes, and sensitive contact details are encrypted at rest and masked in UI views.
                  </span>
                </label>

                <button
                  type="submit"
                  disabled={loading}
                  className="w-full px-4 py-2.5 text-sm font-semibold text-white bg-[#1E3A5F] hover:bg-[#162D4A] dark:bg-[#2563EB] dark:hover:bg-[#1D4ED8] rounded-md disabled:opacity-60 cursor-pointer"
                >
                  {loading
                    ? 'Verifying...'
                    : mode === 'setup'
                      ? 'Create administrator account'
                      : 'Register account'}
                </button>
              </form>
            )}

            {mode === 'login' && (
              <form onSubmit={handleLogin} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium mb-1.5" htmlFor="auth-email-login">
                    Email address
                  </label>
                  <input
                    id="auth-email-login"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full px-3 py-2 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1.5" htmlFor="auth-pw-login">
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="auth-pw-login"
                      type={showPassword ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full px-3 py-2 pr-10 text-sm border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] cursor-pointer"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={loading}
                  className="w-full px-4 py-2.5 text-sm font-semibold text-white bg-[#1E3A5F] hover:bg-[#162D4A] dark:bg-[#2563EB] dark:hover:bg-[#1D4ED8] rounded-md disabled:opacity-60 cursor-pointer"
                >
                  {loading ? 'Verifying...' : 'Sign in'}
                </button>

                <button
                  type="button"
                  onClick={handleFingerprintInfo}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium border border-[#CBD5E1] dark:border-[#284166] rounded-md text-[#334155] dark:text-[#CBD5E1] hover:bg-[#F8FAFC] dark:hover:bg-[#172A46] cursor-pointer"
                >
                  <Fingerprint className="w-4 h-4" />
                  Fingerprint verification info
                </button>

                {biometricNotice && (
                  <p className="text-xs text-[#475569] dark:text-[#94A3B8] leading-relaxed">
                    {biometricNotice}
                  </p>
                )}
              </form>
            )}

            {mode === 'verify' && (
              <form onSubmit={handleVerifyEmail} className="space-y-4">
                {previewVerifyCode && (
                  <div className="p-3 rounded-md border border-[#CBD5E1] dark:border-[#284166] bg-[#F8FAFC] dark:bg-[#0B1626] text-xs font-mono">
                    Local preview verification code (SMTP not configured): {previewVerifyCode}
                  </div>
                )}
                <div>
                  <label className="block text-xs font-medium mb-1.5" htmlFor="auth-verify-code">
                    6-digit verification code
                  </label>
                  <input
                    id="auth-verify-code"
                    type="text"
                    required
                    value={verifyCode}
                    onChange={(e) => setVerifyCode(e.target.value)}
                    className="w-full px-3 py-2 text-sm font-mono border border-[#CBD5E1] dark:border-[#284166] rounded-md bg-white dark:bg-[#0B1626]"
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full px-4 py-2.5 text-sm font-semibold text-white bg-[#1E3A5F] hover:bg-[#162D4A] rounded-md cursor-pointer"
                >
                  {loading ? 'Checking code...' : 'Verify email'}
                </button>
              </form>
            )}

            <div className="pt-4 border-t border-[#E2E8F0] dark:border-[#1E3352] flex flex-wrap items-center justify-between gap-2 text-xs">
              {!status.needs_admin_setup && mode === 'login' && (
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setInfo(null);
                    setMode('register');
                  }}
                  className="font-medium text-[#1E3A5F] dark:text-[#60A5FA] hover:underline cursor-pointer"
                >
                  Create a new account
                </button>
              )}
              {(mode === 'register' || mode === 'verify') && (
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setMode('login');
                  }}
                  className="font-medium text-[#1E3A5F] dark:text-[#60A5FA] hover:underline cursor-pointer"
                >
                  Back to sign in
                </button>
              )}
              <span className="text-[#64748B] dark:text-[#94A3B8]">
                Generic auth errors prevent account enumeration.
              </span>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
