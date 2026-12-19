import { useCallback, useEffect, useState } from 'react';
import type { AdminOverviewResponse, UserRole } from '../types/auth';
import type { ProviderReadiness } from '../types/phishguard';
import { formatRelativeDate } from './VerdictHelpers';

interface AdminSecurityViewProps {
  accessToken: string;
  readiness: ProviderReadiness;
  onLogoutAllDevices: () => void;
}

export function AdminSecurityView({
  accessToken,
  readiness,
  onLogoutAllDevices,
}: AdminSecurityViewProps) {
  const [data, setData] = useState<AdminOverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/admin/overview', {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json.error || 'Administrator access is required.');
      }
      setData(json as AdminOverviewResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load admin security data.');
    } finally {
      setLoading(false);
    }
  }, [accessToken]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  async function revokeSession(id: string) {
    try {
      const res = await fetch(`/api/admin/sessions/${encodeURIComponent(id)}/revoke`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (res.ok) {
        await loadOverview();
      }
    } catch {
      // handled silently on refresh
    }
  }

  async function changeRole(userId: string, role: UserRole) {
    try {
      const res = await fetch(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ role }),
      });
      if (res.ok) {
        await loadOverview();
      }
    } catch {
      // ignore transient errors
    }
  }

  if (loading) {
    return <div className="p-8 text-sm text-[#64748B]">Loading security console...</div>;
  }

  if (error || !data) {
    return (
      <div className="max-w-3xl mx-auto p-6 bg-white dark:bg-[#0F1D32] border border-[#FECACA] dark:border-[#7F1D1D] rounded-lg space-y-2">
        <h1 className="text-lg font-semibold text-[#991B1B] dark:text-[#FCA5A5]">
          Access restricted
        </h1>
        <p className="text-sm text-[#475569] dark:text-[#CBD5E1]">
          {error ?? 'Administrator privileges are enforced strictly on the server.'}
        </p>
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
            Admin &amp; security management
          </h1>
          <p className="text-sm text-[#64748B] dark:text-[#94A3B8] mt-1">
            Role-based access control is verified server-side. Personal emails, mobile numbers, and IPs are masked.
          </p>
        </div>
        <button
          type="button"
          onClick={onLogoutAllDevices}
          className="px-3.5 py-2 text-xs font-semibold text-[#B91C1C] dark:text-[#FCA5A5] border border-[#FECACA] dark:border-[#7F1D1D] rounded-md bg-[#FEF2F2] dark:bg-[#450A0A]/40 cursor-pointer whitespace-nowrap"
        >
          Log out all my devices
        </button>
      </div>

      {/* Posture cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-4">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">Encryption at rest</div>
          <div className="text-sm font-semibold font-mono mt-1">
            {data.security_posture.encryption_algorithm}
          </div>
          <div className="text-[11px] text-[#64748B] mt-0.5">
            Key v{data.security_posture.encryption_key_version} ·{' '}
            {data.security_posture.encryption_key_from_env ? 'ENV managed' : 'Ephemeral preview'}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-4">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">Password hashing</div>
          <div className="text-sm font-semibold mt-1">
            {data.security_posture.password_hash_algorithm}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-4">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">Active sessions</div>
          <div className="text-2xl font-semibold font-mono tabular-nums mt-0.5">
            {data.security_posture.active_sessions_count}
          </div>
        </div>
        <div className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg p-4">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">Integrations ready</div>
          <div className="text-sm font-semibold font-mono mt-1">
            {[readiness.virusTotal, readiness.googleSafeBrowsing, readiness.urlhaus].filter(Boolean).length} / 3 Intel · AI {readiness.geminiAi ? 'On' : 'Off'}
          </div>
        </div>
      </div>

      {/* Users Table */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold">User accounts (masked PII)</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#94A3B8] border-b border-[#E2E8F0] dark:border-[#1E3352]">
              <tr>
                <th className="text-left font-medium px-6 py-3">Name &amp; email</th>
                <th className="text-left font-medium px-4 py-3">Mobile</th>
                <th className="text-left font-medium px-4 py-3">Verification</th>
                <th className="text-left font-medium px-4 py-3">Role</th>
                <th className="text-right font-medium px-6 py-3">Failed attempts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
              {data.users.map((u) => (
                <tr key={u.id}>
                  <td className="px-6 py-3">
                    <div className="font-medium">{u.full_name}</div>
                    <div className="text-xs font-mono text-[#64748B]">{u.email_masked}</div>
                  </td>
                  <td className="px-4 py-3 text-xs font-mono text-[#64748B]">{u.mobile_masked}</td>
                  <td className="px-4 py-3 text-xs">
                    {u.email_verified ? 'Email verified' : 'Pending verification'}
                  </td>
                  <td className="px-4 py-3">
                    <select
                      aria-label={`Role for ${u.full_name}`}
                      value={u.role}
                      onChange={(e) => void changeRole(u.id, e.target.value as UserRole)}
                      className="px-2 py-1 text-xs rounded border border-[#CBD5E1] dark:border-[#284166] bg-white dark:bg-[#0B1626]"
                    >
                      <option value="user">user</option>
                      <option value="reviewer">reviewer</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td className="px-6 py-3 text-right font-mono tabular-nums text-xs">
                    {u.failed_login_attempts}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Active & Recent Sessions */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold">Sessions</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#94A3B8] border-b border-[#E2E8F0] dark:border-[#1E3352]">
              <tr>
                <th className="text-left font-medium px-6 py-3">Session / User</th>
                <th className="text-left font-medium px-4 py-3">Device / IP</th>
                <th className="text-left font-medium px-4 py-3">Status</th>
                <th className="text-right font-medium px-6 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
              {data.sessions.map((s) => (
                <tr key={s.id}>
                  <td className="px-6 py-3">
                    <div className="text-xs font-mono font-medium">{s.id}</div>
                    <div className="text-xs font-mono text-[#64748B]">{s.masked_email}</div>
                  </td>
                  <td className="px-4 py-3 text-xs text-[#64748B]">
                    <div>{s.device_label}</div>
                    <div className="font-mono">{s.ip_masked}</div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {s.revoked_at ? `Revoked (${s.revocation_reason ?? 'manual'})` : 'Active'}
                  </td>
                  <td className="px-6 py-3 text-right">
                    {!s.revoked_at && (
                      <button
                        type="button"
                        onClick={() => void revokeSession(s.id)}
                        className="text-xs font-medium text-[#B91C1C] dark:text-[#FCA5A5] hover:underline cursor-pointer"
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Security Event Log */}
      <section className="bg-white dark:bg-[#0F1D32] border border-[#E2E8F0] dark:border-[#1E3352] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E8F0] dark:border-[#1E3352]">
          <h2 className="text-base font-semibold">Authentication &amp; security events</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-[#F8FAFC] dark:bg-[#0B1626] text-xs text-[#475569] dark:text-[#94A3B8] border-b border-[#E2E8F0] dark:border-[#1E3352]">
              <tr>
                <th className="text-left font-medium px-6 py-3">Time</th>
                <th className="text-left font-medium px-4 py-3">Event</th>
                <th className="text-left font-medium px-4 py-3">User / IP</th>
                <th className="text-left font-medium px-6 py-3">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9] dark:divide-[#1E3352]">
              {data.events.map((ev) => (
                <tr key={ev.id}>
                  <td className="px-6 py-2.5 text-xs font-mono tabular-nums text-[#64748B] whitespace-nowrap">
                    {formatRelativeDate(ev.created_at)}
                  </td>
                  <td className="px-4 py-2.5 text-xs font-mono whitespace-nowrap">{ev.event_type}</td>
                  <td className="px-4 py-2.5 text-xs font-mono text-[#64748B]">
                    {ev.masked_email ?? '—'} · {ev.ip_masked}
                  </td>
                  <td className="px-6 py-2.5 text-xs text-[#475569] dark:text-[#CBD5E1]">{ev.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
