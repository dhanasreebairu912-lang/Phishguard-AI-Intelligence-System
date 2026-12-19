export type UserRole = 'user' | 'reviewer' | 'admin';

export interface AuthUserView {
  id: string;
  full_name: string;
  email_masked: string;
  mobile_masked: string;
  role: UserRole;
  email_verified: boolean;
  mobile_verified: boolean;
  biometric_enabled: boolean;
  encryption_key_version: number;
  failed_login_attempts: number;
  locked_until?: string;
  last_login_at?: string;
  created_at: string;
}

export interface AuthSessionBundle {
  session_id: string;
  access_token: string;
  refresh_token: string;
  expires_at: string;
  inactivity_timeout_sec: number;
  user: AuthUserView;
}

export interface AuthStatusInfo {
  needs_admin_setup: boolean;
  inactivity_timeout_sec: number;
  verification_timeout_sec: number;
  encryption_key_from_env: boolean;
}

export interface AdminSessionSummary {
  id: string;
  user_id: string;
  masked_email: string;
  role: UserRole;
  device_label: string;
  ip_masked: string;
  created_at: string;
  last_activity_at: string;
  expires_at: string;
  revoked_at?: string;
  revocation_reason?: string;
}

export interface AuthEventItem {
  id: string;
  user_id?: string;
  masked_email?: string;
  event_type: string;
  ip_masked: string;
  detail: string;
  created_at: string;
}

export interface AdminOverviewResponse {
  users: AuthUserView[];
  sessions: AdminSessionSummary[];
  events: AuthEventItem[];
  security_posture: {
    encryption_algorithm: string;
    encryption_key_from_env: boolean;
    encryption_key_version: number;
    password_hash_algorithm: string;
    inactivity_timeout_sec: number;
    verification_timeout_sec: number;
    active_sessions_count: number;
  };
}
