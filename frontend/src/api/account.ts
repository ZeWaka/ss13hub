import { apiFetch } from "./client";

export interface UserProfile {
  user: {
    id: string;
    username: string;
    email: string;
    email_confirmed: boolean;
    two_factor_enabled: boolean;
    created_at: string;
    last_username_change?: string;
  };
  external_accounts: ExternalAccount[];
}

export interface ExternalAccount {
  provider: string;
  provider_user_id: string;
  provider_username?: string;
  linked_at: string;
}

export async function getProfile(): Promise<UserProfile> {
  return apiFetch("/api/account");
}

export async function changeEmail(newEmail: string): Promise<void> {
  return apiFetch("/api/account/change-email", {
    method: "POST",
    body: JSON.stringify({ new_email: newEmail }),
  });
}

export async function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  return apiFetch("/api/account/change-password", {
    method: "POST",
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword,
    }),
  });
}

export interface Enable2FAResponse {
  secret: string;
  otpauth_uri: string;
}

export async function enable2FA(): Promise<Enable2FAResponse> {
  return apiFetch("/api/account/enable-2fa", { method: "POST" });
}

export interface Confirm2FAResponse {
  recovery_codes: string[];
}

export async function confirm2FA(code: string): Promise<Confirm2FAResponse> {
  return apiFetch("/api/account/confirm-2fa", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export async function disable2FA(code: string): Promise<void> {
  return apiFetch("/api/account/disable-2fa", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export async function unlinkProvider(provider: string): Promise<void> {
  return apiFetch(`/api/account/unlink/${provider}`, { method: "DELETE" });
}

export async function getLinkAuthorizeUrl(provider: string): Promise<string> {
  const resp = await apiFetch<{ authorize_url: string }>(
    `/api/account/link/${provider}`,
  );
  return resp.authorize_url;
}
