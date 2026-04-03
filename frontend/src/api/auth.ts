import { apiFetch, setToken, clearToken, getToken } from "./client";

export interface LoginResponse {
  token: string;
  expire_time: string;
  user_id: string;
  username: string;
}

export interface AuthMeResponse {
  user_id: string;
  username: string;
  email: string;
  email_confirmed: boolean;
  two_factor_enabled: boolean;
  roles: string[];
}

export async function login(
  usernameOrEmail: string,
  password: string,
  totpCode?: string,
  recoveryCode?: string,
): Promise<LoginResponse> {
  const resp = await apiFetch<LoginResponse>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({
      username_or_email: usernameOrEmail,
      password,
      totp_code: totpCode || undefined,
      recovery_code: recoveryCode || undefined,
    }),
  });
  setToken(resp.token);
  return resp;
}

export async function register(
  username: string,
  email: string,
  password: string,
  captchaToken?: string,
): Promise<{ user_id: string }> {
  return apiFetch("/api/auth/register", {
    method: "POST",
    body: JSON.stringify({
      username,
      email,
      password,
      captcha_token: captchaToken || undefined,
    }),
  });
}

export async function logout(): Promise<void> {
  try {
    await apiFetch("/api/auth/logout", { method: "POST" });
  } finally {
    clearToken();
  }
}

export async function refresh(): Promise<LoginResponse> {
  const resp = await apiFetch<LoginResponse>("/api/auth/refresh", {
    method: "POST",
  });
  setToken(resp.token);
  return resp;
}

export async function getMe(): Promise<AuthMeResponse> {
  return apiFetch("/api/auth/me");
}

export async function forgotPassword(email: string): Promise<void> {
  return apiFetch("/api/auth/forgot-password", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
}

export async function confirmEmail(token: string): Promise<void> {
  return apiFetch("/api/auth/confirm-email", {
    method: "POST",
    body: JSON.stringify({ token }),
  });
}

export async function resetPassword(token: string, newPassword: string): Promise<void> {
  return apiFetch("/api/auth/reset-password", {
    method: "POST",
    body: JSON.stringify({ token, new_password: newPassword }),
  });
}

export function isLoggedIn(): boolean {
  return getToken() !== null;
}
