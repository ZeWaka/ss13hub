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
): Promise<LoginResponse> {
  const resp = await apiFetch<LoginResponse>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({
      username_or_email: usernameOrEmail,
      password,
      totp_code: totpCode || undefined,
    }),
  });
  setToken(resp.token);
  return resp;
}

export async function register(
  username: string,
  email: string,
  password: string,
): Promise<{ user_id: string }> {
  return apiFetch("/api/auth/register", {
    method: "POST",
    body: JSON.stringify({ username, email, password }),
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

export function isLoggedIn(): boolean {
  return getToken() !== null;
}
