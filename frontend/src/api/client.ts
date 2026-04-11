const TOKEN_KEY = "ss13hub_token";

const API_BASE_URL: string = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export function apiUrl(path: string): string {
  return `${API_BASE_URL}${path}`;
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string>),
  };

  if (token) {
    headers["Authorization"] = `SS13Auth ${token}`;
  }

  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    const body = await response.json().catch(() => ({}));

    if (response.status === 401) {
      if (body.requires_2fa) {
        throw new ApiError("requires_2fa", 401, body);
      }
      clearToken();
      throw new ApiError(body.error || "unauthorized", 401, body);
    }

    throw new ApiError(body.error || `HTTP ${response.status}`, response.status, body);
  }

  if (response.status === 204 || response.headers.get("content-length") === "0") {
    return undefined as T;
  }

  return response.json();
}

export interface ApiErrorBody {
  error?: string;
  requires_2fa?: boolean;
}

export class ApiError extends Error {
  status: number;
  body: ApiErrorBody;

  constructor(message: string, status: number, body?: ApiErrorBody) {
    super(message);
    this.status = status;
    this.body = body ?? {};
  }
}

const ERROR_MESSAGES: Record<string, string> = {
  unauthorized: "Your username or password was invalid. Please log in again.",
  forbidden: "You don't have permission to do that.",
  "not found": "The requested resource was not found.",
  "internal server error": "Something went wrong on our end. Please try again later.",
  "username already taken": "That username is already taken.",
  "invalid email address": "Please enter a valid email address.",
  "invalid 2FA code": "The code you entered is incorrect. Please try again.",
};

export function formatError(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  return ERROR_MESSAGES[message] ?? message;
}
