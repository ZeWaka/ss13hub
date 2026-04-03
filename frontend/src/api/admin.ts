import { apiFetch } from "./client";

export interface UserListItem {
  id: string;
  username: string;
  email: string;
  email_confirmed: boolean;
  admin_locked: boolean;
  created_at: string;
}

export interface UserDetail {
  user: {
    id: string;
    username: string;
    email: string;
    email_confirmed: boolean;
    two_factor_enabled: boolean;
    admin_locked: boolean;
    admin_notes: string;
    created_at: string;
    last_username_change?: string;
  };
  roles: { name: string }[];
  external_accounts: { provider: string; provider_user_id: string; provider_username?: string; linked_at: string }[];
  username_history: { past_name: string; changed_at: string }[];
}

export interface AuditLogEntry {
  id: number;
  target_user_id?: string;
  actor_user_id?: string;
  action_type: string;
  data: Record<string, unknown>;
  actor_ip?: string;
  created_at: string;
}

export interface AdminServer {
  id: string;
  address: string;
  port: number;
  version?: string;
  last_heartbeat: string;
  active: boolean;
  source: string;
  status?: Record<string, unknown>;
  last_status_update?: string;
  created_at: string;
}

export interface HwidAssociation {
  user_id: string;
  username: string;
  first_seen: string;
}

export async function listUsers(
  search?: string,
  limit = 50,
  offset = 0,
): Promise<UserListItem[]> {
  const params = new URLSearchParams();
  if (search) params.set("search", search);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  return apiFetch(`/api/admin/users?${params}`);
}

export async function getUser(id: string): Promise<UserDetail> {
  return apiFetch(`/api/admin/users/${id}`);
}

export async function lockUser(id: string, locked: boolean): Promise<void> {
  return apiFetch(`/api/admin/users/${id}/lock`, {
    method: "POST",
    body: JSON.stringify({ locked }),
  });
}

export async function setUserNotes(id: string, notes: string): Promise<void> {
  return apiFetch(`/api/admin/users/${id}/notes`, {
    method: "POST",
    body: JSON.stringify({ notes }),
  });
}

export async function modifyUserRole(
  id: string,
  action: "add" | "remove",
  role: string,
): Promise<void> {
  return apiFetch(`/api/admin/users/${id}/roles`, {
    method: "POST",
    body: JSON.stringify({ action, role }),
  });
}

export async function listAuditLogs(
  userId?: string,
  actionType?: string,
  limit = 50,
  offset = 0,
): Promise<AuditLogEntry[]> {
  const params = new URLSearchParams();
  if (userId) params.set("user_id", userId);
  if (actionType) params.set("action_type", actionType);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  return apiFetch(`/api/admin/audit-logs?${params}`);
}

export async function listAdminServers(): Promise<AdminServer[]> {
  return apiFetch("/api/admin/servers");
}

export async function getHwidAssociations(userId: string): Promise<HwidAssociation[]> {
  return apiFetch(`/api/admin/hwid/${userId}`);
}
