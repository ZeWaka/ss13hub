import { apiFetch } from "./client";

export interface RoundInfo {
  id?: string;
  gamemode?: string;
  map_name?: string;
  duration?: number;
  security_level?: string;
  state?: "initializing" | "lobby" | "playing" | "finished";
}

export interface ServerLink {
  link: string;
  type: "discord" | "wiki" | "web" | "github" | "forum" | "signal";
}

export interface ServerStatus {
  pop: number;
  display_name: string;
  language: string;
  pop_cap?: number;
  community_name?: string;
  region?: string;
  server_tags?: string[];
  client_version?: string;
  round?: RoundInfo;
  connection_address?: string;
  description?: string;
  links?: ServerLink[];
}

export interface Server {
  id: string;
  address: string;
  auth_methods?: string[];
  status: ServerStatus;
  verified_domain?: string;
}

export async function getServers(): Promise<Server[]> {
  return apiFetch("/api/servers");
}
