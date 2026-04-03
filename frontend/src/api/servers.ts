import { apiFetch } from "./client";

export interface TopicStatus {
  round_id?: number;
  mode?: string;
  map_name?: string;
  round_duration?: number;
  players?: number;
  popcap?: number;
  security_level?: string;
  version?: string;
  tags?: string[];
}

export interface Server {
  name: string;
  address: string;
  online: boolean;
  status: string;
  players: number;
  topic_status?: TopicStatus;
  auth_methods?: string[];
}

export async function getServers(): Promise<Server[]> {
  return apiFetch("/api/servers");
}
