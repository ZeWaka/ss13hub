import { apiFetch } from "./client";

export interface PublicConfig {
  hcaptcha_sitekey: string | null;
  oauth_providers: string[];
}

export async function getPublicConfig(): Promise<PublicConfig> {
  return apiFetch("/api/config");
}
