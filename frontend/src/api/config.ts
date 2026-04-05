import { apiFetch } from "./client";

export interface PublicConfig {
  hcaptcha_sitekey: string | null;
  oauth_providers: string[];
}

export async function getPublicConfig(): Promise<PublicConfig> {
  return apiFetch("/api/config");
}

const PROVIDER_DISPLAY_NAMES: Record<string, string> = {
  discord: "Discord",
  bab: "BYOND",
};

export function providerDisplayName(provider: string): string {
  return (
    PROVIDER_DISPLAY_NAMES[provider] ??
    provider.charAt(0).toUpperCase() + provider.slice(1)
  );
}

const PROVIDER_ICONS: Record<string, string> = {
  bab: "/byond.png",
};

export function providerIconUrl(provider: string): string | null {
  return PROVIDER_ICONS[provider] ?? null;
}
