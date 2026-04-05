import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { faDiscord } from "@fortawesome/free-brands-svg-icons";
import { providerIconUrl } from "../api/config";

export function ProviderIcon({ provider }: { provider: string }) {
  if (provider === "discord") {
    return <FontAwesomeIcon icon={faDiscord} />;
  }

  const url = providerIconUrl(provider);
  if (url) {
    return (
      <img
        src={url}
        alt=""
        style={{ height: "1em", verticalAlign: "middle" }}
      />
    );
  }

  return null;
}
