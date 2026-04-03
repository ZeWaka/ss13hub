import { useQuery } from "@tanstack/react-query";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { faUsers } from "@fortawesome/free-solid-svg-icons";
import { Stack, Box, NoticeBox } from "tgui-core/components";
import { getServers, type Server } from "../api/servers";

function formatDuration(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  return `${m}:${String(s).padStart(2, "0")}`;
}

const SECURITY_COLORS: Record<string, string> = {
  green: "var(--color-good)",
  blue: "var(--color-blue)",
  red: "var(--color-bad)",
  delta: "var(--color-orange)",
};

function ServerItem({ server }: { server: Server }) {
  const status = server.status;
  const round = status?.round;
  const name = status?.display_name ?? server.address;
  const players = status?.pop ?? 0;

  const modeMapParts: string[] = [];
  if (round?.gamemode) modeMapParts.push(round.gamemode);
  if (round?.map_name) modeMapParts.push(round.map_name);

  const roundParts: string[] = [];
  if (round?.id != null) roundParts.push(`#${round.id}`);
  if (round?.duration != null) roundParts.push(formatDuration(round.duration));

  return (
    <div className="ServerItem">
      <div className="ServerItem__info">
        <div className="ServerItem__name">{name}</div>
        {status ? (
          <div className="ServerItem__details">
            {modeMapParts.length > 0 && (
              <div className="ServerItem__detail-line">
                {modeMapParts.join(" \u00b7 ")}
              </div>
            )}
            {(roundParts.length > 0 || round?.security_level) && (
              <div className="ServerItem__detail-line">
                {roundParts.join(" \u00b7 ")}
                {round?.security_level && round.security_level !== "no_warning" && (
                  <>
                    {roundParts.length > 0 && " \u00b7 "}
                    <span style={{ color: SECURITY_COLORS[round.security_level] ?? "inherit" }}>
                      {round.security_level.charAt(0).toUpperCase() + round.security_level.slice(1)}
                    </span>
                  </>
                )}
              </div>
            )}
            {status.server_tags && status.server_tags.length > 0 && (
              <div className="ServerItem__tags">
                {status.server_tags.map((tag) => (
                  <span key={tag} className="Tag">{tag}</span>
                ))}
              </div>
            )}
            {status.description && (
              <div className="ServerItem__description">{status.description}</div>
            )}
          </div>
        ) : null}
      </div>
      <div className="ServerItem__status">
        <div className="ServerItem__players">
          <FontAwesomeIcon icon={faUsers} />
          {players}
          {status?.pop_cap != null && `/${status.pop_cap}`}
        </div>
      </div>
    </div>
  );
}

export function ServersPage() {
  const { data: servers, isLoading, error } = useQuery({
    queryKey: ["servers"],
    queryFn: getServers,
    refetchInterval: 20_000,
  });

  const totalPlayers = servers?.reduce((sum, s) => sum + (s.status?.pop ?? 0), 0) ?? 0;

  return (
    <Stack vertical fill>
      {servers && (
        <Stack.Item>
          <Box p={0.5}>
            <span style={{ fontWeight: "bold" }}>Servers</span>{" "}
            <span style={{ fontWeight: "bold" }}>{servers.length}</span>
            <span style={{ margin: "0 0.75em" }} />
            <span style={{ fontWeight: "bold" }}>Players</span>{" "}
            <span style={{ fontWeight: "bold" }}>{totalPlayers}</span>
          </Box>
        </Stack.Item>
      )}
      <Stack.Item grow>
        <div className="ServerList">
          {isLoading && <Box color="label" p={1}>Loading servers...</Box>}
          {error && <NoticeBox danger>Failed to load servers</NoticeBox>}
          {servers && servers.length === 0 && (
            <Box color="label" p={1}>No servers online</Box>
          )}
          {servers?.map((server) => (
            <ServerItem key={server.address} server={server} />
          ))}
        </div>
      </Stack.Item>
    </Stack>
  );
}
