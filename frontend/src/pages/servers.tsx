import { useQuery } from "@tanstack/react-query";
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
  const ts = server.topic_status;
  const isOnline = server.online;

  const modeMapParts: string[] = [];
  if (ts?.mode) modeMapParts.push(ts.mode);
  if (ts?.map_name) modeMapParts.push(ts.map_name);

  const roundParts: string[] = [];
  if (ts?.round_id != null) roundParts.push(`#${ts.round_id}`);
  if (ts?.round_duration != null) roundParts.push(formatDuration(ts.round_duration));

  return (
    <div className={`ServerItem ${!isOnline ? "ServerItem--offline" : ""}`}>
      <div className="ServerItem__info">
        <div className="ServerItem__name">{server.name}</div>
        {ts && isOnline ? (
          <div className="ServerItem__details">
            {modeMapParts.length > 0 && (
              <div className="ServerItem__detail-line">
                {modeMapParts.join(" \u00b7 ")}
              </div>
            )}
            {(roundParts.length > 0 || ts.security_level) && (
              <div className="ServerItem__detail-line">
                {roundParts.join(" \u00b7 ")}
                {ts.security_level && ts.security_level !== "no_warning" && (
                  <>
                    {roundParts.length > 0 && " \u00b7 "}
                    <span style={{ color: SECURITY_COLORS[ts.security_level] ?? "inherit" }}>
                      {ts.security_level.charAt(0).toUpperCase() + ts.security_level.slice(1)}
                    </span>
                  </>
                )}
              </div>
            )}
            {server.auth_methods && server.auth_methods.length > 0 && (
              <div className="ServerItem__tags">
                {server.auth_methods.map((m) => (
                  <span key={m} className="Tag">{m}</span>
                ))}
              </div>
            )}
            {ts.tags && ts.tags.length > 0 && (
              <div className="ServerItem__tags">
                {ts.tags.map((tag) => (
                  <span key={tag} className="Tag">{tag}</span>
                ))}
              </div>
            )}
          </div>
        ) : !isOnline ? (
          <div className="ServerItem__details">
            <div className="ServerItem__detail-line" style={{ opacity: 0.5 }}>Offline</div>
          </div>
        ) : null}
      </div>
      <div className="ServerItem__status">
        <div className="ServerItem__players">
          {isOnline ? (
            <>
              {server.players}
              {ts?.popcap != null && `/${ts.popcap}`}
            </>
          ) : (
            "--"
          )}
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

  const onlineCount = servers?.filter((s) => s.online).length ?? 0;
  const totalPlayers = servers?.reduce((sum, s) => sum + s.players, 0) ?? 0;

  return (
    <Stack vertical fill>
      {servers && (
        <Stack.Item>
          <Box p={0.5}>
            <span style={{ fontWeight: "bold" }}>Servers</span>{" "}
            <span style={{ fontWeight: "bold" }}>{onlineCount}</span>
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
