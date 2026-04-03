import { useQuery } from "@tanstack/react-query";
import { Section, Box, Table } from "tgui-core/components";
import { listAdminServers } from "../../api/admin";

export function AdminServersPage() {
  const { data: servers, isLoading } = useQuery({
    queryKey: ["admin", "servers"],
    queryFn: listAdminServers,
    refetchInterval: 30_000,
  });

  return (
    <Section title="Servers (Admin)" fill scrollable>
      {isLoading && <Box color="label">Loading...</Box>}
      {servers && (
        <Table>
          <Table.Row header>
            <Table.Cell>Status</Table.Cell>
            <Table.Cell>Address</Table.Cell>
            <Table.Cell>Source</Table.Cell>
            <Table.Cell>Version</Table.Cell>
            <Table.Cell>Last Heartbeat</Table.Cell>
            <Table.Cell>Created</Table.Cell>
          </Table.Row>
          {servers.map((server) => (
            <Table.Row key={server.id}>
              <Table.Cell collapsing>
                <span className={`StatusDot StatusDot--${server.active ? "online" : "offline"}`} />
              </Table.Cell>
              <Table.Cell bold color="label">
                {server.address}:{server.port}
              </Table.Cell>
              <Table.Cell collapsing>
                <span className={`Tag ${server.source === "ss13lib" ? "" : "Tag--dim"}`}>
                  {server.source}
                </span>
              </Table.Cell>
              <Table.Cell color="label">{server.version ?? "-"}</Table.Cell>
              <Table.Cell collapsing color="label">
                {new Date(server.last_heartbeat).toLocaleString()}
              </Table.Cell>
              <Table.Cell collapsing color="label">
                {new Date(server.created_at).toLocaleString()}
              </Table.Cell>
            </Table.Row>
          ))}
        </Table>
      )}
    </Section>
  );
}
