import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Section, Stack, Box, Button, Input, Table } from "tgui-core/components";
import { listAuditLogs } from "../../api/admin";

export function AdminAuditLogsPage() {
  const [userId, setUserId] = useState("");
  const [actionType, setActionType] = useState("");
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const { data: logs, isLoading } = useQuery({
    queryKey: ["admin", "audit-logs", userId, actionType, offset],
    queryFn: () =>
      listAuditLogs(userId || undefined, actionType || undefined, limit, offset),
  });

  return (
    <Section title="Audit Logs" fill scrollable>
      <Stack vertical>
        <Stack.Item>
          <Stack>
            <Stack.Item grow>
              <Input
                fluid
                placeholder="Filter by user ID..."
                value={userId}
                onChange={(val) => {
                  setUserId(val);
                  setOffset(0);
                }}
              />
            </Stack.Item>
            <Stack.Item grow>
              <Input
                fluid
                placeholder="Filter by action type..."
                value={actionType}
                onChange={(val) => {
                  setActionType(val);
                  setOffset(0);
                }}
              />
            </Stack.Item>
          </Stack>
        </Stack.Item>
        <Stack.Item>
          {isLoading && <Box color="label">Loading...</Box>}
          {logs && (
            <>
              <Table>
                <Table.Row header>
                  <Table.Cell>Time</Table.Cell>
                  <Table.Cell>Action</Table.Cell>
                  <Table.Cell>Target</Table.Cell>
                  <Table.Cell>Actor</Table.Cell>
                  <Table.Cell>Data</Table.Cell>
                </Table.Row>
                {logs.map((log) => (
                  <Table.Row key={log.id}>
                    <Table.Cell collapsing color="label">
                      {new Date(log.created_at).toLocaleString()}
                    </Table.Cell>
                    <Table.Cell collapsing>
                      <span className="Tag">{log.action_type}</span>
                    </Table.Cell>
                    <Table.Cell collapsing color="label" style={{ fontFamily: "var(--font-family-mono)" }}>
                      {log.target_user_id?.slice(0, 8)}
                    </Table.Cell>
                    <Table.Cell collapsing color="label" style={{ fontFamily: "var(--font-family-mono)" }}>
                      {log.actor_user_id?.slice(0, 8)}
                    </Table.Cell>
                    <Table.Cell color="label" style={{ fontFamily: "var(--font-family-mono)", maxWidth: "20em", overflow: "hidden", textOverflow: "ellipsis" }}>
                      {JSON.stringify(log.data)}
                    </Table.Cell>
                  </Table.Row>
                ))}
              </Table>
              <div className="Pagination">
                <Button
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                >
                  Previous
                </Button>
                <Button
                  disabled={logs.length < limit}
                  onClick={() => setOffset(offset + limit)}
                >
                  Next
                </Button>
              </div>
            </>
          )}
        </Stack.Item>
      </Stack>
    </Section>
  );
}
