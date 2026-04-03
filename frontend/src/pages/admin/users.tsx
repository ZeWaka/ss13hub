import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { Section, Stack, Box, Button, Input, Table } from "tgui-core/components";
import { listUsers } from "../../api/admin";

export function AdminUsersPage() {
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const { data: users, isLoading } = useQuery({
    queryKey: ["admin", "users", search, offset],
    queryFn: () => listUsers(search || undefined, limit, offset),
  });

  return (
    <Section title="Users" fill scrollable>
      <Stack vertical>
        <Stack.Item>
          <Input
            placeholder="Search by username or email..."
            value={search}
            onChange={(val) => {
              setSearch(val);
              setOffset(0);
            }}
            fluid
          />
        </Stack.Item>
        <Stack.Item>
          {isLoading && <Box color="label">Loading...</Box>}
          {users && (
            <>
              <Table>
                <Table.Row header>
                  <Table.Cell>Username</Table.Cell>
                  <Table.Cell>Email</Table.Cell>
                  <Table.Cell>Confirmed</Table.Cell>
                  <Table.Cell>Locked</Table.Cell>
                  <Table.Cell>Created</Table.Cell>
                </Table.Row>
                {users.map((user) => (
                  <Table.Row key={user.id}>
                    <Table.Cell>
                      <Link
                        to="/admin/users/$userId"
                        params={{ userId: user.id }}
                        style={{ color: "var(--color-hyperlink)", textDecoration: "none" }}
                      >
                        {user.username}
                      </Link>
                    </Table.Cell>
                    <Table.Cell>{user.email}</Table.Cell>
                    <Table.Cell>{user.email_confirmed ? "Yes" : "No"}</Table.Cell>
                    <Table.Cell>
                      {user.admin_locked && <Box as="span" color="bad">Locked</Box>}
                    </Table.Cell>
                    <Table.Cell color="label">
                      {new Date(user.created_at).toLocaleDateString()}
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
                  disabled={users.length < limit}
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
