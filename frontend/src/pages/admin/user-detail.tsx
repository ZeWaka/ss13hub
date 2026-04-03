import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { Section, Stack, Box, Button, Input, LabeledList, Table, NoticeBox } from "tgui-core/components";
import { getUser, lockUser, setUserNotes, modifyUserRole, getHwidAssociations, type UserDetail, type HwidAssociation } from "../../api/admin";
import { formatError } from "../../api/client";
import { useAuth } from "../../hooks/useAuth";

export function AdminUserDetailPage({ userId }: { userId: string }) {
  const queryClient = useQueryClient();
  const { isSysAdmin } = useAuth();

  const { data: detail, isLoading, error } = useQuery({
    queryKey: ["admin", "user", userId],
    queryFn: () => getUser(userId),
  });

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ["admin", "user", userId] });

  if (isLoading) return <Box color="label">Loading...</Box>;
  if (error || !detail) return <Box color="bad">Failed to load user</Box>;

  return (
    <Stack vertical>
      <Stack.Item>
        <Link to="/admin/users" style={{ color: "var(--color-hyperlink)", fontSize: "0.917em" }}>
          &larr; Back to Users
        </Link>
      </Stack.Item>

      <Stack.Item>
        <Section title={detail.user.username}>
          <LabeledList>
            <LabeledList.Item label="ID">
              <Box as="span" style={{ fontFamily: "var(--font-family-mono)" }}>{detail.user.id}</Box>
            </LabeledList.Item>
            <LabeledList.Item label="Email">
              {detail.user.email}
              {!detail.user.email_confirmed && (
                <Box as="span" color="average" ml={1}>(unconfirmed)</Box>
              )}
            </LabeledList.Item>
            <LabeledList.Item label="2FA">
              <Box as="span" color={detail.user.two_factor_enabled ? "good" : "label"}>
                {detail.user.two_factor_enabled ? "Enabled" : "Disabled"}
              </Box>
            </LabeledList.Item>
            <LabeledList.Item label="Status">
              {detail.user.admin_locked ? (
                <Box as="span" color="bad" bold>Locked</Box>
              ) : (
                <Box as="span" color="good">Active</Box>
              )}
            </LabeledList.Item>
            <LabeledList.Item label="Roles">
              {detail.roles.length === 0 ? (
                <Box as="span" color="label">None</Box>
              ) : (
                <Stack>
                  {detail.roles.map((r) => (
                    <Stack.Item key={r.name}>
                      <span className="Tag Tag--primary">{r.name}</span>
                    </Stack.Item>
                  ))}
                </Stack>
              )}
            </LabeledList.Item>
            <LabeledList.Item label="Created">
              {new Date(detail.user.created_at).toLocaleString()}
            </LabeledList.Item>
          </LabeledList>
        </Section>
      </Stack.Item>

      <Stack.Item>
        <LockSection user={detail.user} onSuccess={invalidate} />
      </Stack.Item>

      <Stack.Item>
        <NotesSection userId={userId} currentNotes={detail.user.admin_notes} onSuccess={invalidate} />
      </Stack.Item>

      <Stack.Item>
        <RolesSection userId={userId} roles={detail.roles} onSuccess={invalidate} />
      </Stack.Item>

      {detail.external_accounts.length > 0 && (
        <Stack.Item>
          <Section title="Linked Accounts">
            <Table>
              <Table.Row header>
                <Table.Cell>Provider</Table.Cell>
                <Table.Cell>Username</Table.Cell>
                <Table.Cell>Provider ID</Table.Cell>
                <Table.Cell>Linked</Table.Cell>
              </Table.Row>
              {detail.external_accounts.map((acc) => (
                <Table.Row key={acc.provider}>
                  <Table.Cell bold>{acc.provider}</Table.Cell>
                  <Table.Cell>{acc.provider_username ?? "-"}</Table.Cell>
                  <Table.Cell color="label" style={{ fontFamily: "var(--font-family-mono)" }}>
                    {acc.provider_user_id}
                  </Table.Cell>
                  <Table.Cell color="label">{new Date(acc.linked_at).toLocaleString()}</Table.Cell>
                </Table.Row>
              ))}
            </Table>
          </Section>
        </Stack.Item>
      )}

      {detail.username_history.length > 0 && (
        <Stack.Item>
          <Section title="Username History">
            <Table>
              <Table.Row header>
                <Table.Cell>Previous Name</Table.Cell>
                <Table.Cell>Changed</Table.Cell>
              </Table.Row>
              {detail.username_history.map((h, i) => (
                <Table.Row key={i}>
                  <Table.Cell>{h.past_name}</Table.Cell>
                  <Table.Cell color="label">{new Date(h.changed_at).toLocaleString()}</Table.Cell>
                </Table.Row>
              ))}
            </Table>
          </Section>
        </Stack.Item>
      )}

      {isSysAdmin && (
        <Stack.Item>
          <HwidSection userId={userId} />
        </Stack.Item>
      )}
    </Stack>
  );
}

function LockSection({ user, onSuccess }: { user: UserDetail["user"]; onSuccess: () => void }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleToggle = async () => {
    setError("");
    setLoading(true);
    try {
      await lockUser(user.id, !user.admin_locked);
      onSuccess();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Section title="Account Lock">
      <Stack align="center">
        <Stack.Item grow>
          <Box color="label">
            {user.admin_locked
              ? "This account is currently locked. The user cannot log in."
              : "This account is active."}
          </Box>
        </Stack.Item>
        <Stack.Item>
          <Button
            color={user.admin_locked ? undefined : "bad"}
            disabled={loading}
            onClick={handleToggle}
          >
            {user.admin_locked ? "Unlock Account" : "Lock Account"}
          </Button>
        </Stack.Item>
      </Stack>
      {error && <NoticeBox danger mt={0.5}>{error}</NoticeBox>}
    </Section>
  );
}

function NotesSection({ userId, currentNotes, onSuccess }: { userId: string; currentNotes: string; onSuccess: () => void }) {
  const [notes, setNotes] = useState(currentNotes ?? "");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);

  const handleSave = async () => {
    setError("");
    setSaved(false);
    setLoading(true);
    try {
      await setUserNotes(userId, notes);
      setSaved(true);
      onSuccess();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Section title="Admin Notes">
      <Stack vertical>
        <Stack.Item>
          <textarea
            className="PasswordInput"
            rows={4}
            value={notes}
            onChange={(e) => { setNotes(e.target.value); setSaved(false); }}
            placeholder="Notes about this user..."
            style={{ resize: "vertical" }}
          />
        </Stack.Item>
        <Stack.Item>
          <Stack>
            <Stack.Item>
              <Button disabled={loading} onClick={handleSave}>
                Save Notes
              </Button>
            </Stack.Item>
            {saved && <Stack.Item><Box color="good" as="span">Saved</Box></Stack.Item>}
            {error && <Stack.Item><NoticeBox danger>{error}</NoticeBox></Stack.Item>}
          </Stack>
        </Stack.Item>
      </Stack>
    </Section>
  );
}

function RolesSection({ userId, roles, onSuccess }: { userId: string; roles: { name: string }[]; onSuccess: () => void }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const allRoles = ["SysAdmin", "ServerHubAdmin"];
  const currentRoleNames = roles.map((r) => r.name);

  const handleToggle = async (role: string) => {
    setError("");
    setLoading(true);
    try {
      const action = currentRoleNames.includes(role) ? "remove" : "add";
      await modifyUserRole(userId, action, role);
      onSuccess();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Section title="Roles">
      <Stack>
        {allRoles.map((role) => {
          const has = currentRoleNames.includes(role);
          return (
            <Stack.Item key={role}>
              <Button
                selected={has}
                disabled={loading}
                onClick={() => handleToggle(role)}
              >
                {role}
              </Button>
            </Stack.Item>
          );
        })}
      </Stack>
      {error && <NoticeBox danger mt={0.5}>{error}</NoticeBox>}
    </Section>
  );
}

function HwidSection({ userId }: { userId: string }) {
  const [loaded, setLoaded] = useState(false);

  const { data: associations, isLoading } = useQuery({
    queryKey: ["admin", "hwid", userId],
    queryFn: () => getHwidAssociations(userId),
    enabled: loaded,
  });

  if (!loaded) {
    return (
      <Section title="HWID Associations">
        <Button onClick={() => setLoaded(true)}>
          Load HWID Associations
        </Button>
      </Section>
    );
  }

  return (
    <Section title="HWID Associations">
      {isLoading && <Box color="label">Loading...</Box>}
      {associations && associations.length === 0 && (
        <Box color="label">No shared HWID associations found</Box>
      )}
      {associations && associations.length > 0 && (
        <Table>
          <Table.Row header>
            <Table.Cell>Username</Table.Cell>
            <Table.Cell>User ID</Table.Cell>
            <Table.Cell>First Seen</Table.Cell>
          </Table.Row>
          {associations.map((a) => (
            <Table.Row key={a.user_id}>
              <Table.Cell bold>
                <Link
                  to="/admin/users/$userId"
                  params={{ userId: a.user_id }}
                  style={{ color: "var(--color-hyperlink)" }}
                >
                  {a.username}
                </Link>
              </Table.Cell>
              <Table.Cell color="label" style={{ fontFamily: "var(--font-family-mono)" }}>
                {a.user_id.slice(0, 8)}
              </Table.Cell>
              <Table.Cell color="label">{new Date(a.first_seen).toLocaleString()}</Table.Cell>
            </Table.Row>
          ))}
        </Table>
      )}
    </Section>
  );
}
