import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { Section, Stack, Box, Button, NoticeBox } from "tgui-core/components";
import { resetPassword } from "../api/auth";
import { formatError } from "../api/client";

export function ResetPasswordPage({ token }: { token: string }) {
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async () => {
    setError("");
    setLoading(true);
    try {
      await resetPassword(token, newPassword);
      setSuccess(true);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  if (success) {
    return (
      <Box width="25em" style={{ margin: "2em auto" }}>
        <Section title="Password Reset">
          <Stack vertical>
            <Stack.Item>
              <NoticeBox success>Your password has been reset.</NoticeBox>
            </Stack.Item>
            <Stack.Item>
              <Link to="/login" style={{ textDecoration: "none" }}>
                <Button fluid>Go to Login</Button>
              </Link>
            </Stack.Item>
          </Stack>
        </Section>
      </Box>
    );
  }

  return (
    <Box width="25em" style={{ margin: "2em auto" }}>
      <Section title="Reset Password">
        <Stack vertical>
          <Stack.Item>
            <input
              type="password"
              className="PasswordInput"
              placeholder="New password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSubmit()}
              autoFocus
            />
          </Stack.Item>
          {error && (
            <Stack.Item>
              <NoticeBox danger>{error}</NoticeBox>
            </Stack.Item>
          )}
          <Stack.Item>
            <Button fluid disabled={loading || !newPassword} onClick={handleSubmit}>
              {loading ? "Resetting..." : "Reset Password"}
            </Button>
          </Stack.Item>
        </Stack>
      </Section>
    </Box>
  );
}
