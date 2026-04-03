import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { Section, Stack, Box, Button, Input, NoticeBox } from "tgui-core/components";
import { forgotPassword } from "../api/auth";
import { formatError } from "../api/client";

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [sent, setSent] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async () => {
    setError("");
    setLoading(true);
    try {
      await forgotPassword(email);
      setSent(true);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box width="25em" style={{ margin: "2em auto" }}>
      <Section title="Forgot Password">
        {sent ? (
          <Stack vertical>
            <Stack.Item>
              <NoticeBox info>
                If an account with that email exists, a password reset link has been sent.
              </NoticeBox>
            </Stack.Item>
            <Stack.Item>
              <Link to="/login" style={{ textDecoration: "none" }}>
                <Button fluid>Back to Login</Button>
              </Link>
            </Stack.Item>
          </Stack>
        ) : (
          <Stack vertical>
            <Stack.Item>
              <Box color="label">Enter your email address and we'll send you a reset link.</Box>
            </Stack.Item>
            <Stack.Item>
              <Input
                fluid
                placeholder="Email"
                value={email}
                onChange={(val) => setEmail(val)}
                onEnter={handleSubmit}
                autoFocus
              />
            </Stack.Item>
            {error && (
              <Stack.Item>
                <NoticeBox danger>{error}</NoticeBox>
              </Stack.Item>
            )}
            <Stack.Item>
              <Button fluid disabled={loading || !email} onClick={handleSubmit}>
                {loading ? "Sending..." : "Send Reset Link"}
              </Button>
            </Stack.Item>
            <Stack.Item>
              <Link to="/login" style={{ color: "var(--color-hyperlink)" }}>
                Back to Login
              </Link>
            </Stack.Item>
          </Stack>
        )}
      </Section>
    </Box>
  );
}
