import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { Section, Stack, Box, Button, Input, NoticeBox } from "tgui-core/components";
import { register } from "../api/auth";
import { formatError } from "../api/client";

export function RegisterPage() {
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async () => {
    setError("");
    setLoading(true);
    try {
      await register(username, email, password);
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
        <Section title="Registration Successful">
          <Stack vertical>
            <Stack.Item>
              <Box color="label">Check your email to confirm your account.</Box>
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
      <Section title="Register">
        <Stack vertical>
          <Stack.Item>
            <Input
              fluid
              placeholder="Username"
              value={username}
              onChange={(val) => setUsername(val)}
              autoFocus
            />
          </Stack.Item>
          <Stack.Item>
            <Input
              fluid
              placeholder="Email"
              value={email}
              onChange={(val) => setEmail(val)}
            />
          </Stack.Item>
          <Stack.Item>
            <input
              type="password"
              className="PasswordInput"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && handleSubmit()}
            />
          </Stack.Item>
          {error && (
            <Stack.Item>
              <NoticeBox danger>{error}</NoticeBox>
            </Stack.Item>
          )}
          <Stack.Item>
            <Button fluid disabled={loading} onClick={handleSubmit}>
              {loading ? "Registering..." : "Register"}
            </Button>
          </Stack.Item>
          <Stack.Item>
            <Box color="label">
              Already have an account?{" "}
              <Link to="/login" style={{ color: "var(--color-hyperlink)" }}>
                Login
              </Link>
            </Box>
          </Stack.Item>
        </Stack>
      </Section>
    </Box>
  );
}
