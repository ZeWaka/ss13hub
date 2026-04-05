import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { Section, Stack, Box, Button, Input, NoticeBox } from "tgui-core/components";
import { login, logout } from "../api/auth";
import { ApiError, formatError } from "../api/client";
import { getPublicConfig } from "../api/config";
import { useAuth } from "../hooks/useAuth";

export function LoginPage() {
  const navigate = useNavigate();
  const { user, invalidate } = useAuth();
  const [usernameOrEmail, setUsernameOrEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [needs2FA, setNeeds2FA] = useState(false);
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const { data: config } = useQuery({
    queryKey: ["publicConfig"],
    queryFn: async () => (await getPublicConfig()),
    staleTime: Infinity,
  });

  if (user) {
    return (
      <Box width="28em" style={{ margin: "2em auto" }}>
        <Section title="Logged In">
          <Stack vertical>
            <Stack.Item>
              Logged in as <Box as="span" bold color="label">{user.username}</Box>
            </Stack.Item>
            <Stack.Item>
              <Button
                fluid
                onClick={async () => {
                  await logout();
                  invalidate();
                }}
              >
                Logout
              </Button>
            </Stack.Item>
          </Stack>
        </Section>
      </Box>
    );
  }

  const handleSubmit = async () => {
    setError("");
    setLoading(true);
    try {
      await login(
        usernameOrEmail,
        password,
        needs2FA && !useRecovery ? totpCode : undefined,
        needs2FA && useRecovery ? recoveryCode : undefined,
      );
      invalidate();
      navigate({ to: "/account" });
    } catch (err: unknown) {
      if (err instanceof ApiError && err.body.requires_2fa) {
        setNeeds2FA(true);
      } else {
        setError(formatError(err));
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box width="28em" style={{ margin: "2em auto" }}>
      <Section title="Login">
        <Stack vertical>
          <Stack.Item>
            <Input
              fluid
              placeholder="Username or email"
              value={usernameOrEmail}
              onChange={(val) => setUsernameOrEmail(val)}
              onEnter={handleSubmit}
              autoFocus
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
          {needs2FA && !useRecovery && (
            <Stack.Item>
              <Input
                fluid
                placeholder="2FA code"
                value={totpCode}
                onChange={(val) => setTotpCode(val)}
                maxLength={6}
                onEnter={handleSubmit}
                autoFocus
              />
            </Stack.Item>
          )}
          {needs2FA && useRecovery && (
            <Stack.Item>
              <Input
                fluid
                placeholder="Recovery code"
                value={recoveryCode}
                onChange={(val) => setRecoveryCode(val)}
                onEnter={handleSubmit}
                autoFocus
              />
            </Stack.Item>
          )}
          {needs2FA && (
            <Stack.Item>
              <Box
                as="a"
                color="label"
                style={{ cursor: "pointer", fontSize: "0.917em" }}
                onClick={() => setUseRecovery(!useRecovery)}
              >
                {useRecovery ? "Use authenticator code" : "Use a recovery code"}
              </Box>
            </Stack.Item>
          )}
          {error && (
            <Stack.Item>
              <NoticeBox danger>{error}</NoticeBox>
            </Stack.Item>
          )}
          <Stack.Item>
            <Button fluid disabled={loading} onClick={handleSubmit}>
              {loading ? "Logging in..." : "Login"}
            </Button>
          </Stack.Item>
          <Stack.Item>
            <Box color="label">
              Don't have an account?{" "}
              <Link to="/register" style={{ color: "var(--color-hyperlink)" }}>
                Register
              </Link>
            </Box>
          </Stack.Item>
          <Stack.Item>
            <Link to="/forgot-password" style={{ color: "var(--color-hyperlink)", fontSize: "0.917em" }}>
              Forgot password?
            </Link>
          </Stack.Item>
          {config?.oauth_providers && config.oauth_providers.length > 0 && (
            <>
              <Stack.Item>
                <Box color="label" textAlign="center" mt={0.5}>or</Box>
              </Stack.Item>
              {config.oauth_providers.map((provider) => (
                <Stack.Item key={provider}>
                  <Button
                    fluid
                    onClick={() => {
                      window.location.href = `/api/auth/oauth/${provider}/authorize`;
                    }}
                  >
                    Login with {provider.charAt(0).toUpperCase() + provider.slice(1)}
                  </Button>
                </Stack.Item>
              ))}
            </>
          )}
        </Stack>
      </Section>
    </Box>
  );
}
