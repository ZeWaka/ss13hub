import { useEffect, useState } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import { Box, Button, NoticeBox, Section, Stack } from "tgui-core/components";
import { apiFetch, setToken } from "../api/client";

export function OAuthCallbackPage({ code, linked, error }: {
  code?: string;
  linked?: string;
  error?: string;
}) {
  const navigate = useNavigate();
  const [exchangeError, setExchangeError] = useState<string | null>(null);

  useEffect(() => {
    if (code) {
      apiFetch<{ token: string }>("/api/auth/oauth/exchange", {
        method: "POST",
        body: JSON.stringify({ code }),
      })
        .then((resp) => {
          setToken(resp.token);
          navigate({ to: "/account" });
        })
        .catch((err) => {
          setExchangeError(err instanceof Error ? err.message : String(err));
        });
    } else if (linked) {
      navigate({ to: "/account" });
    }
  }, [code, linked, navigate]);

  const displayError = error || exchangeError;

  if (displayError) {
    return (
      <Box className="AuthBox">
        <Section title="OAuth Error">
          <Stack vertical>
            <Stack.Item>
              <NoticeBox danger>{displayError}</NoticeBox>
            </Stack.Item>
            <Stack.Item>
              <Link to="/login" style={{ textDecoration: "none", display: "block" }}>
                <Button fluid>Back to Login</Button>
              </Link>
            </Stack.Item>
          </Stack>
        </Section>
      </Box>
    );
  }

  return (
    <Box className="AuthBox">
      <Section title="Completing login...">
        <Box color="label">Please wait...</Box>
      </Section>
    </Box>
  );
}
