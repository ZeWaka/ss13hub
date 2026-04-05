import { useEffect, useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Box, NoticeBox, Section } from "tgui-core/components";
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
      <Box width="25em" style={{ margin: "2em auto" }}>
        <Section title="OAuth Error">
          <NoticeBox danger>{displayError}</NoticeBox>
        </Section>
      </Box>
    );
  }

  return (
    <Box width="25em" style={{ margin: "2em auto" }}>
      <Section title="Completing login...">
        <Box color="label">Please wait...</Box>
      </Section>
    </Box>
  );
}
