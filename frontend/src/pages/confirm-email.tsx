import { useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Section, Stack, Box, Button, NoticeBox } from "tgui-core/components";
import { confirmEmail } from "../api/auth";
import { formatError } from "../api/client";

export function ConfirmEmailPage({ token }: { token: string }) {
  const [status, setStatus] = useState<"loading" | "success" | "error">("loading");
  const [error, setError] = useState("");

  useEffect(() => {
    confirmEmail(token)
      .then(() => setStatus("success"))
      .catch((err) => {
        setError(formatError(err));
        setStatus("error");
      });
  }, [token]);

  return (
    <Box width="25em" style={{ margin: "2em auto" }}>
      <Section title="Email Confirmation">
        <Stack vertical>
          {status === "loading" && (
            <Stack.Item><Box color="label">Confirming your email...</Box></Stack.Item>
          )}
          {status === "success" && (
            <>
              <Stack.Item>
                <NoticeBox success>Your email has been confirmed.</NoticeBox>
              </Stack.Item>
              <Stack.Item>
                <Link to="/login" style={{ textDecoration: "none" }}>
                  <Button fluid>Go to Login</Button>
                </Link>
              </Stack.Item>
            </>
          )}
          {status === "error" && (
            <>
              <Stack.Item>
                <NoticeBox danger>{error}</NoticeBox>
              </Stack.Item>
              <Stack.Item>
                <Link to="/servers" style={{ textDecoration: "none" }}>
                  <Button fluid>Back to Servers</Button>
                </Link>
              </Stack.Item>
            </>
          )}
        </Stack>
      </Section>
    </Box>
  );
}
