import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { createPortal } from "react-dom";
import { Section, Stack, Box, Button, Input, LabeledList, Dimmer, Modal, NoticeBox } from "tgui-core/components";
import { QRCodeSVG } from "qrcode.react";
import { getProfile, changeEmail, changePassword, enable2FA, confirm2FA, disable2FA, unlinkProvider, getLinkAuthorizeUrl } from "../api/account";
import { formatError } from "../api/client";
import { getPublicConfig, providerDisplayName } from "../api/config";
import { ProviderIcon } from "../components/ProviderIcon";

export function AccountPage() {
  const { data: profile, isLoading, refetch } = useQuery({
    queryKey: ["account", "profile"],
    queryFn: getProfile,
  });

  const { data: config } = useQuery({
    queryKey: ["publicConfig"],
    queryFn: getPublicConfig,
    staleTime: Infinity,
  });

  if (isLoading) return <Box color="label">Loading...</Box>;
  if (!profile) return <Box color="bad">Failed to load profile</Box>;

  return (
    <Stack vertical>
      <Stack.Item>
        <Section title="Profile">
          <LabeledList>
            <LabeledList.Item label="Username">{profile.user.username}</LabeledList.Item>
            <LabeledList.Item label="Email">
              {profile.user.email}
              {!profile.user.email_confirmed && (
                <Box as="span" color="average" ml={1}>(unconfirmed)</Box>
              )}
            </LabeledList.Item>
            <LabeledList.Item label="2FA">
              <Box as="span" color={profile.user.two_factor_enabled ? "good" : "label"}>
                {profile.user.two_factor_enabled ? "Enabled" : "Disabled"}
              </Box>
            </LabeledList.Item>
            <LabeledList.Item label="Created">
              {new Date(profile.user.created_at).toLocaleDateString()}
            </LabeledList.Item>
          </LabeledList>
        </Section>
      </Stack.Item>

      <Stack.Item>
        <LinkedAccountsSection
          accounts={profile.external_accounts}
          providers={config?.oauth_providers ?? []}
          onRefresh={() => refetch()}
        />
      </Stack.Item>

      <Stack.Item>
        <ChangeEmailForm onSuccess={() => refetch()} />
      </Stack.Item>
      <Stack.Item>
        <ChangePasswordForm />
      </Stack.Item>
      <Stack.Item>
        <TwoFactorSection enabled={profile.user.two_factor_enabled} onSuccess={() => refetch()} />
      </Stack.Item>
    </Stack>
  );
}

function LinkedAccountsSection({ accounts, providers, onRefresh }: {
  accounts: { provider: string; provider_user_id: string; provider_username?: string }[];
  providers: string[];
  onRefresh: () => void;
}) {
  const linkedProviders = new Set(accounts.map((a) => a.provider));
  const unlinkableProviders = providers.filter((p) => !linkedProviders.has(p));

  return (
    <Section title="Linked Accounts">
      <Stack vertical>
        {accounts.map((acc) => (
          <Stack.Item key={acc.provider}>
            <Stack align="center">
              <Stack.Item grow>
                <Box bold color="label">
                  <ProviderIcon provider={acc.provider} /> {providerDisplayName(acc.provider)}
                </Box>
                {acc.provider_username && (
                  <Box color="label">{acc.provider_username}</Box>
                )}
              </Stack.Item>
              <Stack.Item>
                <Button
                  color="bad"
                  onClick={async () => {
                    await unlinkProvider(acc.provider);
                    onRefresh();
                  }}
                >
                  Unlink
                </Button>
              </Stack.Item>
            </Stack>
          </Stack.Item>
        ))}
        {unlinkableProviders.map((provider) => (
          <Stack.Item key={provider}>
            <Button
              onClick={async () => {
                const url = await getLinkAuthorizeUrl(provider);
                window.location.href = url;
              }}
            >
              <ProviderIcon provider={provider} /> Link {providerDisplayName(provider)}
            </Button>
          </Stack.Item>
        ))}
        {accounts.length === 0 && unlinkableProviders.length === 0 && (
          <Stack.Item>
            <Box color="label">No linked accounts</Box>
          </Stack.Item>
        )}
      </Stack>
    </Section>
  );
}

function ChangeEmailForm({ onSuccess }: { onSuccess: () => void }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async () => {
    setError("");
    setLoading(true);
    try {
      await changeEmail(value);
      setSuccess(true);
      setValue("");
      onSuccess();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Section title="Change Email">
      <Stack>
        <Stack.Item grow>
          <Input
            fluid
            placeholder="New email"
            value={value}
            onChange={(val) => setValue(val)}
            onEnter={handleSubmit}
          />
        </Stack.Item>
        <Stack.Item>
          <Button disabled={loading || !value} onClick={handleSubmit}>
            Change
          </Button>
        </Stack.Item>
      </Stack>
      {error && <NoticeBox danger mt={0.5}>{error}</NoticeBox>}
      {success && <Box color="good" mt={0.5}>Confirmation email sent</Box>}
    </Section>
  );
}

function ChangePasswordForm() {
  const [current, setCurrent] = useState("");
  const [newPw, setNewPw] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async () => {
    setError("");
    setLoading(true);
    try {
      await changePassword(current, newPw);
      setSuccess(true);
      setCurrent("");
      setNewPw("");
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Section title="Change Password">
      <Stack vertical>
        <Stack.Item>
          <input
            type="password"
            className="PasswordInput"
            placeholder="Current password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Stack.Item>
        <Stack.Item>
          <input
            type="password"
            className="PasswordInput"
            placeholder="New password"
            value={newPw}
            onChange={(e) => setNewPw(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleSubmit()}
          />
        </Stack.Item>
        <Stack.Item>
          <Button disabled={loading || !current || !newPw} onClick={handleSubmit}>
            Change Password
          </Button>
        </Stack.Item>
      </Stack>
      {error && <NoticeBox danger mt={0.5}>{error}</NoticeBox>}
      {success && <Box color="good" mt={0.5}>Password changed. You may need to log in again.</Box>}
    </Section>
  );
}

function TwoFactorSection({ enabled, onSuccess }: { enabled: boolean; onSuccess: () => void }) {
  const [showModal, setShowModal] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);
  const [otpauthUri, setOtpauthUri] = useState<string | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleEnable = async () => {
    setError("");
    setLoading(true);
    try {
      const resp = await enable2FA();
      setSecret(resp.secret);
      setOtpauthUri(resp.otpauth_uri);
      setShowModal(true);
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async () => {
    setError("");
    setLoading(true);
    try {
      const resp = await confirm2FA(code);
      setSecret(null);
      setOtpauthUri(null);
      setCode("");
      setRecoveryCodes(resp.recovery_codes);
      onSuccess();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleCancel = () => {
    setShowModal(false);
    setSecret(null);
    setOtpauthUri(null);
    setRecoveryCodes(null);
    setCode("");
    setError("");
  };

  const handleDownloadCodes = () => {
    if (!recoveryCodes) return;
    const text = recoveryCodes.join("\n");
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ss13hub-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDisable = async () => {
    setError("");
    setLoading(true);
    try {
      await disable2FA(code);
      setCode("");
      onSuccess();
    } catch (err: unknown) {
      setError(formatError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Section title="Two-Factor Authentication">
      {!enabled && (
        <>
          <Button disabled={loading} onClick={handleEnable}>
            Enable 2FA
          </Button>
          {error && !showModal && <NoticeBox danger mt={0.5}>{error}</NoticeBox>}
        </>
      )}
      {enabled && (
        <>
          <Stack>
            <Stack.Item grow>
              <Input
                fluid
                placeholder="Enter code to disable"
                value={code}
                onChange={(val) => setCode(val)}
                maxLength={6}
                onEnter={handleDisable}
              />
            </Stack.Item>
            <Stack.Item>
              <Button color="bad" disabled={loading || code.length < 6} onClick={handleDisable}>
                Disable 2FA
              </Button>
            </Stack.Item>
          </Stack>
          {error && <NoticeBox danger mt={0.5}>{error}</NoticeBox>}
        </>
      )}
      {showModal && (secret || recoveryCodes) && createPortal(
        <Dimmer>
          <Modal>
            {recoveryCodes ? (
              <Section title="Recovery Codes" buttons={
                <Button color="transparent" compact onClick={handleCancel}>Close</Button>
              }>
                <Stack vertical>
                  <Stack.Item>
                    <NoticeBox info>
                      Save these recovery codes in a secure location. Each code can only be used once.
                      You will not be able to see them again.
                    </NoticeBox>
                  </Stack.Item>
                  <Stack.Item>
                    <Box
                      backgroundColor="rgba(0,0,0,0.5)"
                      p={1}
                      style={{ fontFamily: "var(--font-family-mono)", lineHeight: "1.8" }}
                    >
                      {recoveryCodes.map((code) => (
                        <Box key={code}>{code}</Box>
                      ))}
                    </Box>
                  </Stack.Item>
                  <Stack.Item>
                    <Stack>
                      <Stack.Item>
                        <Button onClick={handleDownloadCodes}>
                          Download Codes
                        </Button>
                      </Stack.Item>
                      <Stack.Item>
                        <Button onClick={handleCancel}>
                          Done
                        </Button>
                      </Stack.Item>
                    </Stack>
                  </Stack.Item>
                </Stack>
              </Section>
            ) : (
              <Section title="Set Up 2FA" buttons={
                <Button color="transparent" compact onClick={handleCancel}>Close</Button>
              }>
                <Stack vertical>
                  <Stack.Item>
                    <Box color="label">Scan this QR code with your authenticator app:</Box>
                  </Stack.Item>
                  {otpauthUri && (
                    <Stack.Item>
                      <Box
                        backgroundColor="white"
                        p={0.5}
                        style={{ display: "inline-block", borderRadius: "var(--border-radius-tiny)" }}
                      >
                        <QRCodeSVG value={otpauthUri} size={180} />
                      </Box>
                    </Stack.Item>
                  )}
                  <Stack.Item>
                    <Box color="label">Or enter this secret manually:</Box>
                    <Box
                      backgroundColor="rgba(0,0,0,0.5)"
                      p={0.5}
                      color="label"
                      style={{ fontFamily: "var(--font-family-mono)", wordBreak: "break-all" }}
                    >
                      {secret}
                    </Box>
                  </Stack.Item>
                  <Stack.Item>
                    <Box color="label" mt={0.5}>Enter the 6-digit code to confirm:</Box>
                  </Stack.Item>
                  <Stack.Item>
                    <Stack>
                      <Stack.Item grow>
                        <Input
                          fluid
                          placeholder="6-digit code"
                          value={code}
                          onChange={(val) => setCode(val)}
                          maxLength={6}
                          onEnter={handleConfirm}
                          autoFocus
                        />
                      </Stack.Item>
                      <Stack.Item>
                        <Button disabled={loading || code.length < 6} onClick={handleConfirm}>
                          Confirm
                        </Button>
                      </Stack.Item>
                    </Stack>
                  </Stack.Item>
                  {error && (
                    <Stack.Item>
                      <NoticeBox danger>{error}</NoticeBox>
                    </Stack.Item>
                  )}
                </Stack>
              </Section>
            )}
          </Modal>
        </Dimmer>,
        document.getElementById("root")!,
      )}
    </Section>
  );
}
