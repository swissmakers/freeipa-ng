import React from "react";
// PatternFly
import {
  ActionGroup,
  Alert,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  TextInput,
} from "@patternfly/react-core";
// Navigation
import { useLocation, useNavigate } from "react-router";
// Redux
import { useAppSelector } from "src/store/hooks";
// Endpoints
import { syncOtpToken } from "src/services/rpcLoginPages";
// Components
import LoginPagesLayout from "src/components/LoginPages/LoginPagesLayout";
import PasswordField from "src/components/LoginPages/PasswordField";
import RichText from "src/components/LoginPages/RichText";
import {
  CapsLockWarning,
  useCapsLock,
} from "src/components/LoginPages/CapsLock";
import {
  LoginPagesState,
  readLoginPagesState,
} from "src/components/LoginPages/loginFlow";
// i18n
import { KeyOf, useTranslation } from "src/i18n";

interface ResultMessage {
  variant: "success" | "danger";
  key: KeyOf<"login-pages">;
}

/**
 * Resynchronize an OTP token whose clock or counter drifted (legacy
 * widgets/SyncOTPScreen.js, /ipa/ui/sync_otp.html): POST
 * /ipa/session/sync_token with the user's password, two consecutive codes
 * and optionally the token ID (without it the server tries every token of
 * the user). Available logged in and logged out.
 */
const SyncOtpPage = () => {
  const { t } = useTranslation("login-pages");
  const navigate = useNavigate();
  const location = useLocation();
  const loggedIn = useAppSelector((state) => state.global.loggedInUser !== "");

  const [initial] = React.useState(() => readLoginPagesState(location.state));
  const [uid, setUid] = React.useState(initial.username ?? "");
  const [password, setPassword] = React.useState("");
  const [firstCode, setFirstCode] = React.useState("");
  const [secondCode, setSecondCode] = React.useState("");
  const [tokenId, setTokenId] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<ResultMessage | null>(null);
  const { capsLock, keyHandlers } = useCapsLock();

  const uidRef = React.useRef<HTMLInputElement>(null);
  const passwordRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    (uid === "" ? uidRef : passwordRef).current?.focus();
  }, []);

  const user = uid.trim();
  const complete =
    user !== "" && password !== "" && firstCode !== "" && secondCode !== "";

  const onSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!complete || busy) return;
    setBusy(true);
    setResult(null);
    const outcome = await syncOtpToken({
      user,
      password,
      firstCode,
      secondCode,
      token: tokenId,
    });
    setBusy(false);
    // The codes are used up either way (legacy refresh() cleared the form)
    setPassword("");
    setFirstCode("");
    setSecondCode("");

    if (outcome.result === "ok") {
      if (!loggedIn) {
        const state: LoginPagesState = { username: user, notice: "otpSynced" };
        navigate("/login", { replace: true, state });
        return;
      }
      setResult({ variant: "success", key: "syncOtp.success" });
      return;
    }
    setResult({
      variant: "danger",
      key:
        outcome.result === "invalid-credentials"
          ? "syncOtp.errors.invalidCredentials"
          : outcome.status === 0
            ? "syncOtp.errors.network"
            : "syncOtp.errors.failed",
    });
    passwordRef.current?.focus();
  };

  const onCancel = () => {
    // Logged in, /login leads to the landing page
    const state: LoginPagesState = { username: user || undefined };
    navigate("/login", { state });
  };

  const aside = (
    <p>
      <RichText text={t("syncOtp.otpInfo")} />
    </p>
  );

  return (
    <LoginPagesLayout title={t("syncOtp.title")} aside={aside}>
      <Form
        onSubmit={onSubmit}
        noValidate
        data-cy="sync-otp-form"
        {...keyHandlers}
      >
        {result && (
          <Alert
            isInline
            isLiveRegion
            variant={result.variant}
            title={t(result.key)}
            data-cy={
              result.variant === "success"
                ? "sync-otp-alert-success"
                : "sync-otp-alert-error"
            }
          />
        )}
        <FormGroup
          label={t("fields.username")}
          fieldId="sync-otp-username"
          isRequired
        >
          <TextInput
            ref={uidRef}
            id="sync-otp-username"
            name="user"
            data-cy="sync-otp-textbox-username"
            type="text"
            autoComplete="username"
            value={uid}
            onChange={(_event, value) => setUid(value)}
            isRequired
          />
        </FormGroup>
        <FormGroup
          label={t("fields.password")}
          fieldId="sync-otp-password"
          isRequired
        >
          <PasswordField
            ref={passwordRef}
            id="sync-otp-password"
            name="password"
            dataCy="sync-otp-textbox-password"
            autoComplete="current-password"
            value={password}
            onChange={setPassword}
            isRequired
          />
          <FormHelperText>
            <CapsLockWarning
              show={capsLock}
              dataCy="sync-otp-caps-lock-warning"
            />
          </FormHelperText>
        </FormGroup>
        <FormGroup
          label={t("fields.firstOtp")}
          fieldId="sync-otp-first-code"
          isRequired
        >
          <PasswordField
            id="sync-otp-first-code"
            name="first_code"
            dataCy="sync-otp-textbox-first-otp"
            autoComplete="one-time-code"
            value={firstCode}
            onChange={setFirstCode}
            isRequired
          />
        </FormGroup>
        <FormGroup
          label={t("fields.secondOtp")}
          fieldId="sync-otp-second-code"
          isRequired
        >
          <PasswordField
            id="sync-otp-second-code"
            name="second_code"
            dataCy="sync-otp-textbox-second-otp"
            autoComplete="one-time-code"
            value={secondCode}
            onChange={setSecondCode}
            isRequired
          />
        </FormGroup>
        <FormGroup label={t("fields.tokenId")} fieldId="sync-otp-token-id">
          <TextInput
            id="sync-otp-token-id"
            name="token"
            data-cy="sync-otp-textbox-token-id"
            type="text"
            value={tokenId}
            onChange={(_event, value) => setTokenId(value)}
            aria-describedby="sync-otp-token-id-helper"
          />
          <FormHelperText>
            <HelperText id="sync-otp-token-id-helper">
              <HelperTextItem>{t("syncOtp.tokenIdHelp")}</HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>
        <ActionGroup>
          <Button
            type="submit"
            variant="primary"
            data-cy="sync-otp-button-sync"
            isDisabled={!complete || busy}
            isLoading={busy}
          >
            {t("syncOtp.submit")}
          </Button>
          <Button
            variant="link"
            data-cy="sync-otp-button-cancel"
            onClick={onCancel}
            isDisabled={busy}
          >
            {t("common:actions.cancel")}
          </Button>
        </ActionGroup>
      </Form>
    </LoginPagesLayout>
  );
};

export default SyncOtpPage;
