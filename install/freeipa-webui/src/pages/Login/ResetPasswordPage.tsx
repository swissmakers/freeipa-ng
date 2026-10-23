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
import { useLocation, useNavigate, useParams } from "react-router";
// Endpoints
import { changePassword } from "src/services/rpcLoginPages";
import { passwordLogin } from "src/services/session/login";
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
  readResetPasswordState,
  useCompleteLogin,
} from "src/components/LoginPages/loginFlow";
// i18n
import { KeyOf, useTranslation } from "src/i18n";

interface ResultMessage {
  key: KeyOf<"login-pages">;
  /** Server text (password policy violation). */
  detail?: string;
}

/**
 * Password change of a logged-out user (legacy LoginScreen.js "reset" and
 * "reset_and_login" views, /ipa/ui/reset_password.html):
 *
 * - opened by the login page after "password expired" (router state
 *   `expired`): the user name is fixed and "Reset password and log in"
 *   changes the password and logs in with the new one. With a one-time
 *   password only the reset is offered: the code cannot be used twice.
 * - opened directly (/reset-password or /reset-password/:uid): change the
 *   password, then log in on the login page.
 *
 * Password policy violations show the server's text from the
 * X-IPA-Pwchange-Policy-Error header.
 */
const ResetPasswordPage = () => {
  const { t } = useTranslation("login-pages");
  const navigate = useNavigate();
  const location = useLocation();
  const params = useParams();
  const completeLogin = useCompleteLogin();

  const [initial] = React.useState(() =>
    readResetPasswordState(location.state)
  );
  const expired = initial.expired === true;
  const initialUid = initial.username ?? params.uid ?? "";
  const uidReadOnly = expired && initialUid !== "";

  const [uid, setUid] = React.useState(initialUid);
  const [currentPassword, setCurrentPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [verifyPassword, setVerifyPassword] = React.useState("");
  const [otp, setOtp] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<ResultMessage | null>(null);
  const [invalidCurrent, setInvalidCurrent] = React.useState(false);
  const { capsLock, keyHandlers } = useCapsLock();

  const uidRef = React.useRef<HTMLInputElement>(null);
  const currentRef = React.useRef<HTMLInputElement>(null);
  const newRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    (uid === "" ? uidRef : currentRef).current?.focus();
  }, []);

  const user = uid.trim();
  const mismatch = verifyPassword !== "" && verifyPassword !== newPassword;
  const complete =
    user !== "" &&
    currentPassword !== "" &&
    newPassword !== "" &&
    verifyPassword !== "" &&
    !mismatch;
  // A one-time password cannot be used twice: no automatic login with OTP
  const offerLogin = expired && otp === "";

  const toLoginPage = (notice: LoginPagesState["notice"]) => {
    const state: LoginPagesState = { username: user, notice };
    navigate("/login", { state });
  };

  const onReset = async (andLogin: boolean) => {
    if (!complete || busy) return;
    setBusy(true);
    setResult(null);
    setInvalidCurrent(false);
    const outcome = await changePassword({
      user,
      oldPassword: currentPassword,
      newPassword,
      otp: otp || undefined,
    });

    switch (outcome.result) {
      case "ok": {
        if (andLogin) {
          const login = await passwordLogin(user, newPassword);
          if (login.ok && (await completeLogin()).ok) {
            // Logged in: /reset-password does not exist in the application,
            // "/" leads to the landing page of the identity
            navigate("/", { replace: true });
            return;
          }
          // Not logged in (or the session was refused): the login page
          // reports why
        }
        toLoginPage(otp ? "passwordChangedOtp" : "passwordChanged");
        return;
      }
      case "invalid-password":
        setResult({ key: "reset.errors.invalidPassword" });
        setInvalidCurrent(true);
        setCurrentPassword("");
        setOtp("");
        currentRef.current?.focus();
        break;
      case "policy-error":
        setResult({
          key: "reset.errors.policy",
          detail: outcome.policyError,
        });
        setNewPassword("");
        setVerifyPassword("");
        setOtp("");
        newRef.current?.focus();
        break;
      default:
        setResult({
          key:
            outcome.status === 0
              ? "reset.errors.network"
              : "reset.errors.failed",
        });
    }
    setBusy(false);
  };

  const onSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    void onReset(offerLogin);
  };

  const onCancel = () => {
    const state: LoginPagesState = { username: user || undefined };
    navigate("/login", { state });
  };

  const aside = (
    <p>
      <RichText text={t("reset.otpInfo")} />
    </p>
  );

  return (
    <LoginPagesLayout
      title={t("reset.title")}
      subtitle={expired ? t("reset.subtitleExpired") : t("reset.subtitle")}
      aside={aside}
    >
      <Form
        onSubmit={onSubmit}
        noValidate
        data-cy="reset-password-form"
        {...keyHandlers}
      >
        {expired && (
          <Alert
            isInline
            variant="warning"
            title={t("reset.expired")}
            data-cy="reset-password-alert-expired"
          />
        )}
        {result && (
          <Alert
            isInline
            isLiveRegion
            variant="danger"
            title={t(result.key)}
            data-cy="reset-password-alert-error"
          >
            {result.detail && (
              <span data-cy="reset-password-policy-error">{result.detail}</span>
            )}
          </Alert>
        )}
        <FormGroup
          label={t("fields.username")}
          fieldId="reset-password-username"
          isRequired
        >
          <TextInput
            ref={uidRef}
            id="reset-password-username"
            name="username"
            data-cy="reset-password-textbox-username"
            type="text"
            autoComplete="username"
            value={uid}
            onChange={(_event, value) => setUid(value)}
            readOnlyVariant={uidReadOnly ? "plain" : undefined}
            isRequired
          />
        </FormGroup>
        <FormGroup
          label={t("fields.currentPassword")}
          fieldId="reset-password-current-password"
          isRequired
        >
          <PasswordField
            ref={currentRef}
            id="reset-password-current-password"
            name="current_password"
            dataCy="reset-password-textbox-current-password"
            autoComplete="current-password"
            value={currentPassword}
            onChange={(value) => {
              setCurrentPassword(value);
              setInvalidCurrent(false);
            }}
            validated={invalidCurrent ? "error" : "default"}
            isRequired
          />
        </FormGroup>
        <FormGroup label={t("fields.otp")} fieldId="reset-password-otp">
          <PasswordField
            id="reset-password-otp"
            name="otp"
            dataCy="reset-password-textbox-otp"
            autoComplete="one-time-code"
            placeholder={t("fields.otpLong")}
            value={otp}
            onChange={setOtp}
            describedBy={expired ? "reset-password-otp-helper" : undefined}
          />
          {expired && (
            <FormHelperText>
              <HelperText id="reset-password-otp-helper">
                <HelperTextItem>{t("reset.otpNoLogin")}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          )}
        </FormGroup>
        <FormGroup
          label={t("fields.newPassword")}
          fieldId="reset-password-new-password"
          isRequired
        >
          <PasswordField
            ref={newRef}
            id="reset-password-new-password"
            name="new_password"
            dataCy="reset-password-textbox-new-password"
            autoComplete="new-password"
            value={newPassword}
            onChange={setNewPassword}
            isRequired
          />
        </FormGroup>
        <FormGroup
          label={t("fields.verifyPassword")}
          fieldId="reset-password-verify-password"
          isRequired
        >
          <PasswordField
            id="reset-password-verify-password"
            name="verify_password"
            dataCy="reset-password-textbox-verify-password"
            autoComplete="new-password"
            value={verifyPassword}
            onChange={setVerifyPassword}
            validated={mismatch ? "error" : "default"}
            describedBy="reset-password-verify-helper"
            isRequired
          />
          <FormHelperText>
            <HelperText id="reset-password-verify-helper" isLiveRegion>
              {mismatch && (
                <HelperTextItem
                  variant="error"
                  data-cy="reset-password-verify-mismatch"
                >
                  {t("fields.passwordsMustMatch")}
                </HelperTextItem>
              )}
            </HelperText>
            <CapsLockWarning
              show={capsLock}
              dataCy="reset-password-caps-lock-warning"
            />
          </FormHelperText>
        </FormGroup>
        <ActionGroup>
          {offerLogin && (
            <Button
              type="submit"
              variant="primary"
              data-cy="reset-password-button-reset-and-login"
              isDisabled={!complete || busy}
              isLoading={busy}
            >
              {t("reset.resetAndLogin")}
            </Button>
          )}
          <Button
            type={offerLogin ? "button" : "submit"}
            variant={offerLogin ? "secondary" : "primary"}
            data-cy="reset-password-button-reset"
            isDisabled={!complete || busy}
            isLoading={busy && !offerLogin}
            onClick={
              offerLogin
                ? () => {
                    void onReset(false);
                  }
                : undefined
            }
          >
            {t("reset.reset")}
          </Button>
          <Button
            variant="link"
            data-cy="reset-password-button-cancel"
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

export default ResetPasswordPage;
