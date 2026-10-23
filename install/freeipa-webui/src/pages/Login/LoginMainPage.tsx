import React from "react";
// PatternFly
import {
  ActionGroup,
  Alert,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  List,
  ListItem,
  LoginMainFooterLinksItem,
  TextInput,
} from "@patternfly/react-core";
// Navigation
import { Link, useLocation, useNavigate } from "react-router";
// Session endpoints
import { kerberosLogin } from "src/services/session/login";
import {
  certificateLogin,
  passwordLoginWithReason,
} from "src/services/rpcLoginPages";
// Components
import LoginPagesLayout from "src/components/LoginPages/LoginPagesLayout";
import PasswordField from "src/components/LoginPages/PasswordField";
import RichText from "src/components/LoginPages/RichText";
import {
  CapsLockWarning,
  useCapsLock,
} from "src/components/LoginPages/CapsLock";
import {
  completionFailureMessage,
  LOGIN_NOTICE_KEYS,
  LoginNotice,
  LoginPagesMessage,
  LoginPagesState,
  readLoginPagesState,
  refusalMessage,
  ResetPasswordState,
  useCompleteLogin,
  useStartupSessionRefusal,
} from "src/components/LoginPages/loginFlow";
// i18n
import { KeyOf, useTranslation } from "src/i18n";

/** X-IPA-Rejection-Reason of /ipa/session/login_password → message. */
const REJECTION_KEYS: Record<string, KeyOf<"login-pages">> = {
  "invalid-password": "login.errors.invalidPassword",
  "krbprincipal-expired": "login.errors.principalExpired",
  "user-locked": "login.errors.userLocked",
  // malformed principal (user@REALM1@REALM2, NETBIOS\user)
  denied: "login.errors.denied",
};

interface LoginError extends LoginPagesMessage {
  /** Show the browser Kerberos setup hint below the message. */
  kerberosHint?: boolean;
}

interface InvalidFields {
  username?: boolean;
  password?: boolean;
}

/**
 * Login page (legacy widgets/LoginScreen.js, "login" view): password (+OTP),
 * Kerberos and certificate login, OTP sync. An expired password continues
 * on the reset page, which can log in right after the change.
 *
 * Kerberos is tried only when the user asks for it (empty user name and
 * password, then "Log in"): the silent attempt at start-up is done by the
 * baseQuery for the initial request, and after a logout or a cancelled
 * session dialog the user must not be logged in again behind their back.
 *
 * "denied" / unauthorized: a malformed principal is rejected by the login
 * endpoint; an identity the KDC accepted can still be refused by the
 * JSON-RPC endpoint (disabled account, AD user without ID override). That
 * reason is shown after a login attempt and, when the silent Kerberos login
 * at start-up was refused, as soon as the page opens.
 */
const LoginMainPage = () => {
  const { t } = useTranslation("login-pages");
  const navigate = useNavigate();
  const location = useLocation();
  const completeLogin = useCompleteLogin();

  // Router state of the page that sent the user here (read once)
  const [initial] = React.useState<LoginPagesState>(() =>
    readLoginPagesState(location.state)
  );
  const [username, setUsername] = React.useState(initial.username ?? "");
  const [password, setPassword] = React.useState("");
  const [notice, setNotice] = React.useState<LoginNotice | undefined>(
    initial.notice
  );
  const [error, setError] = React.useState<LoginError | null>(null);
  const [invalid, setInvalid] = React.useState<InvalidFields>({});
  const [busy, setBusy] = React.useState(false);
  const { capsLock, keyHandlers } = useCapsLock();

  const usernameRef = React.useRef<HTMLInputElement>(null);
  const passwordRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    // Show a notice only once: a reload must not repeat it. The requested
    // page (`from`) stays for the redirect after the login.
    if (location.state) {
      const kept: LoginPagesState | null = initial.from
        ? { from: initial.from }
        : null;
      navigate(location.pathname, { replace: true, state: kept });
    }
    (initial.username ? passwordRef : usernameRef).current?.focus();
  }, []);

  // The browser's Kerberos ticket was accepted but the session refused
  useStartupSessionRefusal((refusal) => {
    setError((current) => current ?? refusalMessage(refusal));
  });

  const startAttempt = () => {
    setNotice(undefined);
    setError(null);
    setInvalid({});
    setBusy(true);
  };

  const fail = (loginError: LoginError, fields: InvalidFields = {}) => {
    setBusy(false);
    setError(loginError);
    setInvalid(fields);
    (fields.username ? usernameRef : passwordRef).current?.focus();
  };

  const finish = async () => {
    const completion = await completeLogin();
    // Logged in: the route tree switches to the application and this page
    // unmounts
    if (!completion.ok) fail(completionFailureMessage(completion));
  };

  const loginWithKerberos = async () => {
    startAttempt();
    const result = await kerberosLogin();
    if (result.ok) {
      await finish();
    } else {
      fail({ key: "login.errors.kerberos", kerberosHint: true });
    }
  };

  const loginWithPassword = async (user: string) => {
    startAttempt();
    const result = await passwordLoginWithReason(user, password);
    if (result.ok) {
      setPassword("");
      await finish();
      return;
    }
    if (result.reason === "password-expired") {
      const state: ResetPasswordState = { username: user, expired: true };
      navigate(`/reset-password/${encodeURIComponent(user)}`, { state });
      return;
    }
    setPassword("");
    const key =
      (result.reason && REJECTION_KEYS[result.reason]) ||
      (result.status === 0 ? "login.errors.network" : "login.errors.unknown");
    fail(
      { key },
      result.reason === "invalid-password"
        ? { username: true, password: true }
        : result.reason === "denied"
          ? { username: true }
          : {}
    );
  };

  const onSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const user = username.trim();
    if (user === "") {
      if (password !== "") {
        setNotice(undefined);
        fail({ key: "login.errors.usernameRequired" }, { username: true });
        return;
      }
      await loginWithKerberos();
      return;
    }
    if (password === "") {
      setNotice(undefined);
      fail({ key: "login.errors.passwordRequired" }, { password: true });
      return;
    }
    await loginWithPassword(user);
  };

  const onCertificateLogin = async () => {
    if (busy) return;
    startAttempt();
    const result = await certificateLogin(username.trim());
    if (result.ok) {
      await finish();
    } else {
      // No (accepted) client certificate: the TLS handshake fails (status 0)
      // or the server rejects it
      fail({ key: "login.errors.certificate" });
    }
  };

  const onSyncOtp = () => {
    const state: LoginPagesState = {
      username: username.trim() || undefined,
    };
    navigate("/sync-otp", { state });
  };

  const browserSetupLink = (content: string) => (
    <Link to="/browser-config">{content}</Link>
  );

  const aside = (
    <List
      component="ul"
      className="pf-v6-u-pt-0 login-page-list"
      data-cy="login-help"
    >
      <ListItem>
        <RichText text={t("login.help.password")} />
      </ListItem>
      <ListItem>
        <RichText
          text={t("login.help.kerberos")}
          renderers={{ link: browserSetupLink }}
        />
      </ListItem>
      <ListItem>
        <RichText text={t("login.help.certificate")} />
      </ListItem>
    </List>
  );

  const formFooter = (
    <>
      <LoginMainFooterLinksItem>
        <Button
          variant="link"
          isInline
          data-cy="login-button-cert"
          isDisabled={busy}
          onClick={onCertificateLogin}
        >
          {t("login.certificateLogin")}
        </Button>
      </LoginMainFooterLinksItem>
      <LoginMainFooterLinksItem>
        <Button
          variant="link"
          isInline
          data-cy="login-button-sync-otp"
          onClick={onSyncOtp}
        >
          {t("login.syncOtp")}
        </Button>
      </LoginMainFooterLinksItem>
    </>
  );

  return (
    <LoginPagesLayout
      title={t("login.title")}
      subtitle={t("login.subtitle")}
      aside={aside}
      formFooter={formFooter}
      formFooterLabel={t("login.otherOptions")}
    >
      <Form
        onSubmit={onSubmit}
        noValidate
        data-cy="login-form"
        {...keyHandlers}
      >
        {notice && (
          <Alert
            isInline
            variant="success"
            title={t(LOGIN_NOTICE_KEYS[notice])}
            data-cy="login-alert-notice"
          />
        )}
        {error && (
          <Alert
            isInline
            isLiveRegion
            variant="danger"
            title={t(error.key)}
            data-cy="login-alert-error"
          >
            {error.kerberosHint && (
              <RichText
                text={t("login.errors.kerberosHint")}
                renderers={{ link: browserSetupLink }}
              />
            )}
            {error.detail && (
              <span data-cy="login-alert-detail">{error.detail}</span>
            )}
          </Alert>
        )}
        <FormGroup label={t("fields.username")} fieldId="pf-login-username-id">
          {/* PatternFly LoginForm ids: used by the Cypress login steps */}
          <TextInput
            ref={usernameRef}
            id="pf-login-username-id"
            name="pf-login-username-id"
            data-cy="login-textbox-username"
            type="text"
            autoComplete="username"
            value={username}
            validated={invalid.username ? "error" : "default"}
            onChange={(_event, value) => {
              setUsername(value);
              setInvalid((prev) => ({ ...prev, username: false }));
            }}
          />
        </FormGroup>
        <FormGroup label={t("fields.password")} fieldId="pf-login-password-id">
          <PasswordField
            ref={passwordRef}
            id="pf-login-password-id"
            dataCy="login-textbox-password"
            autoComplete="current-password"
            placeholder={t("fields.passwordOrOtp")}
            value={password}
            validated={invalid.password ? "error" : "default"}
            onChange={(value) => {
              setPassword(value);
              setInvalid((prev) => ({ ...prev, password: false }));
            }}
          />
          <FormHelperText>
            <CapsLockWarning show={capsLock} dataCy="login-caps-lock-warning" />
          </FormHelperText>
        </FormGroup>
        <ActionGroup>
          <Button
            type="submit"
            variant="primary"
            isBlock
            isLoading={busy}
            isDisabled={busy}
            data-cy="login-button-login"
          >
            {t("login.submit")}
          </Button>
        </ActionGroup>
      </Form>
    </LoginPagesLayout>
  );
};

export default LoginMainPage;
