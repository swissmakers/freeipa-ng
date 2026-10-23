import React from "react";
// PatternFly
import {
  ActionGroup,
  Alert,
  AlertActionLink,
  Button,
  Content,
  Form,
  FormGroup,
  FormHelperText,
  TextInput,
} from "@patternfly/react-core";
// Navigation
import { useLocation, useNavigate } from "react-router";
// Endpoints
import { migratePassword, MigrationResult } from "src/services/rpcLoginPages";
// Components
import LoginPagesLayout from "src/components/LoginPages/LoginPagesLayout";
import PasswordField from "src/components/LoginPages/PasswordField";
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

/** Delay before the login page opens after a successful migration (legacy). */
const MIGRATION_REDIRECT_MS = 3000;

const ERROR_KEYS: Record<
  Exclude<MigrationResult, "ok">,
  KeyOf<"login-pages">
> = {
  "invalid-password": "migration.errors.invalidPassword",
  "migration-error": "migration.errors.server",
  error: "migration.errors.failed",
};

/**
 * Password migration (legacy /ipa/migration/, widgets/MigrateScreen.js):
 * users migrated from another LDAP server with `ipa migrate-ds` enter their
 * old password once; the bind lets the server create their Kerberos keys.
 */
const MigrationPage = () => {
  const { t } = useTranslation("login-pages");
  const navigate = useNavigate();
  const location = useLocation();

  const [initial] = React.useState(() => readLoginPagesState(location.state));
  const [username, setUsername] = React.useState(initial.username ?? "");
  const [password, setPassword] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<KeyOf<"login-pages"> | null>(null);
  const [migratedUser, setMigratedUser] = React.useState<string | null>(null);
  const { capsLock, keyHandlers } = useCapsLock();

  const usernameRef = React.useRef<HTMLInputElement>(null);
  const passwordRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    usernameRef.current?.focus();
  }, []);

  const toLogin = React.useCallback(
    (user: string) => {
      const state: LoginPagesState = { username: user, notice: "migrated" };
      navigate("/login", { replace: true, state });
    },
    [navigate]
  );

  // Like the legacy page: open the login page a moment after the success
  React.useEffect(() => {
    if (migratedUser === null) return;
    const timer = window.setTimeout(
      () => toLogin(migratedUser),
      MIGRATION_REDIRECT_MS
    );
    return () => window.clearTimeout(timer);
  }, [migratedUser, toLogin]);

  const user = username.trim();
  const complete = user !== "" && password !== "";

  const onSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!complete || busy || migratedUser !== null) return;
    setBusy(true);
    setError(null);
    const outcome = await migratePassword(user, password);
    setBusy(false);
    setPassword("");
    if (outcome.result === "ok") {
      setMigratedUser(user);
      return;
    }
    setError(
      outcome.status === 0
        ? "migration.errors.network"
        : ERROR_KEYS[outcome.result]
    );
    passwordRef.current?.focus();
  };

  const aside = (
    <>
      <Content component="p">{t("migration.info")}</Content>
      <Content component="p">{t("migration.instructions")}</Content>
    </>
  );

  return (
    <LoginPagesLayout
      title={t("migration.title")}
      subtitle={t("migration.subtitle")}
      aside={aside}
    >
      <Form
        onSubmit={onSubmit}
        noValidate
        data-cy="migration-form"
        {...keyHandlers}
      >
        {migratedUser !== null && (
          <Alert
            isInline
            isLiveRegion
            variant="success"
            title={t("migration.success")}
            data-cy="migration-alert-success"
            actionLinks={
              <AlertActionLink
                data-cy="migration-button-login"
                onClick={() => toLogin(migratedUser)}
              >
                {t("migration.loginNow")}
              </AlertActionLink>
            }
          >
            {t("migration.redirecting")}
          </Alert>
        )}
        {error && (
          <Alert
            isInline
            isLiveRegion
            variant="danger"
            title={t(error)}
            data-cy="migration-alert-error"
          />
        )}
        <FormGroup
          label={t("fields.username")}
          fieldId="migration-username"
          isRequired
        >
          <TextInput
            ref={usernameRef}
            id="migration-username"
            name="username"
            data-cy="migration-textbox-username"
            type="text"
            autoComplete="username"
            value={username}
            onChange={(_event, value) => setUsername(value)}
            isDisabled={migratedUser !== null}
            isRequired
          />
        </FormGroup>
        <FormGroup
          label={t("fields.password")}
          fieldId="migration-password"
          isRequired
        >
          <PasswordField
            ref={passwordRef}
            id="migration-password"
            name="password"
            dataCy="migration-textbox-password"
            autoComplete="current-password"
            value={password}
            onChange={setPassword}
            isDisabled={migratedUser !== null}
            isRequired
          />
          <FormHelperText>
            <CapsLockWarning
              show={capsLock}
              dataCy="migration-caps-lock-warning"
            />
          </FormHelperText>
        </FormGroup>
        <ActionGroup>
          <Button
            type="submit"
            variant="primary"
            data-cy="migration-button-migrate"
            isDisabled={!complete || busy || migratedUser !== null}
            isLoading={busy}
          >
            {t("migration.submit")}
          </Button>
        </ActionGroup>
      </Form>
    </LoginPagesLayout>
  );
};

export default MigrationPage;
