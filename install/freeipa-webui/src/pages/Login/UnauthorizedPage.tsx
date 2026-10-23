import React from "react";
// PatternFly
import {
  ActionGroup,
  Alert,
  Button,
  Content,
  Form,
  Title,
} from "@patternfly/react-core";
// Navigation
import { Link, useNavigate } from "react-router";
// Redux
import { useAppSelector } from "src/store/hooks";
// Session endpoints
import { kerberosLogin } from "src/services/session/login";
// Components
import LoginPagesLayout from "src/components/LoginPages/LoginPagesLayout";
import RichText from "src/components/LoginPages/RichText";
import {
  completionFailureMessage,
  LoginPagesMessage,
  refusalMessage,
  useCompleteLogin,
  useStartupSessionRefusal,
} from "src/components/LoginPages/loginFlow";
// i18n
import { useTranslation } from "src/i18n";

/**
 * "Unable to verify your Kerberos credentials" (legacy
 * install/html/unauthorized.html, the Apache ErrorDocument 401 of /ipa).
 *
 * Apache shows its 401 page when a browser opens a Kerberos protected URL
 * without usable ticket. The static public/unauthorized.html of this UI is
 * that ErrorDocument: it forwards here, because the page must keep the 401
 * status (and the Negotiate challenge) for the browser to try Kerberos
 * first. From here the user can set up the browser, log in with a password
 * or try Kerberos again (for example after `kinit`).
 */
const UnauthorizedPage = () => {
  const { t } = useTranslation("login-pages");
  const navigate = useNavigate();
  const completeLogin = useCompleteLogin();
  const loggedIn = useAppSelector((state) => state.global.loggedInUser !== "");

  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<LoginPagesMessage | null>(null);

  // The ticket was accepted at start-up, but the server refused the session
  useStartupSessionRefusal((refusal) => {
    setError((current) => current ?? refusalMessage(refusal));
  });

  const onRetry = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    const result = await kerberosLogin();
    if (result.ok) {
      const completion = await completeLogin();
      if (completion.ok) {
        navigate("/", { replace: true });
        return;
      }
      setError(completionFailureMessage(completion));
    } else {
      setError({
        key:
          result.status === 0
            ? "login.errors.network"
            : "login.errors.kerberos",
      });
    }
    setBusy(false);
  };

  const browserSetupLink = (content: string) => (
    <Link to="/browser-config" data-cy="unauthorized-link-browser-config">
      {content}
    </Link>
  );

  const aside = (
    <>
      <Title headingLevel="h2" size="md">
        {t("unauthorized.browserHeading")}
      </Title>
      <Content component="p">
        <RichText
          text={t("unauthorized.firstTime")}
          renderers={{ link: browserSetupLink }}
        />
      </Content>
    </>
  );

  return (
    <LoginPagesLayout
      title={t("unauthorized.title")}
      subtitle={loggedIn ? t("unauthorized.loggedIn") : undefined}
      aside={aside}
    >
      <Form onSubmit={onRetry} data-cy="unauthorized-form">
        {error && (
          <Alert
            isInline
            isLiveRegion
            variant="danger"
            title={t(error.key)}
            data-cy="unauthorized-alert-error"
          >
            {error.detail && (
              <span data-cy="unauthorized-alert-detail">{error.detail}</span>
            )}
          </Alert>
        )}
        <Content component="p" data-cy="unauthorized-text">
          <RichText text={t("unauthorized.body")} />
        </Content>
        <ActionGroup>
          {loggedIn ? (
            <Button
              variant="primary"
              data-cy="unauthorized-button-continue"
              onClick={() => navigate("/", { replace: true })}
            >
              {t("unauthorized.continue")}
            </Button>
          ) : (
            <>
              <Button
                variant="primary"
                data-cy="unauthorized-button-login"
                isDisabled={busy}
                onClick={() => navigate("/login")}
              >
                {t("unauthorized.passwordLogin")}
              </Button>
              <Button
                type="submit"
                variant="secondary"
                data-cy="unauthorized-button-retry"
                isDisabled={busy}
                isLoading={busy}
              >
                {t("unauthorized.retry")}
              </Button>
            </>
          )}
        </ActionGroup>
      </Form>
    </LoginPagesLayout>
  );
};

export default UnauthorizedPage;
