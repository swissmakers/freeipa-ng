import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Form,
  FormGroup,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// React router
import { useNavigate } from "react-router";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { reauthFinished } from "src/store/Global/session-slice";
import { logoutUser } from "src/store/Global/global-slice";
// Session
import {
  completeInteractiveReauth,
  isInteractiveReauthPending,
} from "src/services/session/sessionState";
import {
  kerberosLogin,
  LoginRejectionReason,
  setKerberosAutoLoginDisabled,
} from "src/services/session/login";
import { passwordLoginWithReason } from "src/services/rpcLoginPages";
import type { ResetPasswordState } from "src/components/LoginPages/loginFlow";
// i18n
import { KeyOf, useTranslation } from "src/i18n";

const REASON_KEYS: Record<string, KeyOf<"app">> = {
  "invalid-password": "session.invalidCredentials",
  "password-expired": "session.passwordExpired",
  "user-locked": "session.userLocked",
  "krbprincipal-expired": "session.principalExpired",
  denied: "session.denied",
};

const reasonKey = (reason?: LoginRejectionReason): KeyOf<"app"> =>
  (reason && REASON_KEYS[reason]) || "session.failed";

/**
 * Login dialog shown when the session expired while the user was working
 * (legacy auth dialog of rpc.js). Requests that hit HTTP 401 wait in the
 * baseQuery and are repeated after a successful login; cancelling logs out.
 */
const ReauthDialog = () => {
  const { t } = useTranslation("app");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const loggedInUser = useAppSelector((state) => state.global.loggedInUser);
  const identity = useAppSelector((state) => state.global.identity);

  // Mounted when the dialog opens: start with the current user name
  const [username, setUsername] = React.useState(() =>
    identity?.kind === "user" || identity?.kind === "aduser" ? loggedInUser : ""
  );
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState<string>("");
  const [busy, setBusy] = React.useState(false);
  // The password of this user expired: offer the reset page
  const [expiredUser, setExpiredUser] = React.useState("");

  const finish = (ok: boolean) => {
    setPassword("");
    setError("");
    dispatch(reauthFinished());
    completeInteractiveReauth(ok);
  };

  const onLogin = async (event?: React.FormEvent) => {
    event?.preventDefault();
    setBusy(true);
    // Also recognizes the expired password of an OTP user (the server
    // reports it as invalid password, see rpcLoginPages.ts)
    const result = await passwordLoginWithReason(username, password);
    setBusy(false);
    if (result.ok) {
      setKerberosAutoLoginDisabled(false);
      finish(true);
    } else {
      setError(t(reasonKey(result.reason)));
      setExpiredUser(result.reason === "password-expired" ? username : "");
    }
  };

  const onKerberos = async () => {
    setBusy(true);
    const result = await kerberosLogin();
    setBusy(false);
    if (result.ok) {
      setKerberosAutoLoginDisabled(false);
      finish(true);
    } else {
      setError(t("session.kerberosFailed"));
    }
  };

  const onCancel = () => {
    finish(false);
    dispatch(logoutUser());
  };

  /** Log out and set a new password on the reset page (legacy LoginScreen). */
  const onResetPassword = () => {
    const user = expiredUser;
    finish(false);
    dispatch(logoutUser());
    const state: ResetPasswordState = { username: user, expired: true };
    navigate(`/reset-password/${encodeURIComponent(user)}`, {
      replace: true,
      state,
    });
  };

  return (
    <Modal
      variant="small"
      isOpen
      onClose={onCancel}
      aria-labelledby="reauth-modal-title"
      aria-describedby="reauth-modal-body"
      data-cy="reauth-modal"
    >
      <ModalHeader
        title={t("session.expiredTitle")}
        labelId="reauth-modal-title"
      />
      <ModalBody id="reauth-modal-body">
        <p className="pf-v6-u-mb-md">{t("session.expiredBody")}</p>
        {error && (
          <Alert
            variant="danger"
            isInline
            isPlain
            title={error}
            className="pf-v6-u-mb-md"
            data-cy="reauth-modal-error"
          />
        )}
        <Form id="reauth-form" onSubmit={onLogin}>
          <FormGroup
            label={t("common:labels.username")}
            fieldId="reauth-username"
            isRequired
          >
            <TextInput
              id="reauth-username"
              data-cy="reauth-modal-textbox-username"
              value={username}
              onChange={(_event, value) => setUsername(value)}
              autoComplete="username"
              isRequired
            />
          </FormGroup>
          <FormGroup
            label={t("common:labels.password")}
            fieldId="reauth-password"
            isRequired
          >
            <TextInput
              id="reauth-password"
              data-cy="reauth-modal-textbox-password"
              type="password"
              value={password}
              onChange={(_event, value) => setPassword(value)}
              autoComplete="current-password"
              isRequired
            />
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="reauth-modal-button-login"
          variant="primary"
          type="submit"
          form="reauth-form"
          isDisabled={busy || username === "" || password === ""}
          isLoading={busy}
        >
          {t("session.login")}
        </Button>
        {expiredUser !== "" && (
          <Button
            data-cy="reauth-modal-button-reset-password"
            variant="secondary"
            onClick={onResetPassword}
            isDisabled={busy}
          >
            {t("session.resetPassword")}
          </Button>
        )}
        <Button
          data-cy="reauth-modal-button-kerberos"
          variant="secondary"
          onClick={onKerberos}
          isDisabled={busy}
        >
          {t("session.loginWithKerberos")}
        </Button>
        <Button
          data-cy="reauth-modal-button-logout"
          variant="link"
          onClick={onCancel}
          isDisabled={busy}
        >
          {t("session.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

const ReauthModal = () => {
  const reauthRequired = useAppSelector(
    (state) => state.session.reauthRequired
  );
  // Only while requests are waiting for the login
  const open = reauthRequired && isInteractiveReauthPending();
  return open ? <ReauthDialog /> : null;
};

export default ReauthModal;
