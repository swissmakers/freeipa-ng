import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Form,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Components
import SecretField from "./SecretField";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useSelfServicePasswdMutation } from "src/services/rpcSelfService";
import { describeError } from "src/services/rpcErrors";

interface PropsToChangeOwnPasswordModal {
  /** uid of the logged-in user. */
  uid: string;
  isOpen: boolean;
  onClose: () => void;
}

/**
 * Change the own password (legacy `IPA.password_selfservice` and the user
 * details "Reset password" action for the logged-in user): current
 * password, new password twice and an optional one-time password, sent with
 * `passwd`.
 */
const ChangeOwnPasswordModal = (props: PropsToChangeOwnPasswordModal) => {
  const { t } = useTranslation("self-service");
  const dispatch = useAppDispatch();
  const [passwd, { isLoading }] = useSelfServicePasswdMutation();

  const [current, setCurrent] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [verify, setVerify] = React.useState("");
  const [otp, setOtp] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();

  const mismatch = verify !== "" && verify !== password;
  const canSubmit =
    current !== "" && password !== "" && verify === password && !isLoading;

  const close = () => {
    setCurrent("");
    setPassword("");
    setVerify("");
    setOtp("");
    setError(undefined);
    props.onClose();
  };

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!canSubmit) return;
    setError(undefined);
    passwd({
      uid: props.uid,
      password,
      currentPassword: current,
      otp: otp.trim() || undefined,
    }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "self-service-password-changed",
          title: t("password.changed"),
          variant: "success",
        })
      );
      close();
    });
  };

  return (
    <Modal
      variant="small"
      position="top"
      isOpen={props.isOpen}
      onClose={close}
      data-cy="change-password-modal"
      aria-labelledby="change-password-modal-title"
    >
      <ModalHeader
        title={t("password.title")}
        labelId="change-password-modal-title"
      />
      <ModalBody>
        {error && (
          <Alert
            variant="danger"
            isInline
            title={t("password.failed")}
            className="pf-v6-u-mb-md"
            data-cy="change-password-modal-error"
          >
            {error}
          </Alert>
        )}
        <Form id="change-password-form" onSubmit={onSubmit}>
          <SecretField
            id="change-password-current"
            label={t("password.current")}
            value={current}
            onChange={setCurrent}
            dataCy="change-password-modal-textbox-current-password"
            autoComplete="current-password"
            isRequired
          />
          <SecretField
            id="change-password-new"
            label={t("password.new")}
            value={password}
            onChange={setPassword}
            dataCy="change-password-modal-textbox-new-password"
            autoComplete="new-password"
            isRequired
          />
          <SecretField
            id="change-password-verify"
            label={t("password.verify")}
            value={verify}
            onChange={setVerify}
            dataCy="change-password-modal-textbox-verify-password"
            autoComplete="new-password"
            error={mismatch ? t("password.mismatch") : undefined}
            isRequired
          />
          <SecretField
            id="change-password-otp"
            label={t("password.otp")}
            value={otp}
            onChange={setOtp}
            dataCy="change-password-modal-textbox-otp"
            autoComplete="one-time-code"
            helperText={t("password.otpHelp")}
            isOtp
          />
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form="change-password-form"
          isDisabled={!canSubmit}
          isLoading={isLoading}
          data-cy="change-password-modal-button-change"
        >
          {t("password.submit")}
        </Button>
        <Button
          variant="link"
          onClick={close}
          data-cy="change-password-modal-button-cancel"
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ChangeOwnPasswordModal;
