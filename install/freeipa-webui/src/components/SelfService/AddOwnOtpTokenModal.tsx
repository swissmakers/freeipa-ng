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
  Radio,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Components
import OtpTokenQrCodeModal from "./OtpTokenQrCodeModal";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useSelfServiceOtpTokenAddMutation } from "src/services/rpcSelfService";
import { describeError } from "src/services/rpcErrors";

/** Same props as the admin adder (components/modals/UserModals/AddOtpToken). */
interface PropsToAddOwnOtpTokenModal {
  /** Ignored: in self-service the owner is always the logged-in user. */
  uid?: string;
  isOpen: boolean;
  setIsOpen: (isOpen: boolean) => void;
  onClose: () => void;
  onRefresh?: () => void;
}

/**
 * OTP token adder of the self-service profile (legacy otptoken.js
 * `selfservice_fields`, `adder_dialog` with `self_service`): only the token
 * type and a description; the server generates the ID and the key, and the
 * owner is the logged-in user. The QR code dialog follows.
 */
const AddOwnOtpTokenModal = (props: PropsToAddOwnOtpTokenModal) => {
  const { t } = useTranslation("self-service");
  const dispatch = useAppDispatch();
  const identity = useAppSelector((state) => state.global.identity);
  const owner = identity?.kind === "user" ? identity.pkey : "";
  const [addToken, { isLoading }] = useSelfServiceOtpTokenAddMutation();

  const [type, setType] = React.useState<"totp" | "hotp">("totp");
  const [description, setDescription] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  const [qrUri, setQrUri] = React.useState<string | undefined>();

  const reset = () => {
    setType("totp");
    setDescription("");
    setError(undefined);
  };

  const close = () => {
    reset();
    props.onClose();
  };

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (isLoading || owner === "") return;
    setError(undefined);
    addToken({ type, description, owner }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "self-service-otp-token-added",
          title: t("otp.added"),
          variant: "success",
        })
      );
      reset();
      props.setIsOpen(false);
      if (response.data.uri) setQrUri(response.data.uri);
      props.onRefresh?.();
    });
  };

  return (
    <>
      <Modal
        variant="small"
        position="top"
        isOpen={props.isOpen}
        onClose={close}
        data-cy="add-otp-token-modal"
        aria-labelledby="add-otp-token-modal-title"
      >
        <ModalHeader
          title={t("otp.addTitle")}
          description={t("otp.addDescription")}
          labelId="add-otp-token-modal-title"
        />
        <ModalBody>
          {error && (
            <Alert
              variant="danger"
              isInline
              title={t("otp.addFailed")}
              className="pf-v6-u-mb-md"
              data-cy="add-otp-token-modal-error"
            >
              {error}
            </Alert>
          )}
          <Form id="add-own-otp-token-form" onSubmit={onSubmit}>
            <FormGroup
              role="radiogroup"
              isInline
              fieldId="add-own-otp-token-type"
              label={t("otp.type")}
            >
              <Radio
                id="add-own-otp-token-type-totp"
                name="add-own-otp-token-type"
                data-cy="modal-radio-totp"
                label={t("otp.typeTotp")}
                isChecked={type === "totp"}
                onChange={() => setType("totp")}
              />
              <Radio
                id="add-own-otp-token-type-hotp"
                name="add-own-otp-token-type"
                data-cy="modal-radio-hotp"
                label={t("otp.typeHotp")}
                isChecked={type === "hotp"}
                onChange={() => setType("hotp")}
              />
            </FormGroup>
            <FormGroup
              fieldId="add-own-otp-token-description"
              label={t("otp.description")}
            >
              <TextInput
                id="add-own-otp-token-description"
                name="description"
                data-cy="modal-textbox-description"
                value={description}
                onChange={(_event, value) => setDescription(value)}
              />
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="primary"
            type="submit"
            form="add-own-otp-token-form"
            isDisabled={isLoading || owner === ""}
            isLoading={isLoading}
            data-cy="modal-button-add"
          >
            {t("common:actions.add")}
          </Button>
          <Button variant="link" onClick={close} data-cy="modal-button-cancel">
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
      <OtpTokenQrCodeModal
        isOpen={qrUri !== undefined}
        uri={qrUri ?? ""}
        onClose={() => setQrUri(undefined)}
      />
    </>
  );
};

export default AddOwnOtpTokenModal;
