import React from "react";
// PatternFly
import {
  Bullseye,
  Button,
  ClipboardCopy,
  Content,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// qrcode.react (already used by the admin OTP token dialog)
import { QRCodeCanvas } from "qrcode.react";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToOtpTokenQrCodeModal {
  isOpen: boolean;
  /** otpauth:// URI returned by otptoken_add. */
  uri: string;
  onClose: () => void;
}

const FREEOTP_LINK = "https://freeotp.github.io/";

/**
 * "Configure your token" dialog shown after adding an OTP token (legacy
 * otptoken.js:383-560): the otpauth URI as QR code (a link on devices that
 * can configure it directly) and, on request, as text.
 */
const OtpTokenQrCodeModal = (props: PropsToOtpTokenQrCodeModal) => {
  const { t } = useTranslation("self-service");
  const [showUri, setShowUri] = React.useState(false);

  const close = () => {
    setShowUri(false);
    props.onClose();
  };

  return (
    <Modal
      variant="small"
      position="top"
      isOpen={props.isOpen}
      onClose={close}
      data-cy="configure-your-token-modal"
      aria-labelledby="configure-your-token-modal-title"
    >
      <ModalHeader
        title={t("otp.qrTitle")}
        labelId="configure-your-token-modal-title"
      />
      <ModalBody>
        <Content component="p">{t("otp.qrInstructions")}</Content>
        <Content component="p">
          {t("otp.appHintBefore")}
          <a href={FREEOTP_LINK} target="_blank" rel="noreferrer">
            FreeOTP
          </a>
          {t("otp.appHintAfter")}
        </Content>
        <Bullseye className="pf-v6-u-my-md">
          <a
            href={props.uri}
            data-cy="qr-code-link"
            aria-label={t("otp.qrLinkLabel")}
          >
            <QRCodeCanvas
              id="self-service-otp-qr-code"
              value={props.uri}
              size={300}
              bgColor="#ffffff"
              fgColor="#000000"
              level="M"
              marginSize={2}
              role="img"
              aria-label={t("otp.qrImageLabel")}
            />
          </a>
        </Bullseye>
        {showUri ? (
          <ClipboardCopy
            isReadOnly
            hoverTip={t("otp.copy")}
            clickTip={t("otp.copied")}
            textAriaLabel={t("otp.uriLabel")}
            toggleAriaLabel={t("otp.uriLabel")}
            data-cy="configure-your-token-modal-uri"
          >
            {props.uri}
          </ClipboardCopy>
        ) : (
          <Button
            variant="link"
            isInline
            onClick={() => setShowUri(true)}
            data-cy="configure-your-token-modal-button-show-uri"
          >
            {t("otp.showUri")}
          </Button>
        )}
      </ModalBody>
      <ModalFooter>
        <Button variant="primary" onClick={close} data-cy="modal-button-ok">
          {t("common:actions.ok")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default OtpTokenQrCodeModal;
