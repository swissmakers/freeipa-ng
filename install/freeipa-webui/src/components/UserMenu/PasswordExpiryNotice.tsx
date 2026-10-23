import React from "react";
// PatternFly
import { Label } from "@patternfly/react-core";
import { ExclamationTriangleIcon } from "@patternfly/react-icons";
// Redux
import { useAppSelector } from "src/store/hooks";
// Utils
import {
  isPasswordExpiryDue,
  passwordExpiresInDays,
} from "src/utils/selfServiceUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToPasswordExpiryNotice {
  /** Opens the change password dialog. */
  onChangePassword: () => void;
}

/**
 * Masthead notice "Your password expires in N days" (legacy
 * IPA.update_password_expiration in ipa.js): shown to IPA users whose
 * password expires within the notification period of the configuration
 * (`ipapwdexpadvnotify`). Clicking it opens the change password dialog.
 */
const PasswordExpiryNotice = (props: PropsToPasswordExpiryNotice) => {
  const { t } = useTranslation("app");
  const expiration = useAppSelector(
    (state) => state.global.identity?.passwordExpiration
  );
  const notifyDays = useAppSelector(
    (state) => state.global.ipaServerConfiguration?.ipapwdexpadvnotify
  );

  const days = passwordExpiresInDays(expiration);
  if (!isPasswordExpiryDue(days, notifyDays)) return null;

  let text: string;
  if (days < 0) {
    text = t("self-service:password.expired");
  } else if (days === 0) {
    text = t("self-service:password.expiresToday");
  } else {
    text = t("self-service:password.expiresIn", { count: days });
  }

  return (
    <Label
      status="warning"
      icon={<ExclamationTriangleIcon />}
      onClick={props.onChangePassword}
      title={t("password.expiryAction")}
      data-cy="masthead-password-expiry"
      className="pf-v6-u-mr-sm"
    >
      {text}
    </Label>
  );
};

export default PasswordExpiryNotice;
