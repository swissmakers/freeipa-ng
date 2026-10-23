import React from "react";
// PatternFly
import { Alert, AlertActionLink } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppSelector } from "src/store/hooks";
// Utils
import {
  isPasswordExpiryDue,
  passwordExpiresInDays,
} from "src/utils/selfServiceUtils";

interface PropsToPasswordExpiryAlert {
  /** `krbpasswordexpiration` of the logged-in user. */
  expiration: unknown;
  /** Opens the change password dialog (omitted: no action link). */
  onChangePassword?: () => void;
}

/**
 * "Your password expires in N days" (legacy header notice,
 * IPA.update_password_expiration in ipa.js): shown when the own password
 * expires within the configured notification period
 * (`ipapwdexpadvnotify`), with a link to change it.
 */
const PasswordExpiryAlert = (props: PropsToPasswordExpiryAlert) => {
  const { t } = useTranslation("self-service");
  const notifyDays = useAppSelector(
    (state) => state.global.ipaServerConfiguration.ipapwdexpadvnotify
  );
  const days = passwordExpiresInDays(props.expiration);
  if (!isPasswordExpiryDue(days, notifyDays)) return null;

  let title: string;
  if (days < 0) {
    title = t("password.expired");
  } else if (days === 0) {
    title = t("password.expiresToday");
  } else {
    title = t("password.expiresIn", { count: days });
  }

  return (
    <Alert
      variant="warning"
      isInline
      title={title}
      className="pf-v6-u-mb-md"
      data-cy="self-service-password-expiry"
      actionLinks={
        props.onChangePassword ? (
          <AlertActionLink
            onClick={props.onChangePassword}
            data-cy="self-service-password-expiry-change"
          >
            {t("user.actions.changePassword")}
          </AlertActionLink>
        ) : undefined
      }
    />
  );
};

export default PasswordExpiryAlert;
