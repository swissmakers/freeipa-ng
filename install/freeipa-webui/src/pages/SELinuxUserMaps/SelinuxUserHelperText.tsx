import React from "react";
// PatternFly
import {
  FormHelperText,
  HelperText,
  HelperTextItem,
} from "@patternfly/react-core";
// Redux
import { useAppSelector } from "src/store/hooks";
// Utils
import { selinuxUserOrder } from "src/utils/selinuxUserMapUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSelinuxUserHelperText {
  isInvalid: boolean;
}

/**
 * Format help of the SELinux user field and the users the server accepts
 * (SELinux user map order of the IPA configuration).
 */
const SelinuxUserHelperText = (props: PropsToSelinuxUserHelperText) => {
  const { t } = useTranslation("automount-selinux");
  const order = useAppSelector(
    (state) => state.global.ipaServerConfiguration?.ipaselinuxusermaporder
  );
  const users = selinuxUserOrder(order);

  return (
    <FormHelperText>
      <HelperText>
        {props.isInvalid ? (
          <HelperTextItem variant="error">
            {t("selinux.add.selinuxUserInvalid")}
          </HelperTextItem>
        ) : (
          <HelperTextItem>{t("selinux.add.selinuxUserHelp")}</HelperTextItem>
        )}
        {users.length > 0 && (
          <HelperTextItem data-cy="selinux-user-allowed">
            {t("selinux.add.selinuxUserAllowed", { users: users.join(", ") })}
          </HelperTextItem>
        )}
      </HelperText>
    </FormHelperText>
  );
};

export default SelinuxUserHelperText;
