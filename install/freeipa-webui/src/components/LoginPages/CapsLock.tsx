import React from "react";
// PatternFly
import { HelperText, HelperTextItem } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";

/**
 * Caps Lock detection for password forms (legacy LoginScreenBase.js
 * "Warning: CAPS LOCK key is on"). Spread `keyHandlers` on the form: key
 * events of all its inputs bubble up to it.
 */
export const useCapsLock = () => {
  const [capsLock, setCapsLock] = React.useState(false);
  const onKeyEvent = React.useCallback((event: React.KeyboardEvent) => {
    if (typeof event.getModifierState === "function") {
      setCapsLock(event.getModifierState("CapsLock"));
    }
  }, []);
  return {
    capsLock,
    keyHandlers: { onKeyDown: onKeyEvent, onKeyUp: onKeyEvent },
  };
};

/** Announced warning shown while Caps Lock is on. */
export const CapsLockWarning = ({
  show,
  dataCy,
}: {
  show: boolean;
  dataCy: string;
}) => {
  const { t } = useTranslation("login-pages");
  return (
    <HelperText isLiveRegion>
      {show && (
        <HelperTextItem variant="warning" data-cy={dataCy}>
          {t("fields.capsLock")}
        </HelperTextItem>
      )}
    </HelperText>
  );
};
