import React from "react";
import {
  Modal as PatternFlyModal,
  Button,
  ModalProps,
} from "@patternfly/react-core";
import { TimesIcon } from "@patternfly/react-icons";
import { useTranslation } from "src/i18n";

/** PatternFly 6's Modal does not forward a label to its close button. */
export const Modal = ({
  children,
  onClose,
  onEscapePress,
  ...props
}: Omit<ModalProps, "ref">) => {
  const { t } = useTranslation("common");
  return (
    <PatternFlyModal {...props} onEscapePress={onEscapePress ?? onClose}>
      {onClose && (
        <div className="pf-v6-c-modal-box__close">
          <Button
            data-cy="modal-close"
            variant="plain"
            onClick={onClose}
            aria-label={t("actions.close")}
            icon={<TimesIcon />}
          />
        </div>
      )}
      {children}
    </PatternFlyModal>
  );
};
