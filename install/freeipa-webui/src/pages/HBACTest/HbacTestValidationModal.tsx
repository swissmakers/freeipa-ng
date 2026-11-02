import React from "react";
// PatternFly
import {
  Button,
  Content,
  List,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Utils
import type { HbacTestSelectStep } from "src/utils/hbacTestUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToValidationModal {
  isOpen: boolean;
  /** Steps without a value. */
  missing: HbacTestSelectStep[];
  onClose: () => void;
  /** Go to a step (links of the missing values). */
  onGoToStep: (step: HbacTestSelectStep) => void;
}

/**
 * Legacy IPA.hbac.validation_dialog: "Run test" with missing values lists
 * them with links to their steps.
 */
const HbacTestValidationModal = (props: PropsToValidationModal) => {
  const { t } = useTranslation("hbactest");
  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby="hbac-test-validation-modal-title"
      aria-describedby="hbac-test-validation-modal-body"
      data-cy="hbac-test-validation-modal"
    >
      <ModalHeader
        title={t("validation.title")}
        titleIconVariant="warning"
        labelId="hbac-test-validation-modal-title"
      />
      <ModalBody id="hbac-test-validation-modal-body">
        <Content component="p">{t("validation.message")}</Content>
        <Content component="p" className="pf-v6-u-mt-sm">
          {t("validation.missingValues")}
        </Content>
        <List>
          {props.missing.map((step) => (
            <ListItem key={step}>
              <Button
                variant="link"
                isInline
                data-cy={"hbac-test-validation-link-" + step}
                onClick={() => props.onGoToStep(step)}
              >
                {t(`steps.${step}`)}
              </Button>
            </ListItem>
          ))}
        </List>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          data-cy="hbac-test-validation-modal-button-ok"
          onClick={props.onClose}
        >
          {t("common:actions.ok")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default HbacTestValidationModal;
