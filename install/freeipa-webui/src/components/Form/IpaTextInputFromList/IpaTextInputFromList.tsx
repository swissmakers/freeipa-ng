import CopyButton from "src/components/CopyButton";
import { useTranslation } from "src/i18n";
import React from "react";
// Patternfly
import { Button, Flex, FlexItem, TextInput } from "@patternfly/react-core";
// Layouts
import SecondaryButton from "../../layouts/SecondaryButton";
// Data types
import { Metadata } from "src/utils/datatypes/globalDataTypes";
// ipaObject utils
import { getParamProperties } from "src/utils/ipaObjectUtils";

export interface PropsToTextInputFromList {
  dataCy: string;
  name: string;
  elementsList: string[];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ipaObject: Record<string, any>;
  metadata: Metadata;
  onOpenModal: () => void;
  onRemove: (idx: number) => void;
  isPrincipalAlias?: boolean | false;
  from: "user" | "host";
}

// This is currently only used for principal aliases
const IpaTextInputFromList = (props: PropsToTextInputFromList) => {
  const { t } = useTranslation();
  // Get 'readOnly' to determine if the field has permissions to be edited
  const { readOnly, required } = getParamProperties({
    name: props.name,
    ipaObject: props.ipaObject,
    objectName: props.from,
    metadata: props.metadata,
  });

  const isDisabled = (idx: number) => {
    if (props.isPrincipalAlias) {
      return (
        props.ipaObject["krbcanonicalname"] ===
        props.ipaObject["krbprincipalname"][idx]
      );
    } else {
      return false;
    }
  };

  return (
    <>
      <Flex direction={{ default: "column" }} name={props.name}>
        {props.elementsList !== undefined &&
          props.elementsList.map((element, idx) => (
            <Flex direction={{ default: "row" }} key={idx} name="value">
              <FlexItem
                key={idx}
                flex={{ default: "flex_1" }}
                className="ipa-principal"
              >
                <TextInput
                  data-cy={props.dataCy + "-textbox-" + element}
                  key={idx}
                  name={props.name}
                  value={element}
                  type="text"
                  aria-label={props.name}
                  isRequired={required}
                  readOnlyVariant={"plain"} // This is always read-only
                />
              </FlexItem>
              <CopyButton
                label={t("actions.copy") + " " + element}
                value={element}
              />
              {!readOnly && !isDisabled(idx) && (
                <FlexItem key={element + "-delete-button"}>
                  <Button
                    data-cy={props.dataCy + "-button-remove-" + element}
                    variant="secondary"
                    size="sm"
                    name={"remove-principal-alias-" + idx}
                    onClick={() => props.onRemove(idx)}
                    isDisabled={readOnly || isDisabled(idx)}
                  >
                    {t("actions.delete")}
                  </Button>
                </FlexItem>
              )}
            </Flex>
          ))}
      </Flex>
      {!readOnly && (
        <SecondaryButton
          dataCy={props.dataCy + "-button-add"}
          classname="pf-v6-u-mt-md"
          name="add-principal-alias"
          onClickHandler={props.onOpenModal}
          isDisabled={readOnly}
        >
          {t("actions.add")}
        </SecondaryButton>
      )}
    </>
  );
};

export default IpaTextInputFromList;
