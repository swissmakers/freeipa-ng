import React from "react";
// PatternFly
import {
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
} from "@patternfly/react-core";
// Data types
import { Metadata } from "src/utils/datatypes/globalDataTypes";
// Form
import IpaCheckboxes from "src/components/Form/IpaCheckboxes";
import IpaTextInput from "src/components/Form/IpaTextInput";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToServiceOptions {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ipaObject: Record<string, any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  recordOnChange: (ipaObject: Record<string, any>) => void;
  metadata: Metadata;
}

const ConfigServiceOptions = (props: PropsToServiceOptions) => {
  const { t } = useTranslation("misc-config");
  return (
    <Form className="pf-v6-u-mt-md" isHorizontal>
      <FormGroup
        label="Default PAC types"
        fieldId="ipakrbauthzdata"
        role="group"
      >
        <IpaCheckboxes
          dataCy="configuration-checkbox-ipakrbauthzdata"
          name="ipakrbauthzdata"
          options={[
            {
              value: "MS-PAC",
              text: "MS-PAC",
            },
            {
              value: "PAD",
              text: "PAD",
            },
            {
              value: "nfs:NONE",
              text: "nfs:NONE",
            },
          ]}
          ipaObject={props.ipaObject}
          onChange={props.recordOnChange}
          objectName="config"
          metadata={props.metadata}
        />
      </FormGroup>
      <FormGroup
        label={t("config.serviceKeyTypeSize")}
        fieldId="ipaservicekeytypesize"
      >
        <IpaTextInput
          dataCy="configuration-textbox-ipaservicekeytypesize"
          name="ipaservicekeytypesize"
          ariaLabel={t("config.serviceKeyTypeSize")}
          ipaObject={props.ipaObject}
          onChange={props.recordOnChange}
          objectName="config"
          metadata={props.metadata}
        />
        <FormHelperText>
          <HelperText>
            <HelperTextItem>
              {t("config.serviceKeyTypeSizeHelp")}
            </HelperTextItem>
          </HelperText>
        </FormHelperText>
      </FormGroup>
    </Form>
  );
};

export default ConfigServiceOptions;
