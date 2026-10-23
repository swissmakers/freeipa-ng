import React from "react";
// PatternFly
import { Form, FormGroup } from "@patternfly/react-core";
// Data types
import { Metadata } from "src/utils/datatypes/globalDataTypes";
// Form
import IpaNumberInput from "src/components/Form/IpaNumberInput";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToHostOptions {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ipaObject: Record<string, any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  recordOnChange: (ipaObject: Record<string, any>) => void;
  metadata: Metadata;
}

/** Host options of the IPA configuration (`ipamaxhostnamelength`). */
const ConfigHostOptions = (props: PropsToHostOptions) => {
  const { t } = useTranslation("misc-config");
  return (
    <Form className="pf-v6-u-mb-lg pf-v6-u-mt-lg" isHorizontal>
      <FormGroup
        label={t("config.maxHostnameLength")}
        fieldId="ipamaxhostnamelength"
      >
        <IpaNumberInput
          dataCy="configuration-textbox-ipamaxhostnamelength"
          id="ipamaxhostnamelength"
          name="ipamaxhostnamelength"
          aria-label={t("config.maxHostnameLength")}
          ipaObject={props.ipaObject}
          onChange={props.recordOnChange}
          objectName="config"
          metadata={props.metadata}
          numCharsShown={6}
          minValue={64}
          maxValue={255}
        />
      </FormGroup>
    </Form>
  );
};

export default ConfigHostOptions;
