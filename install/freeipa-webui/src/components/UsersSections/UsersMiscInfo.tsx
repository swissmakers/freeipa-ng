import React from "react";
// PatternFly
import { Flex, FlexItem, Form, FormGroup } from "@patternfly/react-core";
// Data types
import { Metadata, User } from "src/utils/datatypes/globalDataTypes";
// Utils
import { asRecord } from "src/utils/userUtils";
// Form
import IpaTextboxList from "../Form/IpaTextboxList";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToUsersMiscInfo {
  user: Partial<User>;
  onUserChange: (element: Partial<User>) => void;
  metadata: Metadata;
}

/** Legacy user details section "Misc. information" (`carlicense`). */
const UsersMiscInfo = (props: PropsToUsersMiscInfo) => {
  const { t } = useTranslation("misc-config");
  const { ipaObject, recordOnChange } = asRecord(
    props.user,
    props.onUserChange
  );

  return (
    <Flex direction={{ default: "column", md: "row" }}>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup
            label={t("user.carLicense")}
            fieldId="carlicense"
            role="group"
          >
            <IpaTextboxList
              dataCy="user-tab-settings-carlicense"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"carlicense"}
              ariaLabel={t("user.carLicenseList")}
            />
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }} />
    </Flex>
  );
};

export default UsersMiscInfo;
