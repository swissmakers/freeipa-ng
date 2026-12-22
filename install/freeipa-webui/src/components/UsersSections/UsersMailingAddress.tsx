import { useTranslation } from "src/i18n";
import React from "react";
// PatternFly
import { Flex, FlexItem, Form, FormGroup } from "@patternfly/react-core";
// Data types
import { Metadata, User } from "src/utils/datatypes/globalDataTypes";
// Form
import IpaTextInput from "../Form/IpaTextInput";
// Utils
import { asRecord } from "src/utils/userUtils";

interface PropsToUsersMailingAddress {
  user: Partial<User>;
  onUserChange: (user: Partial<User>) => void;
  metadata: Metadata;
}

const UsersMailingAddress = (props: PropsToUsersMailingAddress) => {
  const { t } = useTranslation("misc-config");
  // Get 'ipaObject' and 'recordOnChange' to use in 'IpaTextInput'
  const { ipaObject, recordOnChange } = asRecord(
    props.user,
    props.onUserChange
  );

  return (
    <Flex direction={{ default: "column", md: "row" }}>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.street")} fieldId="street">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-street"
              name={"street"}
              ariaLabel={t("user.street")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
          <FormGroup label={t("user.city")} fieldId="l">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-city"
              name={"l"}
              ariaLabel={t("user.city")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.region")} fieldId="st">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-state"
              name={"st"}
              ariaLabel={t("user.region")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
          <FormGroup label={t("user.postal")} fieldId="postalcode">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-postalcode"
              name={"postalcode"}
              ariaLabel={t("user.postal")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
        </Form>
      </FlexItem>
    </Flex>
  );
};

export default UsersMailingAddress;
