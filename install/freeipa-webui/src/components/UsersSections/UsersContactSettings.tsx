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

interface PropsToUsersContactSettings {
  user: Partial<User>;
  onUserChange: (element: Partial<User>) => void;
  metadata: Metadata;
}

const UsersContactSettings = (props: PropsToUsersContactSettings) => {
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
          <FormGroup
            label={t("self-service:users.columns.mail")}
            fieldId="mail"
            role="group"
          >
            <IpaTextboxList
              dataCy="user-tab-settings-mail"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"mail"}
              ariaLabel={t("self-service:users.columns.mail")}
            />
          </FormGroup>
          <FormGroup
            label={t("self-service:users.columns.telephonenumber")}
            fieldId="telephonenumber"
            role="group"
          >
            <IpaTextboxList
              dataCy="user-tab-settings-telephonenumber"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"telephonenumber"}
              ariaLabel={t("self-service:users.columns.telephonenumber")}
            />
          </FormGroup>
          <FormGroup label={t("user.pager")} fieldId="pager" role="group">
            <IpaTextboxList
              dataCy="user-tab-settings-pager"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"pager"}
              ariaLabel={t("user.pager")}
            />
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.mobile")} fieldId="mobile" role="group">
            <IpaTextboxList
              dataCy="user-tab-settings-mobile"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"mobile"}
              ariaLabel={t("user.mobile")}
            />
          </FormGroup>
          <FormGroup
            label={t("user.fax")}
            fieldId="facsimiletelephonenumber"
            role="group"
          >
            <IpaTextboxList
              dataCy="user-tab-settings-facsimiletelephonenumber"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"facsimiletelephonenumber"}
              ariaLabel={t("user.faxList")}
            />
          </FormGroup>
        </Form>
      </FlexItem>
    </Flex>
  );
};

export default UsersContactSettings;
