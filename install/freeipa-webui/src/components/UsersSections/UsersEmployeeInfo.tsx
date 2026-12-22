import { useTranslation } from "src/i18n";
import React from "react";
// PatternFly
import { Flex, FlexItem, Form, FormGroup } from "@patternfly/react-core";
// Data types
import { Metadata, User } from "src/utils/datatypes/globalDataTypes";
// Form
import IpaTextInput from "../Form/IpaTextInput";
import IpaSelect from "../Form/IpaSelect";
import IpaTextboxList from "../Form/IpaTextboxList";
// Utils
import { asRecord } from "src/utils/userUtils";

interface PropsToEmployeeInfo {
  user: Partial<User>;
  onUserChange: (element: Partial<User>) => void;
  metadata: Metadata;
  activeUsersList: Partial<User>[];
}

const UsersEmployeeInfo = (props: PropsToEmployeeInfo) => {
  const { t } = useTranslation("misc-config");
  // Get 'ipaObject' and 'recordOnChange' to use in 'IpaTextInput'
  const { ipaObject, recordOnChange } = asRecord(
    props.user,
    props.onUserChange
  );

  // Dropdown 'Manager'
  const managerOptions = props.activeUsersList.map(
    (user) => user.uid?.toString() || ""
  );

  return (
    <Flex direction={{ default: "column", md: "row" }}>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.unit")} fieldId="ou">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-ou"
              name={"ou"}
              ariaLabel={t("user.unit")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
          <FormGroup label={t("user.manager")} fieldId="manager">
            <IpaSelect
              dataCy="user-tab-settings-manager"
              id="manager"
              name="manager"
              options={managerOptions}
              ipaObject={ipaObject}
              setIpaObject={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
          <FormGroup
            label={t("user.department")}
            fieldId="departmentnumber"
            role="group"
          >
            <IpaTextboxList
              dataCy="user-tab-settings-textbox-departmentnumber"
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
              name={"departmentnumber"}
              ariaLabel={t("user.department")}
            />
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.employeeNumber")} fieldId="employee-number">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-employeenumber"
              name={"employeenumber"}
              ariaLabel={t("user.employeeNumber")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
          <FormGroup label={t("user.employeeType")} fieldId="employeetype">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-employee-type"
              name={"employeetype"}
              ariaLabel={t("user.employeeType")}
              ipaObject={ipaObject}
              onChange={recordOnChange}
              objectName="user"
              metadata={props.metadata}
            />
          </FormGroup>
          <FormGroup label={t("user.language")} fieldId="preferredlanguage">
            <IpaTextInput
              dataCy="user-tab-settings-textbox-preferred-language"
              name={"preferredlanguage"}
              ariaLabel={t("user.language")}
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

export default UsersEmployeeInfo;
