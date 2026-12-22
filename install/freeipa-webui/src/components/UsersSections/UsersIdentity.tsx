import React from "react";
// PatternFly
import { Flex, FlexItem, Form, FormGroup } from "@patternfly/react-core";
// Data types
import { Metadata, User } from "src/utils/datatypes/globalDataTypes";
// Utils
import { asRecord } from "src/utils/userUtils";
// Fields
import IpaTextInput from "../Form/IpaTextInput";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToUsersIdentity {
  user: Partial<User>;
  onUserChange: (element: Partial<User>) => void;
  metadata: Metadata;
}

const UsersIdentity = (props: PropsToUsersIdentity) => {
  const { t } = useTranslation("misc-config");

  // Get 'ipaObject' and 'recordOnChange' to use in 'IpaTextInput'
  const { ipaObject, recordOnChange } = asRecord(
    props.user,
    props.onUserChange
  );

  const firstNameTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-givenname"
      name={"givenname"}
      ariaLabel={t("self-service:users.columns.givenname")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
      helperTextMessage="Please enter a first name"
    />
  );

  // - Last name
  const lastNameTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-lastname"
      name={"sn"}
      ariaLabel={t("self-service:users.columns.sn")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
      helperTextMessage="Please enter a last name"
    />
  );

  // - Full name
  const fullNameTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-fullname"
      name={"cn"}
      ariaLabel={t("user.fullName")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
      helperTextMessage="Please enter a full name"
    />
  );

  // - Display name
  const displayNameTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-displayname"
      name={"displayname"}
      ariaLabel={t("user.displayName")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
    />
  );

  // - Initials
  const initialsTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-initials"
      name={"initials"}
      ariaLabel={t("user.initials")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
    />
  );

  // - Job title
  const jobTitleTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-jobtitle"
      name={"title"}
      ariaLabel={t("self-service:users.columns.title")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
    />
  );

  // - GECOS
  const gecosTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-gecos"
      name={"gecos"}
      ariaLabel={"GECOS"}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
    />
  );

  // - User class
  const userClassTextInput = (
    <IpaTextInput
      dataCy="user-tab-settings-textbox-userclass"
      name={"userclass"}
      ariaLabel={t("user.userClass")}
      ipaObject={ipaObject}
      onChange={recordOnChange}
      objectName="user"
      metadata={props.metadata}
    />
  );

  return (
    <Flex direction={{ default: "column", lg: "row" }}>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup
            label={t("self-service:users.columns.givenname")}
            fieldId="givenname"
            isRequired
          >
            {firstNameTextInput}
          </FormGroup>
          <FormGroup
            label={t("self-service:users.columns.sn")}
            fieldId="sn"
            isRequired
          >
            {lastNameTextInput}
          </FormGroup>
          <FormGroup label={t("user.fullName")} fieldId="cn" isRequired>
            {fullNameTextInput}
          </FormGroup>
          <FormGroup label={t("user.displayName")} fieldId="displayname">
            {displayNameTextInput}
          </FormGroup>
          <FormGroup label={t("user.initials")} fieldId="initials">
            {initialsTextInput}
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup
            label={t("self-service:users.columns.title")}
            fieldId="title"
          >
            {jobTitleTextInput}
          </FormGroup>
          <FormGroup label="GECOS" fieldId="gecos">
            {gecosTextInput}
          </FormGroup>
          <FormGroup label={t("user.userClass")} fieldId="userclass">
            {userClassTextInput}
          </FormGroup>
        </Form>
      </FlexItem>
    </Flex>
  );
};

export default UsersIdentity;
