import { useTranslation } from "src/i18n";
import React from "react";
// PatternFly
import {
  Flex,
  FlexItem,
  Form,
  FormGroup,
  TextInput,
} from "@patternfly/react-core";

interface PropsToPasswordPolicy {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  pwdPolicyData: Record<string, any>;
}

const UsersPasswordPolicy = (props: PropsToPasswordPolicy) => {
  const { t } = useTranslation("misc-config");
  return (
    <Flex direction={{ default: "column", md: "row" }}>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.days")} fieldId="max-lifetime-days">
            <TextInput
              data-cy="user-tab-settings-textbox-max-lifetime-days"
              id="max-lifetime-days"
              name="krbmaxpwdlife"
              value={props.pwdPolicyData.krbmaxpwdlife}
              type="text"
              aria-label="max lifetime in days"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.hours")} fieldId="min-lifetime-hours">
            <TextInput
              data-cy="user-tab-settings-textbox-min-lifetime-hours"
              id="min-lifetime-hours"
              name="krbminpwdlife"
              value={props.pwdPolicyData.krbminpwdlife}
              type="text"
              aria-label="min lifetime in hours"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.history")} fieldId="history-size">
            <TextInput
              data-cy="user-tab-settings-textbox-history-size"
              id="history-size"
              name="krbpwdhistorylength"
              value={props.pwdPolicyData.krbpwdhistorylength}
              type="text"
              aria-label="history size"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.classes")} fieldId="character-classes">
            <TextInput
              data-cy="user-tab-settings-textbox-character-classes"
              id="character-classes"
              name="krbpwdmindiffchars"
              value={props.pwdPolicyData.krbpwdmindiffchars}
              type="text"
              aria-label="character classes"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.length")} fieldId="min-length">
            <TextInput
              data-cy="user-tab-settings-textbox-min-length"
              id="min-length"
              name="krbpwdminlength"
              value={props.pwdPolicyData.krbpwdminlength}
              type="text"
              aria-label="min length"
              readOnlyVariant="plain"
            />
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form className="pf-v6-u-mb-lg">
          <FormGroup label={t("user.failures")} fieldId="max-failures">
            <TextInput
              data-cy="user-tab-settings-textbox-max-failures"
              id="max-failures"
              name="krbpwdmaxfailure"
              value={props.pwdPolicyData.krbpwdmaxfailure}
              type="text"
              aria-label="max failures"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.reset")} fieldId="future-reset-interval">
            <TextInput
              data-cy="user-tab-settings-textbox-future-reset-interval"
              id="future-reset-interval"
              name="krbpwdfailurecountinterval"
              value={props.pwdPolicyData.krbpwdfailurecountinterval}
              type="text"
              aria-label="future reset interval in seconds"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.lockout")} fieldId="lockout-duration">
            <TextInput
              data-cy="user-tab-settings-textbox-lockout-duration"
              id="lockout-duration"
              name="krbpwdlockoutduration"
              value={props.pwdPolicyData.krbpwdlockoutduration}
              type="text"
              aria-label="lockout duration in seconds"
              readOnlyVariant="plain"
            />
          </FormGroup>
          <FormGroup label={t("user.grace")} fieldId="grace-login-limit">
            <TextInput
              data-cy="user-tab-settings-textbox-grace-login-limit"
              id="grace-login-limit"
              name="passwordgracelimit"
              value={props.pwdPolicyData.passwordgracelimit}
              type="text"
              aria-label="grace login limit"
              readOnlyVariant="plain"
            />
          </FormGroup>
        </Form>
      </FlexItem>
    </Flex>
  );
};

export default UsersPasswordPolicy;
