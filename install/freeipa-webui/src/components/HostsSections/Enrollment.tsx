import { useTranslation } from "src/i18n";
import React from "react";
// PatternFly
import {
  Content,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  Icon,
} from "@patternfly/react-core";
// Icons
import { CheckIcon } from "@patternfly/react-icons";
import { ExclamationTriangleIcon } from "@patternfly/react-icons";
// Data types
import { Host } from "../../utils/datatypes/globalDataTypes";

interface PropsToEnrollment {
  host: Partial<Host>;
}

const Enrollment = (props: PropsToEnrollment) => {
  const { t } = useTranslation("misc-config");
  // Icons
  const presentIcon = (
    <Icon>
      <CheckIcon />
    </Icon>
  );

  const missingIcon = (
    <Icon>
      <ExclamationTriangleIcon />
    </Icon>
  );

  return (
    <Flex direction={{ default: "column", lg: "row" }}>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form>
          <FormGroup
            label={t("host.kerberos")}
            fieldId="kerberos-key"
            role="group"
          >
            <Flex>
              <FlexItem>
                {props.host.has_keytab ? presentIcon : missingIcon}
              </FlexItem>
              <FlexItem>
                <Content>
                  {props.host.has_keytab
                    ? t("host.present")
                    : t("host.missing")}
                </Content>
              </FlexItem>
            </Flex>
          </FormGroup>
        </Form>
      </FlexItem>
      <FlexItem flex={{ default: "flex_1" }}>
        <Form>
          <FormGroup
            label={t("host.otp")}
            fieldId="one-time-password"
            role="group"
          >
            <Flex>
              <FlexItem>
                {props.host.has_password ? presentIcon : missingIcon}
              </FlexItem>
              <FlexItem>
                <Content>
                  {props.host.has_password
                    ? t("host.present")
                    : t("host.missing")}
                </Content>
              </FlexItem>
            </Flex>
          </FormGroup>
        </Form>
      </FlexItem>
    </Flex>
  );
};

export default Enrollment;
