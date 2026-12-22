import React from "react";
import CopyButton from "../CopyButton";
import DnsRecordLink from "src/components/DnsRecordsSections/DnsRecordLink";
// PatternFly
import { Flex, FlexItem, Form, FormGroup } from "@patternfly/react-core";
// Data types
import { Host, Metadata } from "../../utils/datatypes/globalDataTypes";
// Forms
import IpaTextArea from "../Form/IpaTextArea";
import IpaTextInput from "../Form/IpaTextInput";
import IpaCheckbox from "../Form/IpaCheckbox";
import IpaCheckboxes from "../Form/IpaCheckboxes";
import IpaSshPublicKeys from "../Form/IpaSshPublicKeys";
import IpaTextboxList from "../Form/IpaTextboxList";

// Layouts
import PopoverWithIconLayout from "../layouts/PopoverWithIconLayout";
// Modals
import PrincipalAliasMultiTextBox from "../Form/PrincipalAliasMultiTextBox";
// Utils
import { asRecord } from "../../utils/hostUtils";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToHostSettings {
  host: Partial<Host>;
  metadata: Metadata;
  onHostChange: (host: Partial<Host>) => void;
  onRefresh: () => void;
}

const AuthIndicatorsTypesMessage = () => {
  const { t } = useTranslation("misc-config");
  return <p>{t("host.authHelp")}</p>;
};

const HostSettings = (props: PropsToHostSettings) => {
  const { t } = useTranslation("misc-config");
  const hostName = props.host.fqdn ?? "";
  useUpdateRoute({ pathname: "hosts" });
  const { ipaObject, recordOnChange } = asRecord(
    props.host,
    props.onHostChange
  );

  const validateMAC = (value: string) =>
    /^(?:[\da-f]{12}|[\da-f]{2}([:-])(?:[\da-f]{2}\1){4}[\da-f]{2})$/i.test(
      value
    );

  return (
    <>
      <Flex
        className="ipa-host-grid"
        direction={{ default: "column", lg: "row" }}
      >
        <FlexItem flex={{ default: "flex_1" }}>
          <Form className="pf-v6-u-mb-lg">
            <FormGroup label={t("host.name")} fieldId="host-name">
              <div className="ipa-value">
                <span
                  id="host-name"
                  data-cy="hosts-tab-settings-textbox-host-name"
                >
                  {hostName}
                </span>
                <CopyButton
                  label={t("common:actions.copy") + " " + hostName}
                  value={hostName}
                />
                <DnsRecordLink name={hostName}>
                  {t("navigation.dnsRecord")}
                </DnsRecordLink>
              </div>
            </FormGroup>
            <FormGroup
              label={t("user.principal")}
              fieldId="krbprincipalname"
              role="group"
            >
              <PrincipalAliasMultiTextBox
                dataCy="host-tab-settings-principal-alias"
                ipaObject={ipaObject}
                metadata={props.metadata}
                onRefresh={props.onRefresh}
                from="hosts"
              />
            </FormGroup>
            <FormGroup
              label={t("common:labels.description")}
              fieldId="description"
            >
              <IpaTextArea
                dataCy="host-tab-settings-textbox-description"
                name="description"
                ipaObject={ipaObject}
                onChange={recordOnChange}
                objectName="host"
                metadata={props.metadata}
              />
            </FormGroup>
            <div className="ipa-fields">
              <FormGroup label={t("host.locality")} fieldId="l">
                <IpaTextInput
                  dataCy="host-tab-settings-textbox-locality"
                  name={"l"}
                  ariaLabel={t("host.locality")}
                  ipaObject={ipaObject}
                  onChange={recordOnChange}
                  objectName="host"
                  metadata={props.metadata}
                />
              </FormGroup>
              <FormGroup label={t("host.location")} fieldId="nshostlocation">
                <IpaTextInput
                  dataCy="host-tab-settings-textbox-location"
                  name={"nshostlocation"}
                  ariaLabel={t("host.location")}
                  ipaObject={ipaObject}
                  onChange={recordOnChange}
                  objectName="host"
                  metadata={props.metadata}
                />
              </FormGroup>
              <FormGroup
                label={t("host.platform")}
                fieldId="nshardwareplatform"
              >
                <IpaTextInput
                  dataCy="host-tab-settings-textbox-platform"
                  name={"nshardwareplatform"}
                  ariaLabel={t("host.platform")}
                  ipaObject={ipaObject}
                  onChange={recordOnChange}
                  objectName="host"
                  metadata={props.metadata}
                />
              </FormGroup>
              <FormGroup label={t("host.os")} fieldId="nsosversion">
                <IpaTextInput
                  dataCy="host-tab-settings-textbox-os-version"
                  name={"nsosversion"}
                  ariaLabel={t("host.os")}
                  ipaObject={ipaObject}
                  onChange={recordOnChange}
                  objectName="host"
                  metadata={props.metadata}
                />
              </FormGroup>
            </div>
            <FormGroup
              label={t("common:workspace.hostClass")}
              fieldId="userclass"
            >
              <IpaTextInput
                dataCy="host-tab-settings-textbox-userclass"
                name={"userclass"}
                ariaLabel={t("common:workspace.hostClass")}
                ipaObject={ipaObject}
                onChange={recordOnChange}
                objectName="host"
                metadata={props.metadata}
              />
            </FormGroup>
          </Form>
        </FlexItem>
        <FlexItem flex={{ default: "flex_1" }}>
          <Form>
            <FormGroup fieldId="ipasshpubkey" role="group">
              <IpaSshPublicKeys
                dataCy="host-tab-settings-ssh-public-keys"
                ipaObject={ipaObject}
                onChange={recordOnChange}
                metadata={props.metadata}
                onRefresh={props.onRefresh}
                from={"hosts"}
              />
            </FormGroup>
            <FormGroup
              label={t("host.auth")}
              fieldId="krbprincipalauthind"
              role="group"
              labelHelp={
                <PopoverWithIconLayout message={AuthIndicatorsTypesMessage} />
              }
            >
              <IpaCheckboxes
                withGrid
                dataCy="host-tab-settings-checkbox-auth-indicators"
                name="krbprincipalauthind"
                options={[
                  {
                    value: "otp",
                    text: t("user.twoFactor"),
                  },
                  {
                    value: "radius",
                    text: "RADIUS",
                  },

                  {
                    value: "pkinit",
                    text: "PKINIT",
                  },
                  {
                    value: "hardened",
                    text: t("user.hardened"),
                  },
                  {
                    value: "idp",
                    text: t("user.external"),
                  },
                  {
                    value: "passkey",
                    text: t("user.authTypePasskey"),
                  },
                ]}
                ipaObject={ipaObject}
                onChange={recordOnChange}
                objectName="host"
                metadata={props.metadata}
              />
            </FormGroup>
            <FormGroup label={t("host.mac")} fieldId="macaddress" role="group">
              <IpaTextboxList
                dataCy="host-tab-settings-textbox-mac-address"
                ipaObject={ipaObject}
                onChange={recordOnChange}
                objectName="host"
                metadata={props.metadata}
                name={"macaddress"}
                ariaLabel={t("host.mac")}
                validator={validateMAC}
              />
            </FormGroup>
            <FormGroup fieldId="trusted-delegation" role="group">
              <IpaCheckbox
                dataCy="host-tab-settings-checkbox-trusted-for-delegation"
                name="ipakrbokasdelegate"
                value="trustedForDelegation"
                text={t("host.delegate")}
                ipaObject={ipaObject}
                onChange={recordOnChange}
                objectName="host"
                metadata={props.metadata}
              />
            </FormGroup>
            <FormGroup fieldId="trusted-auth-as-user" role="group">
              <IpaCheckbox
                dataCy="host-tab-settings-checkbox-trusted-auth-as-user"
                name="ipakrboktoauthasdelegate"
                value="trustedAuthAsUser"
                text={t("host.asUser")}
                ipaObject={ipaObject}
                onChange={recordOnChange}
                objectName="host"
                metadata={props.metadata}
              />
            </FormGroup>
            <FormGroup label={t("host.idview")} fieldId="assigned-id-view">
              <span
                id="assigned-id-view"
                data-cy="host-tab-settings-textbox-assigned-id-view"
              >
                {props.host.ipaassignedidview || t("common:labels.none")}
              </span>
            </FormGroup>
          </Form>
        </FlexItem>
      </Flex>
    </>
  );
};

export default HostSettings;
