import React from "react";
// PatternFly
import {
  Alert,
  FormGroup,
  Label,
  Radio,
  Tab,
  Tabs,
  TabTitleText,
  Title,
} from "@patternfly/react-core";
// Components
import SelinuxMemberTable from "src/pages/SELinuxUserMaps/SelinuxMemberTable";
// Utils
import {
  canWriteSelinux,
  SELINUX_MEMBER_ATTRIBUTE,
  SelinuxCategory,
  SelinuxMemberType,
  selinuxMemberRight,
  SelinuxUserMapDetails,
} from "src/utils/selinuxUserMapUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSelinuxCategorySection {
  /** "usercategory" (users, user groups) or "hostcategory" (hosts, host groups). */
  category: SelinuxCategory;
  details: SelinuxUserMapDetails;
  /** Category value of the form ("all" or ""). */
  value: string;
  onChange: (value: string) => void;
}

/**
 * Legacy `rule_details_widget`: "Anyone"/"Specified ..." radio and the
 * member tables, which are disabled while the category is "all".
 */
const SelinuxCategorySection = (props: PropsToSelinuxCategorySection) => {
  const { t } = useTranslation("automount-selinux");
  const isUser = props.category === "usercategory";
  const types: SelinuxMemberType[] = isUser
    ? ["user", "group"]
    : ["host", "hostgroup"];
  const section = isUser ? "user" : "host";
  const [activeTab, setActiveTab] = React.useState<string | number>(types[0]);

  const canWriteCategory = canWriteSelinux(
    props.details.rights,
    props.category
  );
  const canWriteMembers = canWriteSelinux(
    props.details.rights,
    selinuxMemberRight(types[0])
  );
  const isAll = props.value === "all";
  const members = types.map(
    (type) => props.details[SELINUX_MEMBER_ATTRIBUTE[type]]
  );
  const memberCount = members[0].length + members[1].length;
  const unsetCategory =
    props.value === "" && props.details[props.category] !== "";

  const radioName = `selinux-user-map-${props.category}`;

  return (
    <section aria-labelledby={`selinux-user-map-section-${section}`}>
      <Title
        headingLevel="h2"
        id={`selinux-user-map-section-${section}`}
        className="pf-v6-u-mt-xl pf-v6-u-mb-sm"
      >
        {t(`selinux.sections.${section}`)}
      </Title>
      <FormGroup
        role="radiogroup"
        isInline
        fieldId={radioName}
        label={t(`selinux.${props.category}.label`)}
      >
        <Radio
          id={`${radioName}-all`}
          name={radioName}
          data-cy={`selinux-user-map-tab-settings-radio-${props.category}-all`}
          label={t(`selinux.${props.category}.all`)}
          isChecked={isAll}
          isDisabled={!canWriteCategory}
          onChange={() => props.onChange("all")}
        />
        <Radio
          id={`${radioName}-specified`}
          name={radioName}
          data-cy={`selinux-user-map-tab-settings-radio-${props.category}-specified`}
          label={t(`selinux.${props.category}.specified`)}
          isChecked={!isAll}
          isDisabled={!canWriteCategory}
          onChange={() => props.onChange("")}
        />
      </FormGroup>
      {isAll && props.details[props.category] !== "all" && memberCount > 0 && (
        <Alert
          isInline
          isPlain
          variant="warning"
          className="pf-v6-u-mt-sm"
          data-cy={`selinux-user-map-${props.category}-warning`}
          title={t("selinux.details.categoryAllWarning", {
            count: memberCount,
          })}
        />
      )}
      <Tabs
        activeKey={activeTab}
        onSelect={(_event, key) => setActiveTab(key)}
        className="pf-v6-u-mt-sm"
        aria-label={t(`selinux.sections.${section}`)}
      >
        {types.map((type, idx) => (
          <Tab
            key={type}
            eventKey={type}
            data-cy={`selinux-user-map-tab-settings-tab-${type}`}
            title={
              <TabTitleText>
                {t(`selinux.memberTypes.${type}`)}{" "}
                <Label isCompact>{members[idx].length}</Label>
              </TabTitleText>
            }
          >
            <SelinuxMemberTable
              cn={props.details.cn}
              type={type}
              members={members[idx]}
              canEdit={canWriteMembers && !isAll}
              unsetCategory={unsetCategory}
            />
          </Tab>
        ))}
      </Tabs>
    </section>
  );
};

export default SelinuxCategorySection;
