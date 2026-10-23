import React from "react";
// PatternFly
import {
  Content,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
} from "@patternfly/react-core";
// Utils
import { IpaEntry, isCategoryAll, stringList } from "src/utils/hbacTestUtils";
// i18n
import { KeyOf, useTranslation } from "src/i18n";

interface MemberPart {
  attr: string;
  labelKey: KeyOf<"hbactest">;
}

interface Section {
  id: string;
  termKey: KeyOf<"hbactest">;
  category: string;
  anyKey: KeyOf<"hbactest">;
  noneKey: KeyOf<"hbactest">;
  members: MemberPart[];
}

/** The who / accessing / via service sections of an HBAC rule. */
const SECTIONS: Section[] = [
  {
    id: "who",
    termKey: "details.who",
    category: "usercategory",
    anyKey: "details.anyone",
    noneKey: "details.nobody",
    members: [
      { attr: "memberuser_user", labelKey: "details.users" },
      { attr: "memberuser_group", labelKey: "details.userGroups" },
    ],
  },
  {
    id: "accessing",
    termKey: "details.accessing",
    category: "hostcategory",
    anyKey: "details.anyHost",
    noneKey: "details.noHost",
    members: [
      { attr: "memberhost_host", labelKey: "details.hosts" },
      { attr: "memberhost_hostgroup", labelKey: "details.hostGroups" },
    ],
  },
  {
    id: "via-service",
    termKey: "details.viaService",
    category: "servicecategory",
    anyKey: "details.anyService",
    noneKey: "details.noService",
    members: [
      { attr: "memberservice_hbacsvc", labelKey: "details.services" },
      {
        attr: "memberservice_hbacsvcgroup",
        labelKey: "details.serviceGroups",
      },
    ],
  },
];

interface PropsToRuleDetails {
  name: string;
  /** hbacrule_show result (with members), undefined if not available. */
  entry: IpaEntry | undefined;
}

/** Expanded row of the result table: to whom and where the rule applies. */
const HbacTestRuleDetails = (props: PropsToRuleDetails) => {
  const { t } = useTranslation("hbactest");
  const dataCy = "hbac-test-details-" + props.name;

  if (!props.entry) {
    return (
      <Content component="p" data-cy={dataCy}>
        {t("details.unavailable")}
      </Content>
    );
  }

  return (
    <DescriptionList isHorizontal isCompact data-cy={dataCy}>
      {SECTIONS.map((section) => {
        const lines = isCategoryAll(props.entry, section.category)
          ? [t(section.anyKey)]
          : section.members
              .map((part) => ({
                part,
                names: stringList(props.entry, part.attr),
              }))
              .filter(({ names }) => names.length > 0)
              .map(({ part, names }) =>
                t(part.labelKey, { names: names.join(", ") })
              );
        return (
          <DescriptionListGroup key={section.id}>
            <DescriptionListTerm>{t(section.termKey)}</DescriptionListTerm>
            <DescriptionListDescription data-cy={`${dataCy}-${section.id}`}>
              {lines.length === 0
                ? t(section.noneKey)
                : lines.map((line) => <div key={line}>{line}</div>)}
            </DescriptionListDescription>
          </DescriptionListGroup>
        );
      })}
    </DescriptionList>
  );
};

export default HbacTestRuleDetails;
