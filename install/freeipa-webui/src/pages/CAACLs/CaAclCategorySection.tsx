import React from "react";
// PatternFly
import {
  Alert,
  Content,
  ContentVariants,
  Flex,
  FlexItem,
  Label,
  Tab,
  Tabs,
  TabTitleText,
  Title,
  ToggleGroup,
  ToggleGroupItem,
} from "@patternfly/react-core";
// Components
import CaAclMemberTable from "./CaAclMemberTable";
// Utils
import {
  CaAcl,
  CaAclCategory,
  canWrite,
  MEMBER_TYPES,
  MEMBER_TYPES_OF_CATEGORY,
  memberCountOfCategory,
} from "src/utils/caAclUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToCategorySection {
  acl: CaAcl;
  category: CaAclCategory;
  title: string;
  anyLabel: string;
  specifiedLabel: string;
  /** Text shown below the toggle (e.g. the default CA note). */
  note?: string;
  /** Category value of the form ("all" or ""). */
  value: string;
  onChange: (value: string) => void;
  headingLevel?: "h2" | "h3";
}

/**
 * One dimension of a CA ACL (legacy rule_details_widget): "any" vs.
 * "specified" plus the member tables of the specified entries.
 */
const CaAclCategorySection = (props: PropsToCategorySection) => {
  const { t } = useTranslation("caacl");
  const types = MEMBER_TYPES_OF_CATEGORY[props.category];
  const [activeTab, setActiveTab] = React.useState<string | number>(types[0]);

  const original = props.acl[props.category];
  const isAll = props.value === "all";
  const canEditCategory = canWrite(
    props.acl.attributelevelrights,
    props.category
  );
  const memberCount = memberCountOfCategory(props.acl, props.category);
  const dataCy = `ca-acls-tab-settings-toggle-group-${props.category}`;

  const table = (type: (typeof types)[number]) => (
    <CaAclMemberTable
      cn={props.acl.cn}
      type={type}
      members={props.acl[MEMBER_TYPES[type].attribute]}
      unsetCategory={original === "all"}
      canEdit={canWrite(
        props.acl.attributelevelrights,
        MEMBER_TYPES[type].ldapAttribute
      )}
    />
  );

  return (
    <section
      id={props.category}
      aria-labelledby={props.category + "-title"}
      className="pf-v6-u-mt-lg"
      data-cy={"ca-acls-section-" + props.category}
    >
      <Flex
        alignItems={{ default: "alignItemsCenter" }}
        spaceItems={{ default: "spaceItemsMd" }}
      >
        <FlexItem>
          <Title
            headingLevel={props.headingLevel ?? "h2"}
            id={props.category + "-title"}
          >
            {props.title}
          </Title>
        </FlexItem>
        <FlexItem>
          <ToggleGroup
            isCompact
            aria-label={t("categories.toggleAriaLabel", {
              section: props.title,
            })}
          >
            <ToggleGroupItem
              data-cy={dataCy + "-all"}
              buttonId={props.category + "-all"}
              text={props.anyLabel}
              isSelected={isAll}
              isDisabled={!canEditCategory}
              onChange={() => props.onChange("all")}
            />
            <ToggleGroupItem
              data-cy={dataCy + "-specified"}
              buttonId={props.category + "-specified"}
              text={props.specifiedLabel}
              isSelected={!isAll}
              isDisabled={!canEditCategory}
              onChange={() => props.onChange("")}
            />
          </ToggleGroup>
        </FlexItem>
      </Flex>
      {props.note && (
        <Content
          component={ContentVariants.small}
          className="pf-v6-u-mt-xs"
          data-cy={"ca-acls-note-" + props.category}
        >
          {props.note}
        </Content>
      )}
      {isAll ? (
        original !== "all" && memberCount > 0 ? (
          <Alert
            variant="warning"
            isInline
            isPlain
            className="pf-v6-u-mt-sm"
            title={t("categories.clearWarning", { count: memberCount })}
            data-cy={"ca-acls-clear-warning-" + props.category}
          />
        ) : (
          <Content component={ContentVariants.p} className="pf-v6-u-mt-sm">
            {t("categories.allSelected")}
          </Content>
        )
      ) : types.length === 1 ? (
        table(types[0])
      ) : (
        <Tabs
          activeKey={activeTab}
          onSelect={(_event, key) => setActiveTab(key)}
          aria-label={props.title}
          className="pf-v6-u-mt-sm"
          mountOnEnter
          unmountOnExit
        >
          {types.map((type) => (
            <Tab
              key={type}
              eventKey={type}
              data-cy={"ca-acls-tab-settings-tab-" + type}
              title={
                <TabTitleText>
                  {t(`memberTypes.${type}`)}{" "}
                  <Label isCompact>
                    {props.acl[MEMBER_TYPES[type].attribute].length}
                  </Label>
                </TabTitleText>
              }
            >
              {table(type)}
            </Tab>
          ))}
        </Tabs>
      )}
    </section>
  );
};

export default CaAclCategorySection;
