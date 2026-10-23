import React from "react";
// PatternFly
import {
  Badge,
  Bullseye,
  Button,
  EmptyState,
  EmptyStateBody,
  Skeleton,
  Tab,
  TabTitleText,
  Tabs,
  ToggleGroup,
  ToggleGroupItem,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { ExclamationCircleIcon } from "@patternfly/react-icons";
// React Router
import { useNavigate } from "react-router";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// RPC
import {
  useSelfServiceSubidFindQuery,
  useSelfServiceUserMembershipsQuery,
} from "src/services/rpcSelfService";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  MEMBERSHIP_RELATIONS,
  MembershipRelation,
  membershipTabOf,
} from "src/utils/selfServiceUtils";

interface PropsToSelfServiceUserMemberOf {
  uid: string;
  /** Route segment after "memberof_" ("group", "netgroup", ...). */
  memberof?: string;
}

type Direction = "direct" | "indirect";

const RELATION_LABEL_KEYS = {
  group: "nav:items.user-groups",
  netgroup: "nav:items.netgroups",
  role: "nav:items.roles",
  hbacrule: "nav:items.hbac-rules",
  sudorule: "nav:items.sudo-rules",
  subid: "nav:items.subordinate-ids",
} as const;

/**
 * "Is a member of" of a user in the self-service profile. Legacy makes the
 * user association facets read-only and without links in self-service
 * (user.js:765 `association_facet_ss_pre_op`): the lists show the direct
 * or indirect memberships, nothing can be added or removed, and the
 * memberships do not link to admin pages.
 */
const SelfServiceUserMemberOf = (props: PropsToSelfServiceUserMemberOf) => {
  const { t } = useTranslation("self-service");
  const navigate = useNavigate();
  useUpdateRoute({ pathname: "active-users", noBreadcrumb: true });

  const tab = membershipTabOf(props.memberof);
  const [direction, setDirection] = React.useState<Direction>("direct");

  const memberships = useSelfServiceUserMembershipsQuery(props.uid);
  const subids = useSelfServiceSubidFindQuery(props.uid, {
    skip: tab !== "subid",
  });

  const countOf = (relation: MembershipRelation) => {
    const data = memberships.data?.[relation];
    if (!data) return 0;
    return data.direct.length + data.indirect.length;
  };

  const onSelectTab = (key: string | number) => {
    navigate(
      "/active-users/" + encodeURIComponent(props.uid) + "/memberof_" + key
    );
  };

  const refresh = () => {
    memberships.refetch();
    if (tab === "subid") subids.refetch();
  };

  const loadingRows = (columns: number) =>
    [0, 1, 2].map((i) => (
      <Tr key={"skeleton-" + i}>
        <Td colSpan={columns}>
          <Skeleton screenreaderText={t("common:labels.loading")} />
        </Td>
      </Tr>
    ));

  const messageRow = (
    columns: number,
    title: string,
    body: string,
    isError = false
  ) => (
    <Tr>
      <Td colSpan={columns}>
        <Bullseye>
          <EmptyState
            headingLevel="h3"
            titleText={title}
            icon={isError ? ExclamationCircleIcon : undefined}
            status={isError ? "danger" : undefined}
            variant="sm"
            data-cy="memberof-table-empty"
          >
            <EmptyStateBody>{body}</EmptyStateBody>
          </EmptyState>
        </Bullseye>
      </Td>
    </Tr>
  );

  const relationTable = (relation: MembershipRelation) => {
    const names = memberships.data?.[relation][direction] ?? [];
    const label = t(RELATION_LABEL_KEYS[relation]);
    let body: React.ReactNode;
    if (memberships.isFetching) {
      body = loadingRows(1);
    } else if (memberships.isError) {
      body = messageRow(
        1,
        t("memberOf.loadFailed"),
        describeError(memberships.error),
        true
      );
    } else if (names.length === 0) {
      body = messageRow(
        1,
        t("memberOf.emptyTitle"),
        direction === "direct"
          ? t("memberOf.emptyDirect")
          : t("memberOf.emptyIndirect")
      );
    } else {
      body = names.map((name) => (
        <Tr key={name} id={name}>
          <Td dataLabel={t("common:labels.name")}>{name}</Td>
        </Tr>
      ));
    }
    return (
      <>
        <Toolbar>
          <ToolbarContent>
            <ToolbarItem>
              <ToggleGroup aria-label={t("memberOf.directionLabel")}>
                <ToggleGroupItem
                  text={t("memberOf.direct")}
                  buttonId={`memberof-${relation}-direct`}
                  data-cy="memberof-button-direct"
                  isSelected={direction === "direct"}
                  onChange={() => setDirection("direct")}
                />
                <ToggleGroupItem
                  text={t("memberOf.indirect")}
                  buttonId={`memberof-${relation}-indirect`}
                  data-cy="memberof-button-indirect"
                  isSelected={direction === "indirect"}
                  onChange={() => setDirection("indirect")}
                />
              </ToggleGroup>
            </ToolbarItem>
            <ToolbarItem>
              <Button
                variant="secondary"
                size="sm"
                data-cy="memberof-button-refresh"
                onClick={refresh}
                isDisabled={memberships.isFetching}
              >
                {t("common:actions.refresh")}
              </Button>
            </ToolbarItem>
          </ToolbarContent>
        </Toolbar>
        <Table
          aria-label={t("memberOf.tableAria", { relation: label })}
          id={`memberof-${relation}-table`}
          variant="compact"
          borders
        >
          <Thead>
            <Tr>
              <Th>{t("common:labels.name")}</Th>
            </Tr>
          </Thead>
          <Tbody>{body}</Tbody>
        </Table>
      </>
    );
  };

  const subidTable = () => {
    const rows = subids.data ?? [];
    const columns = 5;
    let body: React.ReactNode;
    if (subids.isFetching) {
      body = loadingRows(columns);
    } else if (subids.isError) {
      body = messageRow(
        columns,
        t("memberOf.loadFailed"),
        describeError(subids.error),
        true
      );
    } else if (rows.length === 0) {
      body = messageRow(
        columns,
        t("memberOf.emptyTitle"),
        t("memberOf.emptySubids")
      );
    } else {
      body = rows.map((subid) => (
        <Tr key={subid.ipauniqueid} id={subid.ipauniqueid}>
          <Td dataLabel={t("memberOf.subid.id")}>{subid.ipauniqueid}</Td>
          <Td dataLabel={t("memberOf.subid.uidStart")}>
            {subid.ipasubuidnumber}
          </Td>
          <Td dataLabel={t("memberOf.subid.uidCount")}>
            {subid.ipasubuidcount}
          </Td>
          <Td dataLabel={t("memberOf.subid.gidStart")}>
            {subid.ipasubgidnumber}
          </Td>
          <Td dataLabel={t("memberOf.subid.gidCount")}>
            {subid.ipasubgidcount}
          </Td>
        </Tr>
      ));
    }
    return (
      <>
        <Toolbar>
          <ToolbarContent>
            <ToolbarItem>
              <Button
                variant="secondary"
                size="sm"
                data-cy="memberof-button-refresh"
                onClick={refresh}
                isDisabled={subids.isFetching}
              >
                {t("common:actions.refresh")}
              </Button>
            </ToolbarItem>
          </ToolbarContent>
        </Toolbar>
        <Table
          aria-label={t("memberOf.tableAria", {
            relation: t(RELATION_LABEL_KEYS.subid),
          })}
          id="memberof-subid-table"
          variant="compact"
          borders
        >
          <Thead>
            <Tr>
              <Th>{t("memberOf.subid.id")}</Th>
              <Th>{t("memberOf.subid.uidStart")}</Th>
              <Th>{t("memberOf.subid.uidCount")}</Th>
              <Th>{t("memberOf.subid.gidStart")}</Th>
              <Th>{t("memberOf.subid.gidCount")}</Th>
            </Tr>
          </Thead>
          <Tbody>{body}</Tbody>
        </Table>
      </>
    );
  };

  return (
    <TabLayout id="memberof-details">
      <Tabs
        activeKey={tab}
        onSelect={(_event, key) => onSelectTab(key)}
        isBox={false}
        mountOnEnter
        unmountOnExit
        aria-label={t("memberOf.tabsLabel")}
      >
        {[
          ...MEMBERSHIP_RELATIONS.map((relation) => (
            <Tab
              key={relation}
              eventKey={relation}
              data-cy={`user-memberof-tab-${relation}`}
              title={
                <TabTitleText>
                  {t(RELATION_LABEL_KEYS[relation])}{" "}
                  <Badge isRead>{countOf(relation)}</Badge>
                </TabTitleText>
              }
            >
              {relationTable(relation)}
            </Tab>
          )),
          <Tab
            key="subid"
            eventKey="subid"
            data-cy="user-memberof-tab-subid"
            title={<TabTitleText>{t(RELATION_LABEL_KEYS.subid)}</TabTitleText>}
          >
            {subidTable()}
          </Tab>,
        ]}
      </Tabs>
    </TabLayout>
  );
};

export default SelfServiceUserMemberOf;
