import React from "react";
// PatternFly
import {
  Button,
  EmptyState,
  EmptyStateBody,
  EmptyStateVariant,
  Icon,
  Skeleton,
} from "@patternfly/react-core";
import {
  ExpandableRowContent,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@patternfly/react-table";
import {
  AngleDownIcon,
  CheckCircleIcon,
  SearchIcon,
  TimesCircleIcon,
} from "@patternfly/react-icons";
// Components
import { HbacTestPkeyLink, HbacTestStatus } from "./HbacTestTable";
import HbacTestRuleDetails from "./HbacTestRuleDetails";
// RPC
import { useHbactestShowEntriesQuery } from "src/services/rpcHbacTest";
// Utils
import {
  firstString,
  HbacTestResultRow,
  isTrueValue,
} from "src/utils/hbacTestUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToResultsTable {
  /** Rows of the shown page. */
  rows: HbacTestResultRow[];
}

/**
 * Rules evaluated by the test (legacy run_test facet): name, matched,
 * status and description, plus expandable details of each rule.
 */
const HbacTestResultsTable = (props: PropsToResultsTable) => {
  const { t } = useTranslation("hbactest");
  const names = props.rows.map((row) => row.name);
  const details = useHbactestShowEntriesQuery(
    { object: "hbacrule", keys: names, withMembers: true },
    { skip: names.length === 0 }
  );
  // entries are looked up by name: keep showing the last answer while the
  // rows of a new page / filter are read (no spinner flicker)
  const entries = details.data?.entries ?? {};
  const [expanded, setExpanded] = React.useState<string[]>([]);
  const isExpanded = (name: string) => expanded.includes(name);
  const toggle = (name: string) =>
    setExpanded((prev) =>
      prev.includes(name) ? prev.filter((n) => n !== name) : [...prev, name]
    );

  const columns = {
    rule: t("columns.rule"),
    matched: t("columns.matched"),
    status: t("columns.status"),
    description: t("columns.description"),
  };
  const colSpan = 5;
  // details are read after the names are known
  const placeholder = details.isFetching ? (
    <Skeleton width="60%" screenreaderText={t("tables.loading")} />
  ) : null;

  let body: React.ReactNode;
  if (props.rows.length === 0) {
    body = (
      <Tbody>
        <Tr>
          <Td colSpan={colSpan}>
            <EmptyState
              variant={EmptyStateVariant.xs}
              titleText={t("run.noRules")}
              headingLevel="h3"
              icon={SearchIcon}
              data-cy="hbac-test-results-empty"
            >
              <EmptyStateBody>{t("run.noRulesBody")}</EmptyStateBody>
            </EmptyState>
          </Td>
        </Tr>
      </Tbody>
    );
  } else {
    body = props.rows.map((row, rowIndex) => {
      const entry = entries[row.name];
      const open = isExpanded(row.name);
      const detailsId = `hbac-test-results-details-${rowIndex}`;
      const enabled = entry ? isTrueValue(entry.ipaenabledflag) : true;
      return (
        <Tbody key={row.name} isExpanded={open}>
          <Tr
            id={row.name}
            data-cy={"hbac-test-results-row-" + row.name}
            className={enabled ? undefined : "pf-v6-u-text-color-subtle"}
          >
            <Td className="pf-v6-c-table__toggle">
              <Button
                variant="plain"
                size="sm"
                className={open ? "pf-m-expanded" : undefined}
                aria-label={t("run.expandRow", { name: row.name })}
                aria-expanded={open}
                aria-controls={detailsId}
                data-cy={"hbac-test-results-toggle-" + row.name}
                onClick={() => toggle(row.name)}
                icon={
                  <div className="pf-v6-c-table__toggle-icon">
                    <AngleDownIcon />
                  </div>
                }
              />
            </Td>
            <Td dataLabel={columns.rule}>
              <HbacTestPkeyLink object="hbacrule" pkey={row.name} />
            </Td>
            <Td dataLabel={columns.matched} data-cy="hbac-test-results-matched">
              {row.matched ? (
                <>
                  <Icon status="success" isInline className="pf-v6-u-mr-xs">
                    <CheckCircleIcon aria-hidden />
                  </Icon>
                  {t("run.matchedYes")}
                </>
              ) : (
                <>
                  <Icon isInline className="pf-v6-u-mr-xs">
                    <TimesCircleIcon aria-hidden />
                  </Icon>
                  {t("run.matchedNo")}
                </>
              )}
            </Td>
            <Td dataLabel={columns.status}>
              {entry ? <HbacTestStatus enabled={enabled} /> : placeholder}
            </Td>
            <Td dataLabel={columns.description}>
              {entry ? firstString(entry, "description") : placeholder}
            </Td>
          </Tr>
          <Tr isExpanded={open} id={detailsId}>
            <Td />
            <Td colSpan={colSpan - 1}>
              {open && (
                <ExpandableRowContent>
                  <HbacTestRuleDetails name={row.name} entry={entry} />
                </ExpandableRowContent>
              )}
            </Td>
          </Tr>
        </Tbody>
      );
    });
  }

  return (
    <Table
      aria-label={t("tables.results")}
      variant="compact"
      id="hbac-test-results-table"
      data-cy="hbac-test-results-table"
    >
      <Thead>
        <Tr>
          <Th screenReaderText={t("run.detailsColumn")} />
          <Th modifier="wrap">{columns.rule}</Th>
          <Th modifier="wrap">{columns.matched}</Th>
          <Th modifier="wrap">{columns.status}</Th>
          <Th modifier="wrap">{columns.description}</Th>
        </Tr>
      </Thead>
      {body}
    </Table>
  );
};

export default HbacTestResultsTable;
