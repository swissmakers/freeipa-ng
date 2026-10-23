import React from "react";
// PatternFly
import {
  Bullseye,
  Checkbox,
  EmptyState,
  EmptyStateVariant,
  Radio,
  Skeleton,
  Spinner,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { CheckIcon, MinusIcon, SearchIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// Utils
import {
  detailPathOf,
  HbacTestObject,
  IpaEntry,
} from "src/utils/hbacTestUtils";
// i18n
import { useTranslation } from "src/i18n";

export interface HbacTestColumn {
  key: string;
  label: string;
  render: (pkey: string, entry: IpaEntry | undefined) => React.ReactNode;
  /** Shown from the primary key alone (no placeholder while loading). */
  isKey?: boolean;
}

/** Status cell (legacy boolean_status formatter): icon + Enabled/Disabled. */
export const HbacTestStatus = ({ enabled }: { enabled: boolean }) => {
  const { t } = useTranslation("hbactest");
  return enabled ? (
    <>
      <CheckIcon className="pf-v6-u-mr-xs" aria-hidden />
      {t("common:labels.enabled")}
    </>
  ) : (
    <>
      <MinusIcon className="pf-v6-u-mr-xs" aria-hidden />
      {t("common:labels.disabled")}
    </>
  );
};

/** Primary key cell: link to the entry's page (legacy column.link). */
export const HbacTestPkeyLink = (props: {
  object: HbacTestObject;
  pkey: string;
}) => <Link to={detailPathOf(props.object, props.pkey)}>{props.pkey}</Link>;

interface PropsToTable {
  /** data-cy prefix, e.g. "hbac-test-user" (table: "<prefix>-table"). */
  dataCy: string;
  ariaLabel: string;
  columns: HbacTestColumn[];
  /** Primary keys of the shown page. */
  pageKeys: string[];
  entries: Record<string, IpaEntry>;
  /** The search runs: the primary keys are not known yet. */
  isLoading: boolean;
  /** The entries of the page are read (cells show placeholders). */
  isLoadingEntries?: boolean;
  /** Radio: one value (user, host, service); checkbox: several (rules). */
  variant: "radio" | "checkbox";
  isSelected: (pkey: string) => boolean;
  onSelect: (pkeys: string[], isSelected: boolean) => void;
  /** Rows shown dimmed (disabled users, disabled rules). */
  isRowDimmed?: (entry: IpaEntry | undefined) => boolean;
}

/**
 * Selectable list of a wizard step (legacy hbactest table facets). Each row
 * has the primary key as id (`tr#<pkey>`) like the other tables of the UI.
 */
const HbacTestTable = (props: PropsToTable) => {
  const { t } = useTranslation("hbactest");
  const colSpan = props.columns.length + 1;
  const allSelected =
    props.pageKeys.length > 0 && props.pageKeys.every(props.isSelected);

  let body: React.ReactNode;
  if (props.isLoading) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <Bullseye>
            <Spinner size="lg" aria-label={t("tables.loading")} />
          </Bullseye>
        </Td>
      </Tr>
    );
  } else if (props.pageKeys.length === 0) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <EmptyState
            variant={EmptyStateVariant.xs}
            titleText={t("tables.empty")}
            headingLevel="h3"
            icon={SearchIcon}
            data-cy={props.dataCy + "-empty"}
          />
        </Td>
      </Tr>
    );
  } else {
    body = props.pageKeys.map((pkey, rowIndex) => {
      const entry = props.entries[pkey];
      const isSelected = props.isSelected(pkey);
      const selectId = `${props.dataCy}-select-${rowIndex}`;
      const label = t("selection.selectRow", { name: pkey });
      return (
        <Tr
          key={pkey}
          id={pkey}
          data-cy={`${props.dataCy}-row-${pkey}`}
          isRowSelected={isSelected}
          className={
            props.isRowDimmed?.(entry) ? "pf-v6-u-text-color-subtle" : undefined
          }
        >
          <Td className="pf-v6-c-table__check">
            {props.variant === "radio" ? (
              <Radio
                id={selectId}
                data-cy={`${props.dataCy}-radio-${pkey}`}
                name={props.dataCy + "-select"}
                aria-label={label}
                isChecked={isSelected}
                onChange={() => props.onSelect([pkey], true)}
              />
            ) : (
              <Checkbox
                id={selectId}
                data-cy={`${props.dataCy}-checkbox-${pkey}`}
                aria-label={label}
                isChecked={isSelected}
                onChange={(_event, checked) => props.onSelect([pkey], checked)}
              />
            )}
          </Td>
          {props.columns.map((column) => (
            <Td key={column.key} dataLabel={column.label}>
              {!column.isKey && !entry && props.isLoadingEntries ? (
                <Skeleton width="60%" screenreaderText={t("tables.loading")} />
              ) : (
                column.render(pkey, entry)
              )}
            </Td>
          ))}
        </Tr>
      );
    });
  }

  return (
    <Table
      aria-label={props.ariaLabel}
      variant="compact"
      id={props.dataCy + "-table"}
      data-cy={props.dataCy + "-table"}
    >
      <Thead>
        <Tr>
          {props.variant === "checkbox" ? (
            <Th className="pf-v6-c-table__check">
              <Checkbox
                id={props.dataCy + "-select-page"}
                aria-label={t("selection.selectPage")}
                isChecked={allSelected}
                isDisabled={props.isLoading || props.pageKeys.length === 0}
                onChange={(_event, checked) =>
                  props.onSelect(props.pageKeys, checked)
                }
              />
            </Th>
          ) : (
            <Th
              className="pf-v6-c-table__check"
              screenReaderText={t("common:actions.select")}
            />
          )}
          {props.columns.map((column) => (
            <Th key={column.key} modifier="wrap">
              {column.label}
            </Th>
          ))}
        </Tr>
      </Thead>
      <Tbody>{body}</Tbody>
    </Table>
  );
};

export default HbacTestTable;
