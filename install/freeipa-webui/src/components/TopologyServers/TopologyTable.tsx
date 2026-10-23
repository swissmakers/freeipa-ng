import React from "react";
// PatternFly
import {
  Bullseye,
  Checkbox,
  EmptyState,
  EmptyStateBody,
  Spinner,
} from "@patternfly/react-core";
import { SearchIcon } from "@patternfly/react-icons";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
// i18n
import { useTranslation } from "src/i18n";

export interface TopologyTableColumn<T> {
  /** IPA attribute (or other stable id) of the column; used for data-cy. */
  key: string;
  /** Translated column title. */
  title: string;
  /** Cell content; default: the value of `key` (arrays joined). */
  render?: (row: T) => React.ReactNode;
}

interface TopologyTableSelection {
  /** Keys of the selected rows. */
  selected: string[];
  onChange: (selected: string[]) => void;
}

interface TopologyTableProps<T> {
  /** Accessible name of the table. */
  ariaLabel: string;
  dataCy: string;
  rows: T[];
  rowKey: (row: T) => string;
  columns: TopologyTableColumn<T>[];
  isLoading?: boolean;
  /** Text shown when there are no rows. */
  emptyText: string;
  /** Checkbox selection (omit for read-only tables). */
  selection?: TopologyTableSelection;
}

const defaultCell = (row: unknown, key: string): React.ReactNode => {
  const value = (row as Record<string, unknown>)[key];
  if (Array.isArray(value)) return value.join(", ");
  if (value === undefined || value === null) return "";
  return String(value);
};

/**
 * Table of the topology-servers pages. Same DOM conventions as the shared
 * MainTable (`tr[id=<key>]`, row checkboxes, `data-cy="table-row-<key>-<attr>"`)
 * so the common Cypress steps work, but translated labels and theme tokens
 * only (MainTable hard-codes English labels and black text).
 */
const TopologyTable = <T,>(props: TopologyTableProps<T>) => {
  const { t } = useTranslation("topology-servers");
  const keys = props.rows.map(props.rowKey);
  const selected = props.selection?.selected ?? [];
  const allSelected =
    keys.length > 0 && keys.every((key) => selected.includes(key));
  const colSpan = props.columns.length + (props.selection ? 1 : 0);

  const toggleRow = (key: string, checked: boolean) => {
    if (!props.selection) return;
    const next = checked
      ? [...selected.filter((k) => k !== key), key]
      : selected.filter((k) => k !== key);
    props.selection.onChange(next);
  };

  const toggleAll = (checked: boolean) => {
    if (!props.selection) return;
    const others = selected.filter((k) => !keys.includes(k));
    props.selection.onChange(checked ? [...others, ...keys] : others);
  };

  let body: React.ReactNode;
  if (props.isLoading) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <Bullseye>
            <Spinner size="lg" aria-label={t("table.loading")} />
          </Bullseye>
        </Td>
      </Tr>
    );
  } else if (props.rows.length === 0) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <EmptyState
            headingLevel="h2"
            titleText={props.emptyText}
            icon={SearchIcon}
            variant="sm"
            data-cy={props.dataCy + "-empty"}
          >
            <EmptyStateBody>{t("table.emptyHint")}</EmptyStateBody>
          </EmptyState>
        </Td>
      </Tr>
    );
  } else {
    body = props.rows.map((row, rowIndex) => {
      const key = keys[rowIndex];
      return (
        <Tr key={key} id={key} aria-label={key}>
          {props.selection && (
            <Td className="pf-v6-c-table__check">
              <Checkbox
                id={`${props.dataCy}-check-${rowIndex}`}
                aria-label={t("table.selectRow", { name: key })}
                isChecked={selected.includes(key)}
                onChange={(_event, checked) => toggleRow(key, checked)}
              />
            </Td>
          )}
          {props.columns.map((column) => (
            <Td
              key={column.key}
              dataLabel={column.title}
              data-cy={`table-row-${key}-${column.key}`}
            >
              {column.render
                ? column.render(row)
                : defaultCell(row, column.key)}
            </Td>
          ))}
        </Tr>
      );
    });
  }

  return (
    <Table
      aria-label={props.ariaLabel}
      data-cy={props.dataCy}
      variant="compact"
    >
      <Thead>
        <Tr>
          {props.selection && (
            <Th
              className="pf-v6-c-table__check"
              aria-label={t("table.selectAll")}
            >
              <Checkbox
                id={`${props.dataCy}-check-all`}
                aria-label={t("table.selectAll")}
                isChecked={allSelected}
                isDisabled={keys.length === 0 || props.isLoading}
                onChange={(_event, checked) => toggleAll(checked)}
              />
            </Th>
          )}
          {props.columns.map((column) => (
            <Th key={column.key} modifier="wrap">
              {column.title}
            </Th>
          ))}
        </Tr>
      </Thead>
      <Tbody>{body}</Tbody>
    </Table>
  );
};

export default TopologyTable;
