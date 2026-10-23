/**
 * Compact table of the topology pages (suffixes, segments): translated
 * labels, optional checkbox/radio selection, a link in the first column and
 * the `tr[id]` / `table-row-<id>-<key>` conventions of the Cypress steps.
 */
import React from "react";
// PatternFly
import {
  Bullseye,
  Checkbox,
  EmptyState,
  EmptyStateBody,
  EmptyStateVariant,
  Radio,
  Spinner,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { SearchIcon } from "@patternfly/react-icons";
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";

interface TopologyTableColumn<T> {
  key: string;
  title: string;
  render?: (row: T) => React.ReactNode;
}

interface TopologyTableSelection<T> {
  variant: "checkbox" | "radio";
  isSelected: (row: T) => boolean;
  onSelect: (row: T, isSelected: boolean) => void;
  /** Checkbox tables: select or clear all shown rows. */
  onSelectAll?: (isSelected: boolean) => void;
}

interface TopologyTableProps<T> {
  /** data-cy and id of the table. */
  dataCy: string;
  ariaLabel: string;
  columns: TopologyTableColumn<T>[];
  rows: T[];
  getRowId: (row: T) => string;
  /** Accessible name of a row (selection labels). */
  getRowLabel?: (row: T) => string;
  isLoading: boolean;
  /** Link target of the first column. */
  getRowLink?: (row: T) => string;
  selection?: TopologyTableSelection<T>;
  isRowHighlighted?: (row: T) => boolean;
  emptyBody?: string;
}

const TopologyTable = <T,>(props: TopologyTableProps<T>) => {
  const { t } = useTranslation("topology-replication");
  const selection = props.selection;
  const colSpan = props.columns.length + (selection ? 1 : 0);
  const allSelected =
    props.rows.length > 0 &&
    !!selection &&
    props.rows.every((row) => selection.isSelected(row));

  const cellValue = (row: T, column: TopologyTableColumn<T>) =>
    column.render
      ? column.render(row)
      : String((row as Record<string, unknown>)[column.key] ?? "");

  let body: React.ReactNode;
  if (props.isLoading) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <Bullseye>
            <Spinner size="lg" aria-label={t("common:labels.loading")} />
          </Bullseye>
        </Td>
      </Tr>
    );
  } else if (props.rows.length === 0) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <Bullseye>
            <EmptyState
              headingLevel="h2"
              icon={SearchIcon}
              titleText={t("common:messages.noResults")}
              variant={EmptyStateVariant.sm}
              data-cy={props.dataCy + "-empty"}
            >
              {props.emptyBody && (
                <EmptyStateBody>{props.emptyBody}</EmptyStateBody>
              )}
            </EmptyState>
          </Bullseye>
        </Td>
      </Tr>
    );
  } else {
    body = props.rows.map((row, rowIndex) => {
      const id = props.getRowId(row);
      const label = props.getRowLabel ? props.getRowLabel(row) : id;
      return (
        <Tr key={id} id={id} isRowSelected={props.isRowHighlighted?.(row)}>
          {selection && (
            <Td className="pf-v6-c-table__check">
              {selection.variant === "checkbox" ? (
                <Checkbox
                  id={`${props.dataCy}-select-${rowIndex}`}
                  data-cy={`${props.dataCy}-checkbox-${id}`}
                  isChecked={selection.isSelected(row)}
                  onChange={(_event, checked) =>
                    selection.onSelect(row, checked)
                  }
                  aria-label={t("table.selectRow", { name: label })}
                />
              ) : (
                <Radio
                  id={`${props.dataCy}-select-${rowIndex}`}
                  data-cy={`${props.dataCy}-radio-${id}`}
                  name={`${props.dataCy}-select`}
                  isChecked={selection.isSelected(row)}
                  onChange={() => selection.onSelect(row, true)}
                  aria-label={t("table.selectRow", { name: label })}
                />
              )}
            </Td>
          )}
          {props.columns.map((column, idx) => (
            <Td
              key={column.key}
              dataLabel={column.title}
              data-label={column.key}
              data-cy={`table-row-${id}-${column.key}`}
            >
              {idx === 0 && props.getRowLink ? (
                <Link to={props.getRowLink(row)}>{cellValue(row, column)}</Link>
              ) : (
                cellValue(row, column)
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
      id={props.dataCy}
      data-cy={props.dataCy}
      isStickyHeader
    >
      <Thead>
        <Tr>
          {selection &&
            (selection.variant === "checkbox" && selection.onSelectAll ? (
              <Th className="pf-v6-c-table__check">
                <Checkbox
                  id={`${props.dataCy}-select-all`}
                  isChecked={allSelected}
                  isDisabled={props.rows.length === 0}
                  onChange={(_event, checked) =>
                    selection.onSelectAll?.(checked)
                  }
                  aria-label={t("table.selectAll")}
                />
              </Th>
            ) : (
              <Th screenReaderText={t("table.selection")} />
            ))}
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
