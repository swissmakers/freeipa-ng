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
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";

export interface EntryTableColumn<T> {
  /** Attribute name (stable, used for data-cy). */
  key: string;
  /** Translated column title. */
  label: string;
  render: (entry: T) => React.ReactNode;
}

interface EntryTableProps<T> {
  /** e.g. "certificate-authorities" (table: `<dataCy>-table`). */
  dataCy: string;
  ariaLabel: string;
  entries: T[];
  pkOf: (entry: T) => string;
  columns: EntryTableColumn<T>[];
  /** Link of the first column (details page). */
  linkTo: (entry: T) => string;
  isLoading: boolean;
  emptyText: string;
  selected: string[];
  onSelect: (names: string[], isSelected: boolean) => void;
  isSelectable?: (entry: T) => boolean;
}

// PatternFly's check cell (the built-in `select` prop has English labels)
const CHECK_CELL = "pf-v6-c-table__check";

/**
 * List table of the cas-profiles pages: selectable rows, link to the
 * details page, translated headers and states, theme-aware colours.
 * Rows keep the conventions of the shared Cypress steps (`tr[id=<pk>]`
 * with a checkbox) and every cell has `data-cy="table-row-<pk>-<key>"`.
 */
const EntryTable = <T,>(props: EntryTableProps<T>) => {
  const { t } = useTranslation("cas-profiles");
  const isSelectable = props.isSelectable ?? (() => true);

  const selectable = props.entries.filter(isSelectable).map(props.pkOf);
  const allSelected =
    selectable.length > 0 &&
    selectable.every((pk) => props.selected.indexOf(pk) !== -1);

  const header = (
    <Thead>
      <Tr>
        <Th className={CHECK_CELL}>
          <Checkbox
            id={`${props.dataCy}-select-all`}
            data-cy={`${props.dataCy}-checkbox-select-all`}
            aria-label={t("table.selectAll")}
            isChecked={allSelected}
            isDisabled={selectable.length === 0 || props.isLoading}
            onChange={(_event, isChecked) =>
              props.onSelect(selectable, isChecked)
            }
          />
        </Th>
        {props.columns.map((column) => (
          <Th key={column.key} modifier="wrap">
            {column.label}
          </Th>
        ))}
      </Tr>
    </Thead>
  );

  let body: React.ReactNode;
  if (props.isLoading) {
    body = (
      <Tr>
        <Td colSpan={props.columns.length + 1}>
          <Bullseye>
            <Spinner size="lg" aria-label={t("common:labels.loading")} />
          </Bullseye>
        </Td>
      </Tr>
    );
  } else if (props.entries.length === 0) {
    body = (
      <Tr>
        <Td colSpan={props.columns.length + 1}>
          <EmptyState
            headingLevel="h2"
            titleText={t("common:messages.noResults")}
            icon={SearchIcon}
            variant="sm"
          >
            <EmptyStateBody>{props.emptyText}</EmptyStateBody>
          </EmptyState>
        </Td>
      </Tr>
    );
  } else {
    body = props.entries.map((entry, rowIndex) => {
      const pk = props.pkOf(entry);
      return (
        <Tr key={pk} id={pk} data-cy={`${props.dataCy}-row-${pk}`}>
          <Td className={CHECK_CELL}>
            <Checkbox
              id={`${props.dataCy}-select-${rowIndex}`}
              aria-label={t("table.selectRow", { name: pk })}
              isChecked={props.selected.indexOf(pk) !== -1}
              isDisabled={!isSelectable(entry)}
              onChange={(_event, isChecked) => props.onSelect([pk], isChecked)}
            />
          </Td>
          {props.columns.map((column, idx) => (
            <Td
              key={column.key}
              dataLabel={column.label}
              data-cy={`table-row-${pk}-${column.key}`}
            >
              {idx === 0 ? (
                <Link to={props.linkTo(entry)}>{column.render(entry)}</Link>
              ) : (
                column.render(entry)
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
      data-cy={`${props.dataCy}-table`}
      variant="compact"
      isStickyHeader
    >
      {header}
      <Tbody>{body}</Tbody>
    </Table>
  );
};

export default EntryTable;
