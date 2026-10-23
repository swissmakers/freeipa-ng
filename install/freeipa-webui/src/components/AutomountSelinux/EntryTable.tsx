import React from "react";
// PatternFly
import {
  Bullseye,
  Checkbox,
  EmptyState,
  Spinner,
} from "@patternfly/react-core";
import { SearchIcon } from "@patternfly/react-icons";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
// i18n
import { useTranslation } from "src/i18n";

export interface EntryColumn<T> {
  /** Attribute name (also `data-label` of the cells). */
  key: string;
  label: string;
  render: (entry: T) => React.ReactNode;
}

interface PropsToEntryTable<T> {
  tableId: string;
  ariaLabel: string;
  /** Entries of the current page. */
  entries: T[];
  rowId: (entry: T) => string;
  columns: EntryColumn<T>[];
  selectable: boolean;
  selected: string[];
  onSelectedChange: (ids: string[]) => void;
  isLoading: boolean;
  emptyText: string;
}

/**
 * Compact table of a nested search (automount maps and keys) with row
 * selection. Rows have `id` = row id (Cypress: `tr[id='<name>']`).
 */
const EntryTable = <T,>(props: PropsToEntryTable<T>) => {
  const { t } = useTranslation("automount-selinux");
  const ids = props.entries.map(props.rowId);
  const allSelected =
    ids.length > 0 && ids.every((id) => props.selected.includes(id));

  const toggleAll = (isSelecting: boolean) => {
    const others = props.selected.filter((id) => !ids.includes(id));
    props.onSelectedChange(isSelecting ? [...others, ...ids] : others);
  };

  const toggle = (id: string, isSelecting: boolean) => {
    const others = props.selected.filter((s) => s !== id);
    props.onSelectedChange(isSelecting ? [...others, id] : others);
  };

  const colSpan = props.columns.length + (props.selectable ? 1 : 0);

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
  } else if (props.entries.length === 0) {
    body = (
      <Tr>
        <Td colSpan={colSpan}>
          <EmptyState
            headingLevel="h2"
            titleText={props.emptyText}
            icon={SearchIcon}
            variant="sm"
            data-cy={props.tableId + "-empty"}
          />
        </Td>
      </Tr>
    );
  } else {
    body = props.entries.map((entry, rowIndex) => {
      const id = props.rowId(entry);
      return (
        <Tr key={id} id={id}>
          {props.selectable && (
            // own checkbox: PF's select column has a fixed English label
            <Td className="pf-v6-c-table__check">
              <Checkbox
                id={`${props.tableId}-select-${rowIndex}`}
                aria-label={t("table.selectRow", { name: id })}
                isChecked={props.selected.includes(id)}
                onChange={(_event, isSelecting) => toggle(id, isSelecting)}
              />
            </Td>
          )}
          {props.columns.map((column) => (
            <Td
              key={column.key}
              dataLabel={column.label}
              data-label={column.key}
              data-cy={`table-row-${id}-${column.key}`}
            >
              {column.render(entry)}
            </Td>
          ))}
        </Tr>
      );
    });
  }

  return (
    <Table
      id={props.tableId}
      data-cy={props.tableId}
      aria-label={props.ariaLabel}
      variant="compact"
      borders
    >
      <Thead>
        <Tr>
          {props.selectable && (
            <Th className="pf-v6-c-table__check" aria-label={t("table.select")}>
              <Checkbox
                id={`${props.tableId}-select-all`}
                aria-label={t("table.selectAll")}
                isChecked={allSelected}
                isDisabled={ids.length === 0}
                onChange={(_event, isSelecting) => toggleAll(isSelecting)}
              />
            </Th>
          )}
          {props.columns.map((column) => (
            <Th key={column.key}>{column.label}</Th>
          ))}
        </Tr>
      </Thead>
      <Tbody>{body}</Tbody>
    </Table>
  );
};

export default EntryTable;
