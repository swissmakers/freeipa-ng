import React from "react";
// PatternFly
import { Td, Th } from "@patternfly/react-table";

/**
 * Selection checkboxes of a PatternFly table with translated accessible
 * names (the `select` prop of Td/Th always labels them "Select row N").
 */
interface SelectCellProps {
  label: string;
  isSelected: boolean;
  isDisabled?: boolean;
  onSelect: (isSelecting: boolean) => void;
}

const checkbox = (props: SelectCellProps) => (
  <label>
    <input
      type="checkbox"
      aria-label={props.label}
      checked={props.isSelected}
      disabled={props.isDisabled}
      onChange={(event) => props.onSelect(event.currentTarget.checked)}
    />
  </label>
);

export const SelectTd = (props: SelectCellProps) => (
  <Td className="pf-v6-c-table__check">{checkbox(props)}</Td>
);

export const SelectTh = (props: SelectCellProps) => (
  <Th className="pf-v6-c-table__check" aria-label={props.label}>
    {checkbox(props)}
  </Th>
);
