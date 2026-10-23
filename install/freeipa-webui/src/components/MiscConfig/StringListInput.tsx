import React from "react";
// PatternFly
import {
  Button,
  Flex,
  FlexItem,
  HelperText,
  HelperTextItem,
  TextInput,
  ValidatedOptions,
} from "@patternfly/react-core";
import { MinusCircleIcon, PlusCircleIcon } from "@patternfly/react-icons";

interface StringListInputProps {
  /** Id prefix of the inputs (`<id>-<index>`). */
  id: string;
  /** data-cy prefix: `<dataCy>-textbox-<i>`, `-button-add`, `-button-remove-<i>`. */
  dataCy: string;
  values: string[];
  onChange: (values: string[]) => void;
  /** Accessible label of the input of row `index` (1-based). */
  itemLabel: (index: number) => string;
  /** Accessible label of the remove button of a row. */
  removeLabel: (value: string, index: number) => string;
  addLabel: string;
  /** Rows shown with an error. */
  invalidIndexes?: number[];
  invalidMessage?: string;
  /** Values that cannot be edited or removed (e.g. the IPA domain). */
  lockedValues?: string[];
  lockedHint?: string;
  isReadOnly?: boolean;
  emptyText?: string;
}

/**
 * Editable list of strings (legacy `multivalued` widget) with translated,
 * accessible add/remove controls.
 */
const StringListInput = (props: StringListInputProps) => {
  const invalid = new Set(props.invalidIndexes ?? []);
  const locked = new Set(props.lockedValues ?? []);
  // Stable row keys (values may be empty or duplicated while editing)
  const nextRowId = React.useRef(0);
  const newRowId = () => nextRowId.current++;
  const [rowIds, setRowIds] = React.useState<number[]>(() =>
    props.values.map(() => newRowId())
  );
  if (rowIds.length !== props.values.length) {
    // the values were replaced from outside (load, revert)
    setRowIds(props.values.map(() => newRowId()));
  }
  // Row added by the user: its input gets the focus when it mounts
  const [addedRowId, setAddedRowId] = React.useState<number | null>(null);

  const setValue = (idx: number, value: string) => {
    const next = [...props.values];
    next[idx] = value;
    props.onChange(next);
  };

  const remove = (idx: number) => {
    setRowIds((ids) => ids.filter((_, i) => i !== idx));
    props.onChange(props.values.filter((_, i) => i !== idx));
  };

  const add = () => {
    const rowId = newRowId();
    setRowIds((ids) => [...ids, rowId]);
    setAddedRowId(rowId);
    props.onChange([...props.values, ""]);
  };

  return (
    <div data-cy={props.dataCy}>
      {props.values.length === 0 && props.emptyText && (
        <span
          className="pf-v6-u-text-color-subtle"
          data-cy={props.dataCy + "-empty"}
        >
          {props.emptyText}
        </span>
      )}
      <Flex direction={{ default: "column" }} gap={{ default: "gapSm" }}>
        {props.values.map((value, idx) => {
          const isLocked = locked.has(value.trim());
          const readOnly = props.isReadOnly || isLocked;
          const isInvalid = invalid.has(idx);
          return (
            <FlexItem key={rowIds[idx] ?? "row-" + value}>
              <Flex
                flexWrap={{ default: "nowrap" }}
                alignItems={{ default: "alignItemsCenter" }}
              >
                <FlexItem flex={{ default: "flex_1" }}>
                  <TextInput
                    id={props.id + "-" + idx}
                    data-cy={props.dataCy + "-textbox-" + idx}
                    autoFocus={
                      rowIds[idx] !== undefined && rowIds[idx] === addedRowId
                    }
                    value={value}
                    aria-label={props.itemLabel(idx + 1)}
                    aria-invalid={isInvalid}
                    readOnlyVariant={readOnly ? "plain" : undefined}
                    validated={
                      isInvalid
                        ? ValidatedOptions.error
                        : ValidatedOptions.default
                    }
                    onChange={(_event, newValue) => setValue(idx, newValue)}
                  />
                  {isLocked && props.lockedHint && (
                    <HelperText>
                      <HelperTextItem>{props.lockedHint}</HelperTextItem>
                    </HelperText>
                  )}
                  {isInvalid && props.invalidMessage && (
                    <HelperText>
                      <HelperTextItem variant="error">
                        {props.invalidMessage}
                      </HelperTextItem>
                    </HelperText>
                  )}
                </FlexItem>
                {!props.isReadOnly && (
                  <FlexItem>
                    <Button
                      variant="plain"
                      data-cy={props.dataCy + "-button-remove-" + idx}
                      aria-label={props.removeLabel(value, idx + 1)}
                      icon={<MinusCircleIcon />}
                      isDisabled={isLocked}
                      onClick={() => remove(idx)}
                    />
                  </FlexItem>
                )}
              </Flex>
            </FlexItem>
          );
        })}
      </Flex>
      {!props.isReadOnly && (
        <Button
          variant="link"
          isInline
          className="pf-v6-u-mt-sm"
          data-cy={props.dataCy + "-button-add"}
          icon={<PlusCircleIcon />}
          onClick={add}
        >
          {props.addLabel}
        </Button>
      )}
    </div>
  );
};

export default StringListInput;
