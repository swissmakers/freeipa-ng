import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  SearchInput,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import {
  SelectTd,
  SelectTh,
} from "src/components/ServiceDelegation/SelectCells";
// i18n
import { useTranslation } from "src/i18n";

interface AddValuesModalProps {
  isOpen: boolean;
  title: string;
  /** `data-cy` of the modal; inner elements are prefixed with it. */
  dataCy: string;
  /** Column title / accessible name of the values. */
  valueLabel: string;
  /** Values that can be chosen (already filtered: no current members). */
  options: string[];
  isLoading?: boolean;
  /** Search criteria; `onSearch` is called on submit. */
  onSearch?: (value: string) => void;
  /** Label of an optional free-text value (a principal not listed). */
  customLabel?: string;
  customHelp?: string;
  emptyText: string;
  /** Error of the last add operation (shown in the modal). */
  error?: string | null;
  isAdding: boolean;
  onAdd: (values: string[]) => void;
  onClose: () => void;
}

/**
 * Modal to add members (principals) or delegation targets: a searchable
 * list with checkboxes and, for principals, a free-text principal.
 */
const AddValuesModal = (props: AddValuesModalProps) => {
  const { t } = useTranslation("misc-config");
  const [selected, setSelected] = React.useState<string[]>([]);
  const [filter, setFilter] = React.useState("");
  const [custom, setCustom] = React.useState("");

  // Reset the state whenever the modal opens
  const [wasOpen, setWasOpen] = React.useState(props.isOpen);
  if (wasOpen !== props.isOpen) {
    setWasOpen(props.isOpen);
    if (props.isOpen) {
      setSelected([]);
      setFilter("");
      setCustom("");
    }
  }

  // Local filtering when the caller does not search on the server
  const shown = props.onSearch
    ? props.options
    : props.options.filter((o) =>
        o.toLowerCase().includes(filter.trim().toLowerCase())
      );

  const values = Array.from(
    new Set([...selected, ...(custom.trim() !== "" ? [custom.trim()] : [])])
  );

  const toggle = (value: string, isSelecting: boolean) =>
    setSelected((current) =>
      isSelecting
        ? [...current, value]
        : current.filter((item) => item !== value)
    );

  const allShownSelected =
    shown.length > 0 && shown.every((value) => selected.includes(value));

  const toggleAll = (isSelecting: boolean) =>
    setSelected((current) =>
      isSelecting
        ? Array.from(new Set([...current, ...shown]))
        : current.filter((value) => !shown.includes(value))
    );

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (values.length === 0) return;
    props.onAdd(values);
  };

  return (
    <Modal
      variant="medium"
      isOpen={props.isOpen}
      onClose={props.onClose}
      data-cy={props.dataCy}
      aria-labelledby={props.dataCy + "-title"}
    >
      <ModalHeader title={props.title} labelId={props.dataCy + "-title"} />
      <ModalBody>
        {props.error && (
          <Alert
            isInline
            variant="danger"
            title={props.error}
            className="pf-v6-u-mb-md"
            data-cy={props.dataCy + "-error"}
          />
        )}
        <Form id={props.dataCy + "-form"} onSubmit={onSubmit}>
          <SearchInput
            data-cy={props.dataCy + "-search"}
            aria-label={t("serviceDelegation.searchValues")}
            placeholder={t("common:actions.search")}
            value={filter}
            onChange={(_event, value) => setFilter(value)}
            onSearch={(_event, value) => props.onSearch?.(value)}
            onClear={() => {
              setFilter("");
              props.onSearch?.("");
            }}
          />
          <div style={{ maxHeight: "40vh", overflowY: "auto" }}>
            <Table
              aria-label={props.valueLabel}
              variant="compact"
              data-cy={props.dataCy + "-table"}
            >
              <Thead>
                <Tr>
                  <SelectTh
                    label={t("serviceDelegation.selectAll")}
                    onSelect={(isSelecting) => toggleAll(isSelecting)}
                    isSelected={allShownSelected}
                    isDisabled={shown.length === 0}
                  />
                  <Th>{props.valueLabel}</Th>
                </Tr>
              </Thead>
              <Tbody>
                {props.isLoading && (
                  <Tr>
                    <Td colSpan={2}>{t("common:labels.loading")}</Td>
                  </Tr>
                )}
                {!props.isLoading && shown.length === 0 && (
                  <Tr>
                    <Td colSpan={2} data-cy={props.dataCy + "-empty"}>
                      {props.emptyText}
                    </Td>
                  </Tr>
                )}
                {!props.isLoading &&
                  shown.map((value) => (
                    <Tr key={value} data-cy={props.dataCy + "-row-" + value}>
                      <SelectTd
                        label={t("serviceDelegation.selectValue", {
                          value,
                        })}
                        onSelect={(isSelecting) => toggle(value, isSelecting)}
                        isSelected={selected.includes(value)}
                      />
                      <Td dataLabel={props.valueLabel}>{value}</Td>
                    </Tr>
                  ))}
              </Tbody>
            </Table>
          </div>
          {props.customLabel && (
            <FormGroup
              label={props.customLabel}
              fieldId={props.dataCy + "-custom"}
            >
              <TextInput
                id={props.dataCy + "-custom"}
                data-cy={props.dataCy + "-textbox-custom"}
                value={custom}
                onChange={(_event, value) => setCustom(value)}
              />
              {props.customHelp && (
                <FormHelperText>
                  <HelperText>
                    <HelperTextItem>{props.customHelp}</HelperTextItem>
                  </HelperText>
                </FormHelperText>
              )}
            </FormGroup>
          )}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form={props.dataCy + "-form"}
          data-cy="modal-button-add"
          isDisabled={values.length === 0 || props.isAdding}
          isLoading={props.isAdding}
        >
          {values.length > 0
            ? t("serviceDelegation.addCount", { count: values.length })
            : t("common:actions.add")}
        </Button>
        <Button
          variant="link"
          data-cy="modal-button-cancel"
          onClick={props.onClose}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default AddValuesModal;
