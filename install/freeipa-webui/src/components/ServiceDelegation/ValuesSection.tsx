import React from "react";
// PatternFly
import {
  Button,
  Content,
  Flex,
  FlexItem,
  List,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Title,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import {
  SelectTd,
  SelectTh,
} from "src/components/ServiceDelegation/SelectCells";
// i18n
import { useTranslation } from "src/i18n";

interface ValuesSectionProps {
  /** Heading id and `data-cy` prefix of the section. */
  id: string;
  title: string;
  description?: string;
  /** Column title of the values. */
  valueLabel: string;
  values: string[];
  emptyText: string;
  isLoading?: boolean;
  isReadOnly?: boolean;
  addLabel: string;
  onAddClick: () => void;
  removeTitle: string;
  removeMessage: string;
  isRemoving: boolean;
  /** Remove the values; resolve to true to close the confirmation. */
  onRemove: (values: string[]) => Promise<boolean>;
}

/**
 * Table of the values of a multi-valued relation (member principals or
 * delegation targets) with selection, "Add" and "Remove" (confirmed).
 */
const ValuesSection = (props: ValuesSectionProps) => {
  const { t } = useTranslation("misc-config");
  const [selected, setSelected] = React.useState<string[]>([]);
  const [isConfirmOpen, setIsConfirmOpen] = React.useState(false);

  // Drop selections of values that are gone (after removal/refresh)
  const current = selected.filter((value) => props.values.includes(value));
  if (current.length !== selected.length) {
    setSelected(current);
  }

  const allSelected =
    props.values.length > 0 &&
    props.values.every((value) => selected.includes(value));

  const toggle = (value: string, isSelecting: boolean) =>
    setSelected((list) =>
      isSelecting ? [...list, value] : list.filter((v) => v !== value)
    );

  const onConfirm = () => {
    props.onRemove(selected).then((done) => {
      if (done) {
        setSelected([]);
        setIsConfirmOpen(false);
      }
    });
  };

  return (
    <section aria-labelledby={props.id + "-title"} data-cy={props.id}>
      <Flex
        alignItems={{ default: "alignItemsCenter" }}
        className="pf-v6-u-mb-sm"
      >
        <FlexItem>
          <Title headingLevel="h2" id={props.id + "-title"}>
            {props.title}
          </Title>
        </FlexItem>
        {!props.isReadOnly && (
          <>
            <FlexItem>
              <Button
                variant="secondary"
                data-cy={props.id + "-button-add"}
                onClick={props.onAddClick}
              >
                {props.addLabel}
              </Button>
            </FlexItem>
            <FlexItem>
              <Button
                variant="secondary"
                data-cy={props.id + "-button-remove"}
                isDisabled={selected.length === 0}
                onClick={() => setIsConfirmOpen(true)}
              >
                {t("common:actions.remove")}
              </Button>
            </FlexItem>
          </>
        )}
      </Flex>
      {props.description && (
        <Content component="p" className="pf-v6-u-text-color-subtle">
          {props.description}
        </Content>
      )}
      <Table
        id={props.id + "-table"}
        aria-labelledby={props.id + "-title"}
        variant="compact"
        data-cy={props.id + "-table"}
      >
        <Thead>
          <Tr>
            {!props.isReadOnly && (
              <SelectTh
                label={t("serviceDelegation.selectAll")}
                onSelect={(isSelecting) =>
                  setSelected(isSelecting ? [...props.values] : [])
                }
                isSelected={allSelected}
                isDisabled={props.values.length === 0}
              />
            )}
            <Th>{props.valueLabel}</Th>
          </Tr>
        </Thead>
        <Tbody>
          {props.isLoading && props.values.length === 0 && (
            <Tr>
              <Td colSpan={2}>{t("common:labels.loading")}</Td>
            </Tr>
          )}
          {!props.isLoading && props.values.length === 0 && (
            <Tr>
              <Td colSpan={2} data-cy={props.id + "-empty"}>
                {props.emptyText}
              </Td>
            </Tr>
          )}
          {props.values.map((value) => (
            <Tr key={value}>
              {!props.isReadOnly && (
                <SelectTd
                  label={t("serviceDelegation.selectValue", { value })}
                  onSelect={(isSelecting) => toggle(value, isSelecting)}
                  isSelected={selected.includes(value)}
                />
              )}
              <Td dataLabel={props.valueLabel}>{value}</Td>
            </Tr>
          ))}
        </Tbody>
      </Table>
      <Modal
        variant="small"
        isOpen={isConfirmOpen}
        onClose={() => setIsConfirmOpen(false)}
        data-cy={props.id + "-remove-modal"}
        aria-labelledby={props.id + "-remove-modal-title"}
      >
        <ModalHeader
          title={props.removeTitle}
          labelId={props.id + "-remove-modal-title"}
        />
        <ModalBody>
          <Content component="p">{props.removeMessage}</Content>
          <List>
            {selected.map((value) => (
              <ListItem key={value}>{value}</ListItem>
            ))}
          </List>
        </ModalBody>
        <ModalFooter>
          <Button
            variant="danger"
            data-cy="modal-button-remove"
            isLoading={props.isRemoving}
            isDisabled={props.isRemoving}
            onClick={onConfirm}
          >
            {t("common:actions.remove")}
          </Button>
          <Button
            variant="link"
            data-cy="modal-button-cancel"
            onClick={() => setIsConfirmOpen(false)}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
    </section>
  );
};

export default ValuesSection;
