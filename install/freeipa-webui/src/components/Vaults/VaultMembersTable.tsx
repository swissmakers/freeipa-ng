import { getPreferences } from "src/preferences/preferences";
import React from "react";
// PatternFly
import {
  Bullseye,
  Button,
  Checkbox,
  Content,
  EmptyState,
  List,
  ListItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  SearchInput,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { SearchIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Components
import PaginationLayout from "src/components/layouts/PaginationLayout";
import VaultAddMembersModal from "./VaultAddMembersModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { VaultMemberModResult } from "src/services/rpcVaults";
// Utils
import { MemberKind, MemberRelation } from "src/utils/vaultUtils";
import { describeVaultError } from "./vaultErrors";

interface PropsToVaultMembersTable {
  kind: MemberKind;
  relation: MemberRelation;
  /** Current members/owners of this kind. */
  names: string[];
  /** Vault name or container label, for titles. */
  objectName: string;
  isLoading: boolean;
  canModify: boolean;
  onModify: (
    action: "add" | "remove",
    names: string[]
  ) => Promise<VaultMemberModResult>;
  onRefresh: () => void;
}

/**
 * Users, groups or services that are members/owners of a vault (or owners
 * of a vault container), with search, add and remove.
 */
const VaultMembersTable = (props: PropsToVaultMembersTable) => {
  const { t } = useTranslation("vaults");
  const dispatch = useAppDispatch();

  const [filter, setFilter] = React.useState("");
  const [committedFilter, setCommittedFilter] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [perPage, setPerPage] = React.useState(
    () => getPreferences().tablePageSize
  );
  const [selection, setSelected] = React.useState<string[]>([]);
  const [showAdd, setShowAdd] = React.useState(false);
  const [showRemove, setShowRemove] = React.useState(false);
  const [isWorking, setIsWorking] = React.useState(false);

  const kindLabel = t(`members.kinds.${props.kind}`);
  const prefix = `vault-${props.relation}s`;

  const filtered = [...props.names]
    .sort((a, b) => a.localeCompare(b))
    .filter((name) =>
      name.toLowerCase().includes(committedFilter.toLowerCase())
    );
  const shown = filtered.slice((page - 1) * perPage, page * perPage);

  // only current members count as selected (after refresh/removal)
  const selected = selection.filter((n) => props.names.includes(n));

  const report = (
    action: "add" | "remove",
    result: VaultMemberModResult
  ): boolean => {
    if (result.completed > 0) {
      dispatch(
        addAlert({
          name: `${prefix}-${action}-success`,
          title: t(action === "add" ? "members.added" : "members.removed", {
            count: result.completed,
          }),
          variant: "success",
        })
      );
    }
    if (result.failed.length > 0) {
      dispatch(
        addAlert({
          name: `${prefix}-${action}-failed`,
          title: t("members.failed", {
            items: result.failed
              .map((f) => `${f.name}: ${f.reason}`)
              .join("; "),
          }),
          variant: "danger",
        })
      );
    }
    return result.failed.length === 0;
  };

  const modify = (action: "add" | "remove", names: string[]) => {
    setIsWorking(true);
    props
      .onModify(action, names)
      .then((result) => {
        report(action, result);
        if (action === "add") setShowAdd(false);
        else {
          setShowRemove(false);
          setSelected([]);
        }
        props.onRefresh();
      })
      .catch((error) => {
        dispatch(
          addAlert({
            name: `${prefix}-${action}-error`,
            title: describeVaultError(error),
            variant: "danger",
          })
        );
      })
      .finally(() => setIsWorking(false));
  };

  const allSelected =
    shown.length > 0 && shown.every((name) => selected.includes(name));

  const onSelect = (names: string[], isSelected: boolean) =>
    setSelected((current) =>
      isSelected
        ? Array.from(new Set([...current, ...names]))
        : current.filter((n) => !names.includes(n))
    );

  const addTitle = t(`members.addTitle.${props.relation}.${props.kind}`, {
    name: props.objectName,
  });
  const removeTitle = t(`members.removeTitle.${props.relation}.${props.kind}`, {
    name: props.objectName,
  });

  return (
    <>
      <Toolbar>
        <ToolbarContent>
          <ToolbarItem>
            <SearchInput
              data-cy="search"
              aria-label={t(`members.search.${props.kind}`)}
              placeholder={t("common:actions.search")}
              value={filter}
              onChange={(_event, value) => setFilter(value)}
              onSearch={(_event, value) => {
                setCommittedFilter(value);
                setPage(1);
              }}
              onClear={() => {
                setFilter("");
                setCommittedFilter("");
                setPage(1);
              }}
            />
          </ToolbarItem>
          <ToolbarItem variant="separator" />
          <ToolbarItem>
            <Button
              variant="secondary"
              size="sm"
              data-cy={`${prefix}-button-refresh`}
              onClick={props.onRefresh}
              isDisabled={props.isLoading}
            >
              {t("common:actions.refresh")}
            </Button>
          </ToolbarItem>
          <ToolbarItem>
            <Button
              variant="secondary"
              size="sm"
              data-cy={`${prefix}-button-delete`}
              onClick={() => setShowRemove(true)}
              isDisabled={
                !props.canModify || selected.length === 0 || props.isLoading
              }
            >
              {t("common:actions.delete")}
            </Button>
          </ToolbarItem>
          <ToolbarItem>
            <Button
              variant="secondary"
              size="sm"
              data-cy={`${prefix}-button-add`}
              onClick={() => setShowAdd(true)}
              isDisabled={!props.canModify || props.isLoading}
            >
              {t("common:actions.add")}
            </Button>
          </ToolbarItem>
          <ToolbarItem align={{ default: "alignEnd" }}>
            <PaginationLayout
              list={filtered}
              totalCount={filtered.length}
              isCompact
              widgetId={`${prefix}-${props.kind}-pagination-top`}
              paginationData={{
                page,
                perPage,
                onUpdatePage: setPage,
                onUpdatePerPage: setPerPage,
              }}
            />
          </ToolbarItem>
        </ToolbarContent>
      </Toolbar>
      <Table
        aria-label={t(`members.tableAria.${props.relation}`, {
          kinds: t(`members.tabs.${props.kind}`),
        })}
        id={`${prefix}-${props.kind}-table`}
        variant="compact"
        borders
      >
        <Thead>
          <Tr>
            <Th
              className="pf-v6-c-table__check"
              screenReaderText={t("list.select")}
            >
              <Checkbox
                id={`${prefix}-${props.kind}-select-all`}
                aria-label={t("members.selectAll")}
                isChecked={allSelected}
                isDisabled={!props.canModify || shown.length === 0}
                onChange={(_event, checked) => onSelect(shown, checked)}
              />
            </Th>
            <Th>{kindLabel}</Th>
          </Tr>
        </Thead>
        <Tbody>
          {shown.length === 0 ? (
            <Tr>
              <Td colSpan={2}>
                <Bullseye>
                  <EmptyState
                    headingLevel="h3"
                    icon={SearchIcon}
                    titleText={t(`members.empty.${props.kind}`)}
                    variant="sm"
                  />
                </Bullseye>
              </Td>
            </Tr>
          ) : (
            shown.map((name) => (
              <Tr key={name} id={name}>
                <Td className="pf-v6-c-table__check">
                  <Checkbox
                    id={`${prefix}-${props.kind}-select-${name}`}
                    aria-label={t("list.selectRow", { name })}
                    isChecked={selected.includes(name)}
                    isDisabled={!props.canModify}
                    onChange={(_event, checked) => onSelect([name], checked)}
                  />
                </Td>
                <Td dataLabel={kindLabel}>{name}</Td>
              </Tr>
            ))
          )}
        </Tbody>
      </Table>
      <VaultAddMembersModal
        isOpen={showAdd}
        onClose={() => setShowAdd(false)}
        kind={props.kind}
        title={addTitle}
        existing={props.names}
        onAdd={(names) => modify("add", names)}
        isAdding={isWorking}
      />
      <Modal
        data-cy="vault-members-delete-modal"
        variant="small"
        isOpen={showRemove}
        onClose={() => setShowRemove(false)}
        aria-labelledby="vault-members-delete-modal-title"
      >
        <ModalHeader
          title={removeTitle}
          labelId="vault-members-delete-modal-title"
          titleIconVariant="warning"
        />
        <ModalBody>
          <Content component="p">{t("members.removeQuestion")}</Content>
          <List>
            {selected.map((name) => (
              <ListItem key={name}>{name}</ListItem>
            ))}
          </List>
        </ModalBody>
        <ModalFooter>
          <Button
            data-cy="modal-button-delete"
            variant="danger"
            isLoading={isWorking}
            isDisabled={isWorking}
            onClick={() => modify("remove", selected)}
          >
            {t("common:actions.delete")}
          </Button>
          <Button
            data-cy="modal-button-cancel"
            variant="link"
            onClick={() => setShowRemove(false)}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
    </>
  );
};

export default VaultMembersTable;
