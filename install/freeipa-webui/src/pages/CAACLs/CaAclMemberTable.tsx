import React from "react";
// PatternFly
import {
  Button,
  Checkbox,
  EmptyState,
  EmptyStateVariant,
  Flex,
  FlexItem,
  SearchInput,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
// React Router
import { Link } from "react-router";
// Components
import CaAclPagination from "./CaAclPagination";
import AddCaAclMembersModal from "src/components/modals/CaAclModals/AddCaAclMembersModal";
import CaAclConfirmModal from "src/components/modals/CaAclModals/CaAclConfirmModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useCaaclAddMembersMutation,
  useCaaclRemoveMembersMutation,
} from "src/services/rpcCaAcls";
// Utils
import { CaAclMemberType, memberLink } from "src/utils/caAclUtils";
import {
  alertBatchErrors,
  alertError,
  batchCompletedCount,
  batchMemberFailures,
  formatMemberFailures,
} from "src/utils/caAclFeedback";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToMemberTable {
  cn: string;
  type: CaAclMemberType;
  members: string[];
  /** The category is "all" on the server (unset it when adding). */
  unsetCategory: boolean;
  /** Write access to the member attribute. */
  canEdit: boolean;
}

/**
 * Members of one type of a CA ACL with add and remove (legacy
 * rule_association_table). Changes are applied immediately.
 */
const CaAclMemberTable = (props: PropsToMemberTable) => {
  const { t } = useTranslation("caacl");
  const dispatch = useAppDispatch();
  const [addMembers, addState] = useCaaclAddMembersMutation();
  const [removeMembers, removeState] = useCaaclRemoveMembersMutation();

  const [filter, setFilter] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [perPage, setPerPage] = React.useState(5);
  const [selectedState, setSelected] = React.useState<string[]>([]);
  const [showAdd, setShowAdd] = React.useState(false);
  const [showRemove, setShowRemove] = React.useState(false);

  const typeLabel = t(`memberTypes.${props.type}`);
  const column = t(`memberColumns.${props.type}`);

  const filtered = [...props.members]
    .sort((a, b) => a.localeCompare(b))
    .filter((name) => name.toLowerCase().includes(filter.toLowerCase()));
  // Stay on an existing page when entries disappear
  const lastPage = Math.max(1, Math.ceil(filtered.length / perPage));
  const currentPage = Math.min(page, lastPage);
  const shown = filtered.slice(
    (currentPage - 1) * perPage,
    currentPage * perPage
  );
  // Selections of entries that are still members
  const selected = selectedState.filter((name) => props.members.includes(name));

  const onSelect = (names: string[], isSelected: boolean) =>
    setSelected((prev) =>
      isSelected
        ? Array.from(new Set([...prev, ...names]))
        : prev.filter((name) => !names.includes(name))
    );
  const allShownSelected =
    shown.length > 0 && shown.every((name) => selected.includes(name));

  const onAdd = async (names: string[]) => {
    const result = await addMembers({
      cn: props.cn,
      type: props.type,
      members: names,
      unsetCategory: props.unsetCategory,
    });
    setShowAdd(false);
    if ("error" in result && result.error) {
      alertError(dispatch, result.error, "add-member-error");
      return;
    }
    alertBatchErrors(dispatch, result.data, "add-member-error");
    const added = batchCompletedCount(result.data);
    const failures = batchMemberFailures(result.data);
    if (added > 0) {
      dispatch(
        addAlert({
          name: "add-member-success",
          title: t("members.added", { count: added }),
          variant: "success",
        })
      );
    }
    if (failures.length > 0) {
      dispatch(
        addAlert({
          name: "add-member-failure",
          title: t("members.notAdded", {
            entries: formatMemberFailures(failures),
          }),
          variant: "warning",
        })
      );
    }
    setFilter("");
    setPage(1);
  };

  const onRemove = async () => {
    const result = await removeMembers({
      cn: props.cn,
      type: props.type,
      members: selected,
    });
    setShowRemove(false);
    if ("error" in result && result.error) {
      alertError(dispatch, result.error, "remove-member-error");
      return;
    }
    alertBatchErrors(dispatch, result.data, "remove-member-error");
    const removed = batchCompletedCount(result.data);
    const failures = batchMemberFailures(result.data);
    if (removed > 0) {
      dispatch(
        addAlert({
          name: "remove-member-success",
          title: t("members.removed", { count: removed }),
          variant: "success",
        })
      );
    }
    if (failures.length > 0) {
      dispatch(
        addAlert({
          name: "remove-member-failure",
          title: t("members.notRemoved", {
            entries: formatMemberFailures(failures),
          }),
          variant: "warning",
        })
      );
    }
    setSelected([]);
  };

  const tableId = `ca-acls-${props.type}-table`;

  return (
    <div className="pf-v6-u-mt-sm" data-cy={`ca-acls-members-${props.type}`}>
      <Flex
        alignItems={{ default: "alignItemsCenter" }}
        className="pf-v6-u-mb-sm"
      >
        {props.members.length > 0 && (
          <FlexItem>
            <SearchInput
              data-cy={"search-" + props.type}
              aria-label={t("members.filterAriaLabel", { type: typeLabel })}
              placeholder={t("members.filterPlaceholder")}
              value={filter}
              onChange={(_event, value) => {
                setFilter(value);
                setPage(1);
              }}
              onClear={() => {
                setFilter("");
                setPage(1);
              }}
              resetButtonLabel={t("common:actions.reset")}
            />
          </FlexItem>
        )}
        <FlexItem>
          <Button
            variant="secondary"
            size="sm"
            className="pf-v6-u-mr-sm"
            data-cy={"settings-button-delete-" + props.type}
            isDisabled={
              !props.canEdit || selected.length === 0 || removeState.isLoading
            }
            onClick={() => setShowRemove(true)}
          >
            {t("common:actions.delete")}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            data-cy={"settings-button-add-" + props.type}
            isDisabled={!props.canEdit || addState.isLoading}
            onClick={() => setShowAdd(true)}
          >
            {t("common:actions.add")}
          </Button>
        </FlexItem>
        {filtered.length > 0 && (
          <FlexItem align={{ default: "alignRight" }}>
            <CaAclPagination
              itemCount={filtered.length}
              page={currentPage}
              perPage={perPage}
              onSetPage={setPage}
              onPerPageSelect={(value) => {
                setPerPage(value);
                setPage(1);
              }}
              widgetId={`ca-acls-${props.type}-pagination`}
              isCompact
              small
            />
          </FlexItem>
        )}
      </Flex>
      {filtered.length === 0 ? (
        <EmptyState
          variant={EmptyStateVariant.xs}
          headingLevel="h4"
          titleText={
            props.members.length === 0
              ? t("members.empty")
              : t("members.emptyFiltered")
          }
          data-cy={`ca-acls-${props.type}-empty`}
        />
      ) : (
        <Table
          aria-label={t("members.tableAriaLabel", { type: typeLabel })}
          variant="compact"
          borders
          id={tableId}
          data-cy={tableId}
        >
          <Thead>
            <Tr>
              <Th className="pf-v6-c-table__check">
                <Checkbox
                  id={`${tableId}-select-page`}
                  aria-label={t("members.selectPage")}
                  isChecked={allShownSelected}
                  isDisabled={!props.canEdit}
                  onChange={(_event, checked) => onSelect(shown, checked)}
                />
              </Th>
              <Th modifier="wrap">{column}</Th>
            </Tr>
          </Thead>
          <Tbody>
            {shown.map((name, rowIndex) => (
              <Tr key={name} id={name}>
                <Td className="pf-v6-c-table__check">
                  <Checkbox
                    id={`${tableId}-select-${rowIndex}`}
                    aria-label={t("members.selectRow", { name })}
                    isChecked={selected.includes(name)}
                    isDisabled={!props.canEdit}
                    onChange={(_event, checked) => onSelect([name], checked)}
                  />
                </Td>
                <Td dataLabel={column}>
                  <Link to={memberLink(props.type, name)}>{name}</Link>
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      )}
      <AddCaAclMembersModal
        show={showAdd}
        cn={props.cn}
        type={props.type}
        existing={props.members}
        isAdding={addState.isLoading}
        onAdd={onAdd}
        onClose={() => setShowAdd(false)}
      />
      <CaAclConfirmModal
        dataCy="remove-caacl-members-modal"
        show={showRemove}
        title={t(`removeMembers.${props.type}`, { name: props.cn })}
        question={t("members.removeQuestion")}
        names={selected}
        confirmLabel={t("common:actions.delete")}
        workingLabel={t("members.removing")}
        confirmDataCy="modal-button-delete"
        isDanger
        isWorking={removeState.isLoading}
        onConfirm={onRemove}
        onClose={() => setShowRemove(false)}
      />
    </div>
  );
};

export default CaAclMemberTable;
