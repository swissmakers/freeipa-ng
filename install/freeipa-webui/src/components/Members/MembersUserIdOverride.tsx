import React, { useMemo } from "react";
// PatternFly
import { PaginationVariant } from "@patternfly/react-core";
// Components
import MemberOfToolbar from "../MemberOf/MemberOfToolbar";
import MemberOfAddModal, { AvailableItems } from "../MemberOf/MemberOfAddModal";
import MemberOfDeleteModal from "../MemberOf/MemberOfDeleteModal";
import MemberTable from "src/components/tables/MembershipTable";
import PaginationLayout from "src/components/layouts/PaginationLayout";
// Redux
import { useAppDispatch } from "src/store/hooks";
// Hooks
import { addAlert } from "src/store/Global/alerts-slice";
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import { paginate } from "src/utils/utils";
import { DEFAULT_TRUST_VIEW } from "src/utils/idOverrideUtils";
// RPC
import { ErrorResult, FindRPCResponse } from "src/services/rpc";
import {
  useAddAsMemberRoleMutation,
  useRemoveAsMemberRoleMutation,
} from "src/services/rpcRoles";
import {
  useAddAsMemberMutation,
  useRemoveAsMemberMutation,
} from "src/services/rpcUserGroups";
import { useSearchIdOverrideUsersQuery } from "src/services/rpcIdOverrides";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";

interface PropsToMembersUserIdOverride {
  /** Entry whose members are shown. */
  entity: object;
  id: string;
  /** Role (`role_add_member`) or user group (`group_add_member`). */
  from: "roles" | "user-groups";
  isDataLoading: boolean;
  onRefreshData: () => void;
  member_idoverrideuser: string[];
}

type MemberResponse =
  | { data: FindRPCResponse }
  | { error: unknown }
  | { data?: undefined; error?: unknown };

/**
 * Members failed by `<object>_add_member` / `_remove_member`
 * (`result.failed.member.idoverrideuser = [[name, reason], ...]`).
 */
const failedMembers = (data: FindRPCResponse | undefined): string[] => {
  const failed = (
    data?.result as unknown as {
      failed?: Record<string, Record<string, unknown>>;
    }
  )?.failed;
  if (!failed) return [];
  return Object.values(failed)
    .flatMap((byType) => Object.values(byType ?? {}))
    .flatMap((entries) => (Array.isArray(entries) ? entries : []))
    .map((entry) =>
      Array.isArray(entry) ? entry.filter((part) => part).join(": ") : ""
    )
    .filter((text) => text !== "");
};

/**
 * Members of type "user ID override" (AD users of the Default Trust View) of
 * a role or a user group (legacy group.js `member_idoverrideuser`
 * association, role members): list, add and remove.
 */
const MembersUserIdOverride = (props: PropsToMembersUserIdOverride) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const dispatch = useAppDispatch();
  const isGroup = props.from === "user-groups";

  const { page, setPage, perPage, searchValue } = useListPageSearchParams();
  const { sizeLimit } = useSearchSizeLimit();

  const [selectedItems, setSelectedItems] = React.useState<string[]>([]);

  const member_idoverrideuser = props.member_idoverrideuser || [];

  const getItemsToShow = (): string[] => {
    let toShow = [...member_idoverrideuser];
    toShow.sort();

    if (searchValue) {
      toShow = toShow.filter((name) =>
        name.toLowerCase().includes(searchValue.toLowerCase())
      );
    }

    toShow = paginate(toShow, page, perPage);

    return toShow;
  };

  const itemsToShow = getItemsToShow();

  const columnNames = [t("members.column")];
  const someItemSelected = selectedItems.length > 0;
  const showTableRows = itemsToShow.length > 0;

  const [showAddModal, setShowAddModal] = React.useState(false);
  const [showDeleteModal, setShowDeleteModal] = React.useState(false);
  const [spinning, setSpinning] = React.useState(false);

  const isRefreshButtonEnabled = !props.isDataLoading;
  const isDeleteEnabled = someItemSelected;
  const isAddButtonEnabled = isRefreshButtonEnabled;

  const [addRoleMembers] = useAddAsMemberRoleMutation();
  const [removeRoleMembers] = useRemoveAsMemberRoleMutation();
  const [addGroupMembers] = useAddAsMemberMutation();
  const [removeGroupMembers] = useRemoveAsMemberMutation();

  const [adderSearchValue, setAdderSearchValue] = React.useState("");

  // Only overrides of AD users (Default Trust View) can be members
  const idOverrideUsersQuery = useSearchIdOverrideUsersQuery(
    {
      idView: DEFAULT_TRUST_VIEW,
      searchValue: adderSearchValue,
      sizeLimit,
    },
    // fetched (fresh) whenever the adder opens
    { skip: !showAddModal }
  );

  // The adder stays empty when the search fails: say why (without an AD
  // trust the Default Trust View does not exist)
  const adderError = showAddModal ? idOverrideUsersQuery.error : undefined;
  React.useEffect(() => {
    if (adderError === undefined) return;
    const isMissingView =
      getRpcError(adderError)?.code === IPA_ERROR_CODES.NOT_FOUND;
    dispatch(
      addAlert({
        name: "idoverrideuser-adder-error",
        title: isMissingView
          ? t("members.noTrustView", { view: DEFAULT_TRUST_VIEW })
          : describeError(adderError),
        variant: isMissingView ? "warning" : "danger",
      })
    );
  }, [adderError, dispatch, t]);

  const availableItems = useMemo<AvailableItems[]>(() => {
    if (idOverrideUsersQuery.data && !idOverrideUsersQuery.isFetching) {
      const overrideUsers = idOverrideUsersQuery.data;
      const items: AvailableItems[] = overrideUsers.map((user) => {
        // the member is named by the overridden AD user (the anchor)
        const displayName = String(
          user.ipaoriginaluid || user.ipaanchoruuid || user.uid
        );
        return {
          key: displayName,
          title:
            displayName + (user.description ? ` (${user.description})` : ""),
        };
      });

      return items.filter(
        (item) =>
          !member_idoverrideuser.includes(item.key) && item.key !== props.id
      );
    }
    return [];
  }, [
    idOverrideUsersQuery.data,
    idOverrideUsersQuery.isFetching,
    member_idoverrideuser,
    props.id,
  ]);

  // Shows the outcome of an add/remove request; true if all succeeded
  const handleResponse = (
    response: MemberResponse,
    operation: "add" | "remove"
  ) => {
    const data = "data" in response ? response.data : undefined;
    const error =
      "error" in response && response.error
        ? response.error
        : (data?.error as ErrorResult | undefined);
    if (error) {
      dispatch(
        addAlert({
          name: operation + "-member-error",
          title: describeError(error as Parameters<typeof describeError>[0]),
          variant: "danger",
        })
      );
      return false;
    }
    const failed = failedMembers(data);
    if (failed.length > 0) {
      dispatch(
        addAlert({
          name: operation + "-member-error",
          title: failed.join(", "),
          variant: "danger",
        })
      );
    }
    const completed = (
      data?.result as unknown as { completed?: number } | undefined
    )?.completed;
    if (completed === undefined || completed > 0) {
      const name = props.id;
      let title: string;
      if (operation === "add") {
        title = isGroup
          ? t("members.addedToGroup", { name })
          : t("members.addedToRole", { name });
      } else {
        title = isGroup
          ? t("members.removedFromGroup", { name })
          : t("members.removedFromRole", { name });
      }
      dispatch(
        addAlert({
          name:
            operation === "add"
              ? "add-member-success"
              : "remove-members-success",
          title,
          variant: "success",
        })
      );
    }
    return failed.length === 0;
  };

  const onAddIdOverrideUser = (items: AvailableItems[]) => {
    const newIdOverrideNames = items.map((item) => item.key);
    if (props.id === undefined || newIdOverrideNames.length === 0) {
      return;
    }

    const payload = {
      entryName: props.id,
      entityType: "idoverrideuser",
      idsToAdd: newIdOverrideNames,
    };

    setSpinning(true);
    const request = isGroup
      ? addGroupMembers(payload)
      : addRoleMembers(payload);
    request.then((response) => {
      if (handleResponse(response, "add")) {
        setShowAddModal(false);
      }
      props.onRefreshData();
      setSpinning(false);
    });
  };

  const onDeleteIdOverrideUser = () => {
    const payload = {
      entryName: props.id,
      entityType: "idoverrideuser",
      idsToAdd: selectedItems,
    };

    setSpinning(true);
    const request = isGroup
      ? removeGroupMembers(payload)
      : removeRoleMembers(payload);
    request.then((response) => {
      if (handleResponse(response, "remove")) {
        setSelectedItems([]);
        setShowDeleteModal(false);
        setPage(1);
      }
      props.onRefreshData();
      setSpinning(false);
    });
  };

  return (
    <>
      <MemberOfToolbar
        searchPlaceholder={t("members.search")}
        searchAriaLabel={t("members.search")}
        refreshButtonEnabled={isRefreshButtonEnabled}
        onRefreshButtonClick={props.onRefreshData}
        deleteButtonEnabled={isDeleteEnabled}
        onDeleteButtonClick={() => setShowDeleteModal(true)}
        addButtonEnabled={isAddButtonEnabled}
        onAddButtonClick={() => setShowAddModal(true)}
        helpIconEnabled={true}
        totalItems={member_idoverrideuser.length}
      />
      <MemberTable
        entityList={itemsToShow}
        idKey="id"
        from="idoverrideuser"
        columnNamesToShow={columnNames}
        propertiesToShow={itemsToShow}
        checkedItems={selectedItems}
        onCheckItemsChange={setSelectedItems}
        showTableRows={showTableRows}
      />
      <PaginationLayout
        list={[]}
        totalCount={member_idoverrideuser.length}
        variant={PaginationVariant.bottom}
        widgetId="pagination-options-menu-bottom"
        className="pf-v6-u-pb-0 pf-v6-u-pr-md"
      />
      {showAddModal && (
        <MemberOfAddModal
          showModal={showAddModal}
          onCloseModal={() => setShowAddModal(false)}
          availableItems={availableItems}
          onAdd={onAddIdOverrideUser}
          searchProps={{ onSearchTextChange: setAdderSearchValue }}
          title={
            isGroup
              ? t("members.addToGroupTitle", { name: props.id })
              : t("members.addToRoleTitle", { name: props.id })
          }
          ariaLabel={
            isGroup
              ? t("members.addToGroupTitle", { name: props.id })
              : t("members.addToRoleTitle", { name: props.id })
          }
          spinning={spinning}
        />
      )}
      {showDeleteModal && someItemSelected && (
        <MemberOfDeleteModal
          showModal={showDeleteModal}
          onCloseModal={() => setShowDeleteModal(false)}
          title={
            isGroup
              ? t("members.removeFromGroupTitle", { name: props.id })
              : t("members.removeFromRoleTitle", { name: props.id })
          }
          onDelete={onDeleteIdOverrideUser}
          spinning={spinning}
        >
          <MemberTable
            entityList={member_idoverrideuser.filter((item) =>
              selectedItems.includes(item)
            )}
            idKey="id"
            from="idoverrideuser"
            columnNamesToShow={columnNames}
            propertiesToShow={member_idoverrideuser.filter((item) =>
              selectedItems.includes(item)
            )}
            showTableRows
          />
        </MemberOfDeleteModal>
      )}
    </>
  );
};

export default MembersUserIdOverride;
