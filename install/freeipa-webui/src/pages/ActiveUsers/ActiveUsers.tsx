import { updateSelection } from "src/utils/selectedPerPage";
import { useSearchParams } from "react-router";
import {
  ColumnsIcon,
  PlusIcon,
  RedoIcon,
  FilterIcon,
} from "@patternfly/react-icons";
import {
  FormSelect,
  FormSelectOption,
  Dropdown,
  DropdownList,
  MenuToggle,
} from "@patternfly/react-core";
import { useTranslation } from "src/i18n";
import React, { useEffect, useState } from "react";
// Self-service variant (non-admin profiles)
import { withSelfServiceVariant } from "src/components/SelfService/withSelfServiceVariant";
// PatternFly
import {
  PageSection,
  PaginationVariant,
  Button,
  DropdownItem,
  ToolbarItemVariant,
  PageSectionVariants,
  FlexItem,
  Flex,
  Content,
} from "@patternfly/react-core";
// PatternFly table
import {
  InnerScrollContainer,
  OuterScrollContainer,
} from "@patternfly/react-table";
// Data types
import { User } from "src/utils/datatypes/globalDataTypes";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Redux
import { useAppSelector, useAppDispatch } from "src/store/hooks";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
import KebabLayout from "src/components/layouts/KebabLayout";
import SecondaryButton from "src/components/layouts/SecondaryButton";
import ToolbarLayout from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import ModalWithFormLayout from "src/components/layouts/ModalWithFormLayout";
// Tables
import UsersTable from "../../components/tables/UsersTable";
// Components
import PaginationLayout from "../../components/layouts/PaginationLayout";
import BulkSelectorPrep from "src/components/BulkSelectorPrep";
// Modals
import AddUser from "src/components/modals/UserModals/AddUser";
import DeleteUsers from "src/components/modals/UserModals/DeleteUsers";
import DisableEnableUsers from "src/components/modals/UserModals/DisableEnableUsers";
// Hooks
import { addAlert } from "src/store/Global/alerts-slice";
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// Utils
import { API_VERSION_BACKUP, isUserSelectable } from "src/utils/utils";
import {
  getSelectedPerPageData,
  ipaPrimaryKey,
} from "src/utils/selectedPerPage";
// RPC client
import { GenericPayload } from "src/services/rpc";
import {
  useGettingActiveUserQuery,
  useAutoMemberRebuildUsersMutation,
} from "src/services/rpcUsers";
// Errors
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
import useApiError from "src/hooks/useApiError";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
import GlobalErrors from "src/components/errors/GlobalErrors";
import ModalErrors from "src/components/errors/ModalErrors";

const ActiveUsers = () => {
  const { t } = useTranslation("self-service");
  const dispatch = useAppDispatch();
  useContextualHelpTopic("active-users");

  // Update current route data to Redux and highlight the current page in the Nav bar
  useUpdateRoute({ pathname: "active-users" });

  // Retrieve API version from environment data
  const apiVersion = useAppSelector(
    (state) => state.global.environment.api_version
  ) as string;

  const [activeUsersList, setActiveUsersList] = useState<User[]>([]);

  // Define 'executeCommand' to execute simple commands (via Mutation)
  const [executeAutoMemberRebuild] = useAutoMemberRebuildUsersMutation();

  // URL parameters: page number, page size, search value
  const { page, perPage, searchValue } = useListPageSearchParams();

  const [params, setParams] = useSearchParams();
  const lock = params.get("locked");
  const title = params.get("title") || "";
  const ou = params.get("ou") || "";
  const [showFilters, setShowFilters] = useState(!!(title || ou));
  const [showColumns, setShowColumns] = useState(false);
  const [hidden, setHidden] = useState<string[]>(["uidnumber"]);
  const changeFilter = (values: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(values)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    next.delete("p");
    setParams(next, { replace: true });
  };
  // Handle API calls errors
  const globalErrors = useApiError([]);
  const modalErrors = useApiError([]);

  // Main states - what user can define / what we could use in page URL
  const [totalCount, setUsersTotalCount] = useState<number>(0);

  // Page indexes
  // - Ensure 'firstUserIdx' is always >= 0
  const firstUserIdx = Math.max(0, (page - 1) * perPage);
  const lastUserIdx = page * perPage;

  // Derived states - what we get from API
  const userDataResponse = useGettingActiveUserQuery({
    searchValue: searchValue,
    userFilters: {
      title,
      ou,
      nsaccountlock:
        lock === "true" ? true : lock === "false" ? false : undefined,
    },
    sizeLimit: 0,
    apiVersion: apiVersion || API_VERSION_BACKUP,
    startIdx: firstUserIdx,
    stopIdx: lastUserIdx,
  } as GenericPayload);

  const {
    data: batchResponse,
    isFetching: isBatchFetching,
    error: batchError,
  } = userDataResponse;

  // Handle data when the API call is finished
  useEffect(() => {
    if (userDataResponse.isFetching) {
      // Reset selected users on refresh
      setUsersTotalCount(0);
      globalErrors.clear();
      return;
    }

    // API response: Success
    if (
      userDataResponse.isSuccess &&
      userDataResponse.data &&
      batchResponse !== undefined
    ) {
      const usersListResult = batchResponse.result.results;
      const totalCount = batchResponse.result.totalCount;
      const usersListSize = batchResponse.result.count;
      const usersList: User[] = [];

      for (let i = 0; i < usersListSize; i++) {
        usersList.push(usersListResult[i].result);
      }

      setUsersTotalCount(totalCount);
      // Update the list of users
      setActiveUsersList(usersList);
    }

    // API response: Error
    if (
      !userDataResponse.isLoading &&
      userDataResponse.isError &&
      userDataResponse.error !== undefined
    ) {
      // Expired sessions are handled by the central baseQuery (login
      // dialog + retry); anything else is shown as an error.
      if (
        globalErrors.get("error-loading-data")?.error !== userDataResponse.error
      ) {
        globalErrors.addError(
          userDataResponse.error,
          "Error when loading data",
          "error-loading-data"
        );
      }
    }
  }, [userDataResponse]);

  // Refresh button handling
  const refreshUsersData = () => {
    // Reset selected users on refresh
    setUsersTotalCount(0);
    clearSelectedUsers();

    userDataResponse.refetch();
  };

  // 'Delete' button state
  const [isDeleteButtonDisabled, setIsDeleteButtonDisabled] =
    useState<boolean>(true);

  const updateIsDeleteButtonDisabled = (value: boolean) => {
    setIsDeleteButtonDisabled(value);
  };

  // If some entries have been deleted, restore the selectedUsers list
  const [isDeletion, setIsDeletion] = useState(false);

  const updateIsDeletion = (value: boolean) => {
    setIsDeletion(value);
  };

  // 'Enable' button state
  const [isEnableButtonDisabled, setIsEnableButtonDisabled] =
    useState<boolean>(true);

  const updateIsEnableButtonDisabled = (value: boolean) => {
    setIsEnableButtonDisabled(value);
  };

  // 'Disable' button state
  const [isDisableButtonDisabled, setIsDisableButtonDisabled] =
    useState<boolean>(true);

  const updateIsDisableButtonDisabled = (value: boolean) => {
    setIsDisableButtonDisabled(value);
  };

  // If some entries' status has been updated, unselect selected rows
  const [isDisableEnableOp, setIsDisableEnableOp] = useState(false);

  const updateIsDisableEnableOp = (value: boolean) => {
    setIsDisableEnableOp(value);
  };

  const [selectedUsers, setSelectedUsers] = useState<User[]>([]);

  useEffect(() => setSelectedUsers([]), [lock, title, ou, searchValue]);

  const clearSelectedUsers = () => {
    const emptyList: User[] = [];
    setSelectedUsers(emptyList);
  };

  // [API call] 'Rebuild auto membership'
  const onRebuildAutoMembership = () => {
    // Task can potentially run for a very long time, give feed back that we
    // at least started the task
    dispatch(
      addAlert({
        name: "rebuild-automember-start",
        title:
          "Starting automember rebuild membership task (this may take a long time to complete) ...",
        variant: "info",
      })
    );

    // Prepare payload
    const userList = selectedUsers.map((user) => ipaPrimaryKey(user.uid));

    executeAutoMemberRebuild(userList).then((result) => {
      if ("data" in result) {
        const automemberError = result.data?.error as
          | FetchBaseQueryError
          | SerializedError;

        if (automemberError) {
          // alert: error
          let error: string | undefined = "";
          if ("error" in automemberError) {
            error = automemberError.error;
          } else if ("message" in automemberError) {
            error = automemberError.message;
          }

          dispatch(
            addAlert({
              name: "rebuild-automember-error",
              title: error || "Error when rebuilding membership",
              variant: "danger",
            })
          );
        } else {
          // alert: success
          dispatch(
            addAlert({
              name: "rebuild-automember-success",
              title: "Automember rebuild membership task completed",
              variant: "success",
            })
          );
        }
        // Hide modal
        setIsMembershipModalOpen(!isMembershipModalOpen);
      }
    });
  };

  // 'Rebuild auto membership' modal
  const [isMembershipModalOpen, setIsMembershipModalOpen] = useState(false);

  const membershipModalActions: JSX.Element[] = [
    <Button
      data-cy="modal-button-ok"
      key="rebuild-auto-membership"
      variant="primary"
      type="submit"
      form="rebuild-auto-membership-modal"
    >
      {t("common:actions.ok")}
    </Button>,
    <Button
      data-cy="modal-button-cancel"
      key="cancel-rebuild-auto-membership"
      variant="link"
      onClick={() => setIsMembershipModalOpen(!isMembershipModalOpen)}
    >
      {t("common:actions.cancel")}
    </Button>,
  ];

  // 'Rebuild auto membership' modal fields: Confirmation question
  const confirmationQuestion = [
    {
      id: "question-text",
      pfComponent: (
        <Content component="p">{t("common:workspace.actionWarning")}</Content>
      ),
    },
  ];

  // Dropdown kebab
  const [kebabIsOpen, setKebabIsOpen] = useState(false);

  const dropdownItems = [
    <DropdownItem
      data-cy="active-users-kebab-rebuild-auto-membership"
      key="action"
      component="button"
      onClick={() => setIsMembershipModalOpen(!isMembershipModalOpen)}
    >
      {t("common:workspace.rebuild")}
    </DropdownItem>,
  ];

  const onKebabToggle = () => {
    setKebabIsOpen(!kebabIsOpen);
  };

  const onDropdownSelect = (
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    event?: React.MouseEvent<Element, MouseEvent> | undefined
  ) => {
    setKebabIsOpen(!kebabIsOpen);
  };

  // Modals functionality
  const [showAddModal, setShowAddModal] = useState(false);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [showEnableDisableModal, setShowEnableDisableModal] = useState(false);
  const [enableDisableOptionSelected, setEnableDisableOptionSelected] =
    useState(false);
  const onAddClickHandler = () => {
    setShowAddModal(true);
  };

  const onCloseAddModal = () => {
    setShowAddModal(false);
  };

  const onAddModalToggle = () => {
    setShowAddModal(!showAddModal);
  };

  const onDeleteHandler = () => {
    setShowDeleteModal(true);
  };

  const onOpenDeleteModal = () => {
    setShowDeleteModal(true);
  };

  const onCloseDeleteModal = () => {
    setShowDeleteModal(false);
  };

  const onDeleteModalToggle = () => {
    setShowDeleteModal(!showDeleteModal);
  };

  const onEnableDisableHandler = (optionClicked: boolean) => {
    setIsDeleteButtonDisabled(true); // prevents 'Delete' button to be enabled
    setIsEnableButtonDisabled(true); // prevents 'Enable' button to be enabled
    setIsDisableButtonDisabled(true); // prevents 'Disable' button to be enabled
    setEnableDisableOptionSelected(optionClicked);
    setShowEnableDisableModal(true);
  };

  const onEnableDisableModalToggle = () => {
    setIsEnableButtonDisabled(true); // prevents 'Enable' button to be enabled
    setIsDisableButtonDisabled(true); // prevents 'Disable' button to be enabled
    setShowEnableDisableModal(!showEnableDisableModal);
  };

  // Table-related shared functionality
  // - Selectable checkboxes on table
  const selectableUsersTable = activeUsersList.filter(isUserSelectable); // elements per Table

  const updateSelectedUsers = (items: User[], select: boolean) => {
    setSelectedUsers((current) =>
      updateSelection(current, items, select, (item) => item.uid)
    );
  };

  // - Helper method to set the selected users from the table
  const setUserSelected = (user: User, isSelecting = true) => {
    if (isUserSelectable(user)) {
      updateSelectedUsers([user], isSelecting);
    }
  };

  // Data wrappers
  // TODO: Better separation of concerts
  // - 'BulkSelectorUsersPrep'
  const usersBulkSelectorData = {
    selected: selectedUsers,
    updateSelected: updateSelectedUsers,
    selectableTable: selectableUsersTable,
    nameAttr: "uid",
  };

  const buttonsData = {
    updateIsDeleteButtonDisabled,
    updateIsEnableButtonDisabled,
    updateIsDisableButtonDisabled,
    updateIsDisableEnableOp,
  };

  const selectedPerPageData = getSelectedPerPageData(
    activeUsersList,
    selectedUsers.map((item) => ipaPrimaryKey(item.uid)),
    (item) => ipaPrimaryKey(item.uid)
  );

  // 'DeleteUsers'
  const deleteUsersButtonsData = {
    updateIsDeleteButtonDisabled,
    updateIsDeletion,
  };

  const selectedUsersData = {
    selectedUsers,
    clearSelectedUsers,
  };

  // 'DisableEnableUsers'
  const disableEnableButtonsData = {
    updateIsEnableButtonDisabled,
    updateIsDisableButtonDisabled,
    updateIsDisableEnableOp,
  };

  // 'UsersTable'
  const usersTableData = {
    isUserSelectable,
    selectedUsers,
    selectableUsersTable,
    setUserSelected,
    clearSelectedUsers,
  };

  const usersTableButtonsData = {
    updateIsDeleteButtonDisabled,
    updateIsEnableButtonDisabled,
    updateIsDisableButtonDisabled,
    isDeletion,
    updateIsDeletion,
    isDisableEnableOp,
    updateIsDisableEnableOp,
  };

  // List of Toolbar items
  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <BulkSelectorPrep
          list={activeUsersList}
          shownElementsList={activeUsersList}
          elementData={usersBulkSelectorData}
          buttonsData={buttonsData}
          selectedPerPageData={selectedPerPageData}
        />
      ),
    },
    {
      key: 1,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("users.searchAria")}
          placeholder={t("common:workspace.userSearch")}
          isDisabled={isBatchFetching}
        />
      ),
      toolbarItemVariant: ToolbarItemVariant.label,
      toolbarItemGap: { default: "gapMd" },
    },
    {
      key: 2,
      element: (
        <FormSelect
          aria-label={t("common:labels.status")}
          value={lock ?? ""}
          onChange={(_, value) => changeFilter({ locked: value })}
        >
          <FormSelectOption value="" label={t("common:workspace.allStatus")} />
          <FormSelectOption
            value="false"
            label={t("common:workspace.active")}
          />
          <FormSelectOption value="true" label={t("common:labels.disabled")} />
        </FormSelect>
      ),
    },
    {
      key: 3,
      element: (
        <Button
          data-cy="users-more-filters"
          variant="secondary"
          icon={<FilterIcon />}
          aria-expanded={showFilters}
          onClick={() => setShowFilters(!showFilters)}
        >
          {t("common:workspace.filters")}
          {ou || title ? " (" + (Number(!!ou) + Number(!!title)) + ")" : ""}
        </Button>
      ),
    },
    {
      key: 4,
      element: (
        <SecondaryButton
          dataCy="active-users-button-delete"
          isDisabled={isDeleteButtonDisabled || isBatchFetching}
          onClickHandler={onDeleteHandler}
        >
          {t("common:actions.delete")}
        </SecondaryButton>
      ),
    },
    {
      key: 6,
      element: (
        <SecondaryButton
          dataCy="active-users-button-disable"
          isDisabled={isDisableButtonDisabled || isBatchFetching}
          onClickHandler={() => onEnableDisableHandler(true)}
        >
          {t("common:actions.disable")}
        </SecondaryButton>
      ),
    },
    {
      key: 7,
      element: (
        <SecondaryButton
          dataCy="active-users-button-enable"
          isDisabled={isEnableButtonDisabled || isBatchFetching}
          onClickHandler={() => onEnableDisableHandler(false)}
        >
          {t("common:actions.enable")}
        </SecondaryButton>
      ),
    },
    {
      key: 9,
      toolbarItemAlignment: { default: "alignEnd" },
      element: (
        <Dropdown
          data-cy="users-columns"
          isOpen={showColumns}
          onOpenChange={setShowColumns}
          popperProps={{ position: "right" }}
          toggle={(ref) => (
            <MenuToggle
              data-cy="users-toggle-columns"
              ref={ref}
              icon={<ColumnsIcon />}
              isExpanded={showColumns}
              onClick={() => setShowColumns(!showColumns)}
            >
              {t("common:workspace.columns")}
            </MenuToggle>
          )}
        >
          <DropdownList>
            {(["uidnumber", "mail", "title", "telephonenumber"] as const).map(
              (k) => (
                <DropdownItem
                  data-cy={"users-column-" + k}
                  key={k}
                  role="menuitemcheckbox"
                  aria-checked={!hidden.includes(k)}
                  onClick={() =>
                    setHidden((current) =>
                      current.includes(k)
                        ? current.filter((x) => x !== k)
                        : [...current, k]
                    )
                  }
                >
                  <span aria-hidden="true">
                    {hidden.includes(k) ? "　" : "✓"}
                  </span>{" "}
                  {t(`users.columns.${k}`)}
                </DropdownItem>
              )
            )}
          </DropdownList>
        </Dropdown>
      ),
    },
  ];

  // Render 'Active users'
  return (
    <div className="ipa-users">
      <PageSection hasBodyWrapper={false} variant={PageSectionVariants.default}>
        <div className="ipa-page-heading">
          <div className="ipa-value">
            <TitleLayout
              id="active-users-title"
              headingLevel="h1"
              text={t("nav:items.active-users")}
            />
            {!isBatchFetching && (
              <small>
                {t("common:workspace.entries", { count: totalCount })}
              </small>
            )}
          </div>
          <div className="ipa-value">
            <Button
              variant="plain"
              data-cy="active-users-button-refresh"
              onClick={refreshUsersData}
              isDisabled={isBatchFetching}
              icon={<RedoIcon />}
              aria-label={t("common:actions.refresh")}
              title={t("common:actions.refresh")}
            />
            <Button
              data-cy="active-users-button-add"
              onClick={onAddClickHandler}
              isDisabled={isBatchFetching}
              variant="primary"
              icon={<PlusIcon />}
            >
              {t("common:workspace.addUser")}
            </Button>
            <KebabLayout
              dataCy="active-users-kebab"
              onDropdownSelect={onDropdownSelect}
              onKebabToggle={onKebabToggle}
              idKebab="main-dropdown-kebab"
              isKebabOpen={kebabIsOpen}
              dropdownItems={isBatchFetching ? [] : dropdownItems}
              isDisabled={isBatchFetching}
            />
          </div>
        </div>
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled={false}>
        <Flex direction={{ default: "column" }}>
          <FlexItem>
            <ToolbarLayout
              toolbarItems={toolbarItems.filter(
                (item) =>
                  selectedUsers.length > 0 ||
                  ![4, 6, 7].includes(Number(item.key))
              )}
            />
            {showFilters && (
              <form
                className="ipa-value ipa-filter"
                key={JSON.stringify([ou, title])}
                onSubmit={(e) => {
                  e.preventDefault();
                  const form = new FormData(e.currentTarget);
                  changeFilter({
                    title: String(form.get("title") || "").trim(),
                    ou: String(form.get("ou") || "").trim(),
                  });
                }}
              >
                <label>
                  {t("users.columns.title")}
                  <input name="title" defaultValue={title} />
                </label>
                <label>
                  {t("common:workspace.unit")}
                  <input name="ou" defaultValue={ou} />
                </label>
                <Button data-cy="users-apply-filters" type="submit">
                  {t("common:actions.apply")}
                </Button>
                <Button
                  data-cy="users-clear-filters"
                  variant="link"
                  type="button"
                  onClick={() => {
                    changeFilter({ title: "", ou: "", locked: "" });
                    setShowFilters(false);
                  }}
                >
                  {t("common:actions.clearFilters")}
                </Button>
              </form>
            )}
          </FlexItem>
          <FlexItem>
            <OuterScrollContainer>
              <InnerScrollContainer>
                {batchError !== undefined && batchError ? (
                  <GlobalErrors errors={globalErrors.getAll()} />
                ) : (
                  <UsersTable
                    hiddenColumns={hidden}
                    shownElementsList={activeUsersList}
                    from="active-users"
                    showTableRows={!isBatchFetching}
                    usersData={usersTableData}
                    buttonsData={usersTableButtonsData}
                    paginationData={selectedPerPageData}
                    searchValue={searchValue}
                  />
                )}
              </InnerScrollContainer>
            </OuterScrollContainer>
          </FlexItem>
          <FlexItem style={{ flex: "0 0 auto", position: "sticky", bottom: 0 }}>
            <PaginationLayout
              list={activeUsersList}
              totalCount={totalCount}
              variant={PaginationVariant.bottom}
              widgetId="pagination-options-menu-bottom"
            />
          </FlexItem>
        </Flex>
      </PageSection>
      <AddUser
        show={showAddModal}
        from="active-users"
        handleModalToggle={onAddModalToggle}
        onOpenAddModal={onAddClickHandler}
        onCloseAddModal={onCloseAddModal}
        onRefresh={refreshUsersData}
      />
      <DeleteUsers
        show={showDeleteModal}
        from="active-users"
        handleModalToggle={onDeleteModalToggle}
        selectedUsersData={selectedUsersData}
        buttonsData={deleteUsersButtonsData}
        onRefresh={refreshUsersData}
        onCloseDeleteModal={onCloseDeleteModal}
        onOpenDeleteModal={onOpenDeleteModal}
      />
      <DisableEnableUsers
        show={showEnableDisableModal}
        from="active-users"
        handleModalToggle={onEnableDisableModalToggle}
        optionSelected={enableDisableOptionSelected}
        selectedUsersData={selectedUsersData}
        buttonsData={disableEnableButtonsData}
        onRefresh={refreshUsersData}
      />
      <ModalErrors
        errors={modalErrors.getAll()}
        dataCy="active-users-modal-error"
      />
      {isMembershipModalOpen && (
        <ModalWithFormLayout
          dataCy="rebuild-auto-membership-modal"
          variantType="medium"
          modalPosition="top"
          offPosition="76px"
          title={t("common:workspace.rebuild")}
          formId="rebuild-auto-membership-modal"
          fields={confirmationQuestion}
          show={isMembershipModalOpen}
          onClose={() => setIsMembershipModalOpen(!isMembershipModalOpen)}
          onSubmit={onRebuildAutoMembership}
          actions={membershipModalActions}
        />
      )}
    </div>
  );
};

export default withSelfServiceVariant(
  ActiveUsers,
  () => import("src/pages/SelfService/SelfServiceUsers")
);
