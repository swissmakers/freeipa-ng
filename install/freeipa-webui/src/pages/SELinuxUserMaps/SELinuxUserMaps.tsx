import React from "react";
// PatternFly
import {
  Flex,
  FlexItem,
  PageSection,
  PaginationVariant,
  ToolbarItemVariant,
} from "@patternfly/react-core";
import {
  InnerScrollContainer,
  OuterScrollContainer,
} from "@patternfly/react-table";
// Data types
import { SELinuxUserMap } from "src/utils/datatypes/globalDataTypes";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import useApiError from "src/hooks/useApiError";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
import { toggleHelpPanel } from "src/store/Global/contextual-help-slice";
// Redux
import { useAppDispatch } from "src/store/hooks";
// RPC
import { useGetSelinuxUserMapsFullDataQuery } from "src/services/rpcSelinuxUserMaps";
// Utils
import { apiToSelinuxUserMap } from "src/utils/selinuxUserMapUtils";
import { isSelinuxUserMapSelectable } from "src/utils/utils";
import {
  getSelectedPerPageData,
  ipaPrimaryKey,
} from "src/utils/selectedPerPage";
// React router
// Components
import ToolbarLayout, {
  ToolbarItem,
} from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import SecondaryButton from "src/components/layouts/SecondaryButton";
import HelpTextWithIconLayout from "src/components/layouts/HelpTextWithIconLayout";

import PaginationLayout from "src/components/layouts/PaginationLayout";
import TitleLayout from "src/components/layouts/TitleLayout";
import GlobalErrors from "src/components/errors/GlobalErrors";
import MainTable from "src/components/tables/MainTable";
import BulkSelectorPrep from "src/components/BulkSelectorPrep";
import AddSelinuxUserMapModal from "src/components/modals/SelinuxUserMapModals/AddSelinuxUserMapModal";
import DeleteSelinuxUserMapsModal from "src/components/modals/SelinuxUserMapModals/DeleteSelinuxUserMapsModal";
import EnableDisableSelinuxUserMapsModal from "src/components/modals/SelinuxUserMapModals/EnableDisableSelinuxUserMapsModal";
// i18n
import { useTranslation } from "src/i18n";

const SELinuxUserMaps = () => {
  const { t } = useTranslation("automount-selinux");
  // Contextual help panel

  const dispatch = useAppDispatch();
  useContextualHelpTopic("selinux-user-maps");

  useUpdateRoute({
    pathname: "selinux-user-maps",
  });

  const { page, perPage, searchValue } = useListPageSearchParams();

  const globalErrors = useApiError([]);

  const firstIdx = (page - 1) * perPage;
  const lastIdx = page * perPage;

  const mapsResponse = useGetSelinuxUserMapsFullDataQuery({
    searchValue,
    sizelimit: 0, // all entries (paginated client side)
    startIdx: firstIdx,
    stopIdx: lastIdx,
  });

  const { data, isFetching, error } = mapsResponse;

  React.useEffect(() => {
    if (mapsResponse.isFetching) {
      // clear() always sets a new list: only call it when there is
      // something to clear, or the page re-renders in a loop while fetching
      if (globalErrors.getAll().length > 0) globalErrors.clear();
      return;
    }

    if (
      !mapsResponse.isLoading &&
      mapsResponse.isError &&
      mapsResponse.error !== undefined
    ) {
      // Expired sessions are handled by the central baseQuery (login
      // dialog + retry); anything else is shown as an error.
      if (
        globalErrors.get("error-loading-data")?.error !== mapsResponse.error
      ) {
        globalErrors.addError(
          mapsResponse.error,
          t("selinux.list.loadError"),
          "error-loading-data"
        );
      }
    }
  }, [mapsResponse, globalErrors]);

  const selinuxUserMaps = React.useMemo(() => {
    if (mapsResponse.isSuccess && mapsResponse.data && data !== undefined) {
      const listResult = data.result.results;
      const listSize = data.result.count;
      const elementsList: SELinuxUserMap[] = [];

      for (let i = 0; i < listSize; i++) {
        elementsList.push(apiToSelinuxUserMap(listResult[i].result));
      }

      return elementsList;
    }
    return [];
  }, [data, mapsResponse.isSuccess, mapsResponse.data]);

  const totalCount = React.useMemo(() => {
    if (mapsResponse.isSuccess && mapsResponse.data) {
      return mapsResponse.data.result.totalCount;
    }
    return 0;
  }, [mapsResponse.isSuccess, mapsResponse.data]);

  const [selectedElements, setSelectedElements] = React.useState<
    SELinuxUserMap[]
  >([]);

  const refreshData = () => {
    setSelectedElements([]);
    mapsResponse.refetch();
  };

  const [isDeleteButtonDisabled, setIsDeleteButtonDisabled] =
    React.useState<boolean>(true);
  const [isDeletion, setIsDeletion] = React.useState<boolean>(false);
  const [isEnableButtonDisabled, setIsEnableButtonDisabled] =
    React.useState<boolean>(true);
  const [isDisableButtonDisabled, setIsDisableButtonDisabled] =
    React.useState<boolean>(true);

  const selectableMapsTable = selinuxUserMaps.filter(
    isSelinuxUserMapSelectable
  );

  const updateSelectedMaps = (maps: SELinuxUserMap[], isSelected: boolean) => {
    let newSelectedMaps: SELinuxUserMap[] = [];
    if (isSelected) {
      newSelectedMaps = JSON.parse(JSON.stringify(selectedElements));
      for (let i = 0; i < maps.length; i++) {
        if (selectedElements.find((selected) => selected.cn === maps[i].cn)) {
          continue;
        }
        newSelectedMaps.push(maps[i]);
      }
    } else {
      for (let i = 0; i < selectedElements.length; i++) {
        let found = false;
        for (let ii = 0; ii < maps.length; ii++) {
          if (selectedElements[i].cn === maps[ii].cn) {
            found = true;
            break;
          }
        }
        if (!found) {
          newSelectedMaps.push(selectedElements[i]);
        }
      }
    }
    setSelectedElements(newSelectedMaps);
    setIsDeleteButtonDisabled(newSelectedMaps.length === 0);
  };

  const setMapSelected = (map: SELinuxUserMap, isSelecting = true) => {
    if (isSelinuxUserMapSelectable(map)) {
      updateSelectedMaps([map], isSelecting);
    }
  };

  const selectedPerPageData = getSelectedPerPageData(
    selinuxUserMaps,
    selectedElements.map((item) => ipaPrimaryKey(item.cn)),
    (item) => ipaPrimaryKey(item.cn)
  );

  const bulkSelectorData = {
    selected: selectedElements,
    updateSelected: updateSelectedMaps,
    selectableTable: selectableMapsTable,
    nameAttr: "cn",
  };

  const [showAddModal, setShowAddModal] = React.useState<boolean>(false);
  const [showDeleteModal, setShowDeleteModal] = React.useState<boolean>(false);
  const [showEnableDisableModal, setShowEnableDisableModal] =
    React.useState<boolean>(false);
  const [operation, setOperation] = React.useState<"enable" | "disable">(
    "disable"
  );

  const onEnableOperation = () => {
    setOperation("enable");
    setShowEnableDisableModal(true);
  };

  const onDisableOperation = () => {
    setOperation("disable");
    setShowEnableDisableModal(true);
  };

  const columnNames = [
    t("selinux.fields.cn"),
    t("selinux.fields.ipaselinuxuser"),
    t("common:labels.status"),
    t("common:labels.description"),
  ];
  const keyNames = ["cn", "ipaselinuxuser", "ipaenabledflag", "description"];

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <BulkSelectorPrep
          list={selinuxUserMaps}
          shownElementsList={selinuxUserMaps}
          elementData={bulkSelectorData}
          buttonsData={{
            updateIsDeleteButtonDisabled: setIsDeleteButtonDisabled,
          }}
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
          ariaLabel={t("selinux.list.searchLabel")}
          placeholder={t("common:actions.search")}
        />
      ),
      toolbarItemVariant: ToolbarItemVariant.label,
      toolbarItemGap: { default: "gapMd" },
    },
    {
      key: 2,
      toolbarItemVariant: ToolbarItemVariant.separator,
    },
    {
      key: 3,
      element: (
        <SecondaryButton
          dataCy="selinux-user-maps-button-refresh"
          onClickHandler={refreshData}
          isDisabled={isFetching}
        >
          {t("common:actions.refresh")}
        </SecondaryButton>
      ),
    },
    {
      key: 4,
      element: (
        <SecondaryButton
          isDisabled={isDeleteButtonDisabled || isFetching}
          dataCy="selinux-user-maps-button-delete"
          onClickHandler={() => setShowDeleteModal(true)}
        >
          {t("common:actions.delete")}
        </SecondaryButton>
      ),
    },
    {
      key: 5,
      element: (
        <SecondaryButton
          isDisabled={isFetching}
          dataCy="selinux-user-maps-button-add"
          onClickHandler={() => setShowAddModal(true)}
        >
          {t("common:actions.add")}
        </SecondaryButton>
      ),
    },
    {
      key: 6,
      element: (
        <SecondaryButton
          isDisabled={isDisableButtonDisabled || isFetching}
          onClickHandler={onDisableOperation}
          dataCy="selinux-user-maps-button-disable"
        >
          {t("common:actions.disable")}
        </SecondaryButton>
      ),
    },
    {
      key: 7,
      element: (
        <SecondaryButton
          isDisabled={isEnableButtonDisabled || isFetching}
          onClickHandler={onEnableOperation}
          dataCy="selinux-user-maps-button-enable"
        >
          {t("common:actions.enable")}
        </SecondaryButton>
      ),
    },
    {
      key: 8,
      toolbarItemVariant: ToolbarItemVariant.separator,
    },
    {
      key: 9,
      element: (
        <HelpTextWithIconLayout
          textContent={t("shared.help")}
          onClick={() => dispatch(toggleHelpPanel())}
        />
      ),
    },
    {
      key: 10,
      element: (
        <PaginationLayout
          list={selinuxUserMaps}
          totalCount={totalCount}
          widgetId="pagination-options-menu-top"
          isCompact={true}
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  return (
    <>
      <div>
        <PageSection hasBodyWrapper={false}>
          <TitleLayout
            id="selinux-user-maps-title"
            headingLevel="h1"
            text={t("selinux.list.title")}
          />
        </PageSection>
        <PageSection hasBodyWrapper={false} isFilled={false}>
          <Flex direction={{ default: "column" }}>
            <FlexItem>
              <ToolbarLayout toolbarItems={toolbarItems} />
            </FlexItem>
            <FlexItem style={{ flex: "0 0 auto" }}>
              <OuterScrollContainer>
                <InnerScrollContainer
                  style={{ height: "55vh", overflow: "auto" }}
                >
                  {error !== undefined && error ? (
                    <GlobalErrors errors={globalErrors.getAll()} />
                  ) : (
                    <MainTable
                      tableTitle={t("selinux.list.tableLabel")}
                      shownElementsList={selinuxUserMaps}
                      pk="cn"
                      keyNames={keyNames}
                      columnNames={columnNames}
                      hasCheckboxes={true}
                      pathname="selinux-user-maps"
                      showTableRows={!isFetching}
                      showLink={true}
                      elementsData={{
                        isElementSelectable: isSelinuxUserMapSelectable,
                        selectedElements,
                        selectableElementsTable: selectableMapsTable,
                        setElementsSelected: setMapSelected,
                        clearSelectedElements: () => setSelectedElements([]),
                      }}
                      buttonsData={{
                        updateIsDeleteButtonDisabled: (value) =>
                          setIsDeleteButtonDisabled(value),
                        isDeletion,
                        updateIsDeletion: (value) => setIsDeletion(value),
                        updateIsEnableButtonDisabled: (value) =>
                          setIsEnableButtonDisabled(value),
                        updateIsDisableButtonDisabled: (value) =>
                          setIsDisableButtonDisabled(value),
                        isDisableEnableOp: true,
                      }}
                      paginationData={selectedPerPageData}
                      statusElementName="ipaenabledflag"
                    />
                  )}
                </InnerScrollContainer>
              </OuterScrollContainer>
            </FlexItem>
            <FlexItem
              style={{ flex: "0 0 auto", position: "sticky", bottom: 0 }}
            >
              <PaginationLayout
                list={selinuxUserMaps}
                totalCount={totalCount}
                variant={PaginationVariant.bottom}
                widgetId="pagination-options-menu-bottom"
              />
            </FlexItem>
          </Flex>
        </PageSection>
        <AddSelinuxUserMapModal
          isOpen={showAddModal}
          onClose={() => setShowAddModal(false)}
          onRefresh={refreshData}
        />
        <DeleteSelinuxUserMapsModal
          isOpen={showDeleteModal}
          onClose={() => setShowDeleteModal(false)}
          elementsToDelete={selectedElements}
          clearSelectedElements={() => setSelectedElements([])}
          onRefresh={refreshData}
          updateIsDeleteButtonDisabled={setIsDeleteButtonDisabled}
          updateIsDeletion={setIsDeletion}
        />
        <EnableDisableSelinuxUserMapsModal
          isOpen={showEnableDisableModal}
          onClose={() => setShowEnableDisableModal(false)}
          elementsList={selectedElements.map((map) => map.cn)}
          setElementsList={(newElementsList: SELinuxUserMap[]) =>
            setSelectedElements(newElementsList)
          }
          operation={operation}
          onRefresh={refreshData}
        />
      </div>
    </>
  );
};

export default SELinuxUserMaps;
