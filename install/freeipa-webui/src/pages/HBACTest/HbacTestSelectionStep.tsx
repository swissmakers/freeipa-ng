import React from "react";
// PatternFly
import {
  Alert,
  Content,
  Flex,
  FlexItem,
  Label,
  Radio,
  TextInput,
} from "@patternfly/react-core";
// Components
import HbacTestTable, {
  HbacTestColumn,
  HbacTestPkeyLink,
  HbacTestStatus,
} from "./HbacTestTable";
import HbacTestListToolbar from "./HbacTestListToolbar";
import HbacTestPagination from "./HbacTestPagination";
// Hooks
import { useHbacTestList } from "./useHbacTestList";
import type { HbacTestListView, HbacTestAction } from "./hbacTestState";
// Utils
import {
  firstString,
  HBAC_TEST_STEP_OBJECT,
  HbacTestSelection,
  HbacTestSelectStep,
  isTrueValue,
  selectedValueOf,
} from "src/utils/hbacTestUtils";
import { describeError } from "src/services/rpcErrors";
// i18n
import { TFunction, useTranslation } from "src/i18n";

/** Columns of the legacy facets (hbactest.js:47-91). */
const columnsOf = (
  step: HbacTestSelectStep,
  t: TFunction<"hbactest">
): HbacTestColumn[] => {
  switch (step) {
    case "user":
      return [
        {
          key: "uid",
          label: t("columns.uid"),
          isKey: true,
          render: (pkey) => <HbacTestPkeyLink object="user" pkey={pkey} />,
        },
        {
          key: "givenname",
          label: t("columns.givenname"),
          render: (_pkey, entry) => firstString(entry, "givenname"),
        },
        {
          key: "sn",
          label: t("columns.sn"),
          render: (_pkey, entry) => firstString(entry, "sn"),
        },
        {
          key: "status",
          label: t("columns.status"),
          render: (_pkey, entry) =>
            entry ? (
              <HbacTestStatus enabled={!isTrueValue(entry.nsaccountlock)} />
            ) : null,
        },
      ];
    case "targethost":
      return [
        {
          key: "fqdn",
          label: t("columns.fqdn"),
          isKey: true,
          render: (pkey) => <HbacTestPkeyLink object="host" pkey={pkey} />,
        },
        {
          key: "description",
          label: t("columns.description"),
          render: (_pkey, entry) => firstString(entry, "description"),
        },
        {
          key: "enrolled",
          label: t("columns.enrolled"),
          render: (_pkey, entry) =>
            entry
              ? isTrueValue(entry.has_keytab)
                ? t("common:labels.yes")
                : t("common:labels.no")
              : null,
        },
      ];
    case "service":
      return [
        {
          key: "cn",
          label: t("columns.service"),
          isKey: true,
          render: (pkey) => <HbacTestPkeyLink object="hbacsvc" pkey={pkey} />,
        },
        {
          key: "description",
          label: t("columns.description"),
          render: (_pkey, entry) => firstString(entry, "description"),
        },
      ];
  }
};

interface PropsToSelectStep {
  step: HbacTestSelectStep;
  selection: HbacTestSelection;
  view: HbacTestListView;
  dispatch: React.Dispatch<HbacTestAction>;
}

/**
 * User, target host or service step (legacy test_select_facet): pick one
 * entry of the list or type an external name.
 */
const HbacTestSelectionStep = (props: PropsToSelectStep) => {
  const { t } = useTranslation("hbactest");
  const { step, selection, dispatch } = props;
  const object = HBAC_TEST_STEP_OBJECT[step];
  const dataCy = "hbac-test-" + step;
  const list = useHbacTestList(object, props.view);

  // Legacy _make_sure_value_selected: without a choice, the first entry of
  // the list is selected
  const firstKey = list.keys[0];
  React.useEffect(() => {
    if (
      firstKey !== undefined &&
      !list.isSearching &&
      !selection.isExternal &&
      selection.value === undefined
    ) {
      dispatch({ type: "select", step, value: firstKey });
    }
  }, [firstKey, list.isSearching, selection, step, dispatch]);

  const onView = (patch: Partial<HbacTestListView>) =>
    dispatch({ type: "setView", view: step, patch });

  const chosen = selectedValueOf(selection);
  const externalId = dataCy + "-external";

  return (
    <>
      <Content component="p" className="pf-v6-u-mb-md">
        {t(`intro.${step}`)}
      </Content>
      <Flex className="pf-v6-u-mb-sm">
        <FlexItem>
          <Label
            color={chosen === undefined ? "grey" : "blue"}
            data-cy={dataCy + "-selected"}
          >
            {chosen === undefined
              ? t("selection.nothingSelected")
              : selection.isExternal
                ? t("selection.selectedExternal", { value: chosen })
                : t("selection.selected", { value: chosen })}
          </Label>
        </FlexItem>
      </Flex>
      <HbacTestListToolbar
        dataCy={dataCy}
        searchLabel={t(`search.${step}`)}
        view={props.view}
        page={list.page}
        itemCount={list.keys.length}
        isLoading={list.isSearching}
        onView={onView}
        onRefresh={list.refetch}
      />
      {list.error !== undefined && (
        <Alert
          variant="danger"
          isInline
          title={describeError(list.error as never)}
          className="pf-v6-u-mb-md"
          data-cy={dataCy + "-error"}
        />
      )}
      <HbacTestTable
        dataCy={dataCy}
        ariaLabel={t(`tables.${step}`)}
        columns={columnsOf(step, t)}
        pageKeys={list.pageKeys}
        entries={list.entries}
        isLoading={list.isSearching}
        isLoadingEntries={list.isLoadingEntries}
        variant="radio"
        isSelected={(pkey) => !selection.isExternal && selection.value === pkey}
        onSelect={(pkeys) =>
          dispatch({ type: "select", step, value: pkeys[0] })
        }
        isRowDimmed={(entry) =>
          step === "user" && entry !== undefined
            ? isTrueValue(entry.nsaccountlock)
            : false
        }
      />
      <Flex
        className="pf-v6-u-mt-md"
        alignItems={{ default: "alignItemsCenter" }}
        spaceItems={{ default: "spaceItemsMd" }}
      >
        <FlexItem>
          <Radio
            id={externalId}
            name={dataCy + "-select"}
            data-cy={dataCy + "-radio-external"}
            label={t(`external.${step}`)}
            isChecked={selection.isExternal}
            onChange={() => dispatch({ type: "selectExternal", step })}
          />
        </FlexItem>
        <FlexItem>
          <TextInput
            id={externalId + "-value"}
            data-cy={dataCy + "-textbox-external"}
            aria-label={t(`external.${step}`)}
            placeholder={t(`external.${step}Placeholder`)}
            value={selection.externalValue}
            onFocus={() => {
              if (!selection.isExternal) {
                dispatch({ type: "selectExternal", step });
              }
            }}
            onChange={(_event, value) =>
              dispatch({ type: "setExternalValue", step, value })
            }
            validated={
              selection.isExternal && chosen === undefined ? "error" : "default"
            }
          />
        </FlexItem>
      </Flex>
      <HbacTestPagination
        variant="bottom"
        itemCount={list.keys.length}
        page={list.page}
        perPage={props.view.perPage}
        onSetPage={(page) => onView({ page })}
        onPerPageSelect={(perPage) => onView({ perPage, page: 1 })}
        widgetId={dataCy + "-pagination"}
        isDisabled={list.isSearching}
      />
    </>
  );
};

export default HbacTestSelectionStep;
