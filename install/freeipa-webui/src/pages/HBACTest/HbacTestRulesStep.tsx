import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Checkbox,
  Content,
  Flex,
  FlexItem,
  Label,
  ToolbarItem,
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
import type { HbacTestAction, HbacTestState } from "./hbacTestState";
// Utils
import { firstString, isTrueValue } from "src/utils/hbacTestUtils";
import { describeError } from "src/services/rpcErrors";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToRulesStep {
  state: HbacTestState;
  dispatch: React.Dispatch<HbacTestAction>;
}

/**
 * Rules step (legacy test_rules_facet): select the rules to test and the
 * "Include enabled" / "Include disabled" options.
 */
const HbacTestRulesStep = (props: PropsToRulesStep) => {
  const { t } = useTranslation("hbactest");
  const { state, dispatch } = props;
  const view = state.views.rules;
  const list = useHbacTestList("hbacrule", view);
  const selected = new Set(state.rules);
  const dataCy = "hbac-test-rules";

  const columns: HbacTestColumn[] = [
    {
      key: "cn",
      label: t("columns.rule"),
      isKey: true,
      render: (pkey) => <HbacTestPkeyLink object="hbacrule" pkey={pkey} />,
    },
    {
      key: "status",
      label: t("columns.status"),
      render: (_pkey, entry) =>
        entry ? (
          <HbacTestStatus enabled={isTrueValue(entry.ipaenabledflag)} />
        ) : null,
    },
    {
      key: "description",
      label: t("columns.description"),
      render: (_pkey, entry) => firstString(entry, "description"),
    },
  ];

  const onView = (patch: Partial<typeof view>) =>
    dispatch({ type: "setView", view: "rules", patch });

  return (
    <>
      <Content component="p" className="pf-v6-u-mb-md">
        {t("intro.rules")}
      </Content>
      <Flex
        className="pf-v6-u-mb-sm"
        alignItems={{ default: "alignItemsCenter" }}
        spaceItems={{ default: "spaceItemsMd" }}
      >
        <FlexItem>
          <Checkbox
            id="hbac-test-include-enabled"
            data-cy="hbac-test-checkbox-include-enabled"
            label={t("rules.includeEnabled")}
            description={t("rules.includeEnabledHelp")}
            isChecked={state.includeEnabled}
            onChange={(_event, value) =>
              dispatch({ type: "setInclude", which: "enabled", value })
            }
          />
        </FlexItem>
        <FlexItem>
          <Checkbox
            id="hbac-test-include-disabled"
            data-cy="hbac-test-checkbox-include-disabled"
            label={t("rules.includeDisabled")}
            description={t("rules.includeDisabledHelp")}
            isChecked={state.includeDisabled}
            onChange={(_event, value) =>
              dispatch({ type: "setInclude", which: "disabled", value })
            }
          />
        </FlexItem>
      </Flex>
      <HbacTestListToolbar
        dataCy={dataCy}
        searchLabel={t("search.rules")}
        view={view}
        page={list.page}
        itemCount={list.keys.length}
        isLoading={list.isSearching}
        onView={onView}
        onRefresh={list.refetch}
      >
        <ToolbarItem alignSelf="center">
          <Label
            color={state.rules.length > 0 ? "blue" : "grey"}
            data-cy="hbac-test-rules-selected"
          >
            {t("selection.rulesSelected", { count: state.rules.length })}
          </Label>
        </ToolbarItem>
        <ToolbarItem alignSelf="center">
          <Button
            variant="link"
            isInline
            data-cy="hbac-test-rules-button-clear"
            isDisabled={state.rules.length === 0}
            onClick={() => dispatch({ type: "clearRules" })}
          >
            {t("selection.clearRules")}
          </Button>
        </ToolbarItem>
      </HbacTestListToolbar>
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
        ariaLabel={t("tables.rules")}
        columns={columns}
        pageKeys={list.pageKeys}
        entries={list.entries}
        isLoading={list.isSearching}
        isLoadingEntries={list.isLoadingEntries}
        variant="checkbox"
        isSelected={(pkey) => selected.has(pkey)}
        onSelect={(names, isSelected) =>
          dispatch({ type: "selectRules", names, isSelected })
        }
        isRowDimmed={(entry) =>
          entry !== undefined && !isTrueValue(entry.ipaenabledflag)
        }
      />
      <HbacTestPagination
        variant="bottom"
        itemCount={list.keys.length}
        page={list.page}
        perPage={view.perPage}
        onSetPage={(page) => onView({ page })}
        onPerPageSelect={(perPage) => onView({ perPage, page: 1 })}
        widgetId={dataCy + "-pagination"}
        isDisabled={list.isSearching}
      />
    </>
  );
};

export default HbacTestRulesStep;
