import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Checkbox,
  Content,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Flex,
  FlexItem,
  Title,
} from "@patternfly/react-core";
import { CogIcon } from "@patternfly/react-icons";
// Components
import HbacTestResultsTable from "./HbacTestResultsTable";
import HbacTestPagination from "./HbacTestPagination";
import HbacTestValidationModal from "./HbacTestValidationModal";
import type { HbacTestAction, HbacTestState } from "./hbacTestState";
// RPC
import { useHbactestRunMutation } from "src/services/rpcHbacTest";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  buildHbacTestRequest,
  HBAC_TEST_SELECT_STEPS,
  hbacTestResultRows,
  HbacTestSelectStep,
  HbacTestStep,
  lastPageOf,
  missingSteps,
  pageOf,
  rulesScopeOf,
  selectedValueOf,
} from "src/utils/hbacTestUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToRunStep {
  state: HbacTestState;
  dispatch: React.Dispatch<HbacTestAction>;
  onGoToStep: (step: HbacTestStep) => void;
}

/**
 * Run test step (legacy test_run_facet): shows the request, runs
 * `hbactest` and lists matched / unmatched rules.
 */
const HbacTestRunStep = (props: PropsToRunStep) => {
  const { t } = useTranslation("hbactest");
  const { state, dispatch } = props;
  const [runTest, runState] = useHbactestRunMutation();
  const [showValidation, setShowValidation] = React.useState(false);
  const [runError, setRunError] = React.useState<unknown>(undefined);
  const missing = missingSteps(state.selections);

  const onRun = async () => {
    const request = buildHbacTestRequest(
      state.selections,
      state.rules,
      state.includeEnabled,
      state.includeDisabled
    );
    if (!request) {
      dispatch({ type: "validationFailed" });
      setShowValidation(true);
      return;
    }
    setRunError(undefined);
    const response = await runTest(request);
    if ("error" in response) {
      setRunError(response.error);
      return;
    }
    dispatch({ type: "ran", run: { request, result: response.data } });
  };

  const onGoToStep = (step: HbacTestSelectStep) => {
    setShowValidation(false);
    props.onGoToStep(step);
  };

  // Request summary
  const valueOf = (step: HbacTestSelectStep) => {
    const selection = state.selections[step];
    const value = selectedValueOf(selection);
    if (value === undefined) return undefined;
    return selection.isExternal ? t("run.external", { value }) : value;
  };
  const scope = rulesScopeOf(
    state.rules,
    state.includeEnabled,
    state.includeDisabled
  );
  const rulesText =
    scope === "selected"
      ? t("rules.scopeSelected", { rules: state.rules.join(", ") })
      : scope === "all"
        ? t("rules.scopeAll")
        : scope === "disabled"
          ? t("rules.scopeDisabled")
          : t("rules.scopeEnabled");

  const summaryRow = (
    step: HbacTestStep,
    value: string | undefined,
    dataCy: string
  ) => (
    <DescriptionListGroup key={step}>
      <DescriptionListTerm>{t(`steps.${step}`)}</DescriptionListTerm>
      <DescriptionListDescription>
        <Flex spaceItems={{ default: "spaceItemsSm" }}>
          <FlexItem
            data-cy={dataCy}
            className={
              value === undefined
                ? "pf-v6-u-text-color-status-danger"
                : undefined
            }
          >
            {value ?? t("run.notSelected")}
          </FlexItem>
          <FlexItem>
            <Button
              variant="link"
              isInline
              data-cy={dataCy + "-button-change"}
              aria-label={t("run.editStep", { step: t(`steps.${step}`) })}
              onClick={() => props.onGoToStep(step)}
            >
              {t("common:actions.edit")}
            </Button>
          </FlexItem>
        </Flex>
      </DescriptionListDescription>
    </DescriptionListGroup>
  );

  // Result
  const lastRun = state.lastRun;
  const resultView = state.views.results;
  const rows = lastRun
    ? hbacTestResultRows(lastRun.result, state.showMatched, state.showUnmatched)
    : [];
  const resultPage = Math.min(
    resultView.page,
    lastPageOf(rows.length, resultView.perPage)
  );
  const setResultView = (patch: Partial<typeof resultView>) =>
    dispatch({ type: "setView", view: "results", patch });

  return (
    <>
      <Content component="p" className="pf-v6-u-mb-md">
        {t("intro.run")}
      </Content>
      <Title headingLevel="h3" size="lg" className="pf-v6-u-mb-sm">
        {t("run.requestTitle")}
      </Title>
      <DescriptionList
        isHorizontal
        isCompact
        className="pf-v6-u-mb-md"
        data-cy="hbac-test-request"
      >
        {HBAC_TEST_SELECT_STEPS.map((step) =>
          summaryRow(step, valueOf(step), "hbac-test-request-" + step)
        )}
        {summaryRow("rules", rulesText, "hbac-test-request-rules")}
      </DescriptionList>
      <Button
        variant="primary"
        icon={<CogIcon />}
        data-cy="hbac-test-button-run"
        onClick={onRun}
        isLoading={runState.isLoading}
        isDisabled={runState.isLoading}
      >
        {runState.isLoading ? t("run.running") : t("run.runButton")}
      </Button>
      {runError !== undefined && (
        <Alert
          variant="danger"
          isInline
          title={t("run.failed")}
          className="pf-v6-u-mt-md"
          data-cy="hbac-test-run-error"
        >
          {describeError(runError as never)}
        </Alert>
      )}
      {lastRun && (
        <div aria-live="polite" className="pf-v6-u-mt-lg">
          <Alert
            variant={lastRun.result.value ? "success" : "danger"}
            isInline
            title={
              lastRun.result.value
                ? t("run.accessGranted")
                : t("run.accessDenied")
            }
            data-cy="hbac-test-result"
            data-access={lastRun.result.value ? "granted" : "denied"}
          >
            {t("run.testedRequest", {
              user: lastRun.request.user,
              targethost: lastRun.request.targethost,
              service: lastRun.request.service,
            })}
          </Alert>
          {lastRun.result.error.length > 0 && (
            <Alert
              variant="warning"
              isInline
              isPlain
              className="pf-v6-u-mt-sm"
              title={t("run.errorRules", {
                rules: lastRun.result.error.join(", "),
              })}
              data-cy="hbac-test-result-error-rules"
            />
          )}
          {lastRun.result.warning.length > 0 && (
            <Alert
              variant="warning"
              isInline
              isPlain
              className="pf-v6-u-mt-sm"
              title={t("run.warningRules", {
                rules: lastRun.result.warning.join(", "),
              })}
              data-cy="hbac-test-result-warning-rules"
            />
          )}
          {lastRun.result.messages.map((message) => (
            <Alert
              key={message}
              variant="warning"
              isInline
              isPlain
              className="pf-v6-u-mt-sm"
              title={t("run.serverMessage")}
              data-cy="hbac-test-result-message"
            >
              {message}
            </Alert>
          ))}
        </div>
      )}
      {lastRun && (
        <>
          <Flex
            className="pf-v6-u-mt-lg pf-v6-u-mb-sm"
            alignItems={{ default: "alignItemsCenter" }}
            spaceItems={{ default: "spaceItemsLg" }}
          >
            <FlexItem>
              <Title headingLevel="h3" size="lg">
                {t("run.resultsTitle")}
              </Title>
            </FlexItem>
            <FlexItem>
              <Checkbox
                id="hbac-test-show-matched"
                data-cy="hbac-test-checkbox-matched"
                label={t("run.showMatched")}
                isChecked={state.showMatched}
                onChange={(_event, value) =>
                  dispatch({ type: "setResultFilter", which: "matched", value })
                }
              />
            </FlexItem>
            <FlexItem>
              <Checkbox
                id="hbac-test-show-unmatched"
                data-cy="hbac-test-checkbox-unmatched"
                label={t("run.showUnmatched")}
                isChecked={state.showUnmatched}
                onChange={(_event, value) =>
                  dispatch({
                    type: "setResultFilter",
                    which: "unmatched",
                    value,
                  })
                }
              />
            </FlexItem>
            <FlexItem align={{ default: "alignRight" }}>
              <HbacTestPagination
                itemCount={rows.length}
                page={resultPage}
                perPage={resultView.perPage}
                onSetPage={(page) => setResultView({ page })}
                onPerPageSelect={(perPage) =>
                  setResultView({ perPage, page: 1 })
                }
                widgetId="hbac-test-results-pagination"
              />
            </FlexItem>
          </Flex>
          <HbacTestResultsTable
            rows={pageOf(rows, resultPage, resultView.perPage)}
          />
          <HbacTestPagination
            variant="bottom"
            itemCount={rows.length}
            page={resultPage}
            perPage={resultView.perPage}
            onSetPage={(page) => setResultView({ page })}
            onPerPageSelect={(perPage) => setResultView({ perPage, page: 1 })}
            widgetId="hbac-test-results-pagination"
          />
        </>
      )}
      <HbacTestValidationModal
        isOpen={showValidation}
        missing={missing}
        onClose={() => setShowValidation(false)}
        onGoToStep={onGoToStep}
      />
    </>
  );
};

export default HbacTestRunStep;
