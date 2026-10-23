import React from "react";
// PatternFly
import {
  Button,
  PageSection,
  PageSectionTypes,
  Title,
  useWizardContext,
  Wizard,
  WizardFooterWrapper,
  WizardNavItemType,
  WizardStep,
  WizardStepType,
} from "@patternfly/react-core";
import { AngleRightIcon, RedoIcon } from "@patternfly/react-icons";
// React Router
import { Navigate, useNavigate, useParams } from "react-router";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
// Components
import HbacTestSelectionStep from "./HbacTestSelectionStep";
import HbacTestRulesStep from "./HbacTestRulesStep";
import HbacTestRunStep from "./HbacTestRunStep";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import { useHbacTestState } from "./hbacTestState";
// Utils
import {
  HBAC_TEST_STEP_PATHS,
  HBAC_TEST_STEPS,
  HbacTestStep,
  missingSteps,
  stepOfPath,
} from "src/utils/hbacTestUtils";
// i18n
import { useTranslation } from "src/i18n";

/** Wizard step id (also the id of its nav button). */
const stepId = (step: HbacTestStep) => "hbac-test-step-" + step;
const stepOfId = (id: string | number) =>
  HBAC_TEST_STEPS.find((step) => stepId(step) === id);

/** Moves the wizard to the step of the URL (browser back/forward, links). */
const WizardUrlSync = (props: { step: HbacTestStep }) => {
  const wizard = useWizardContext();
  const wanted = stepId(props.step);
  // Only react to URL changes. The wizard updates the URL itself when the
  // user moves with its buttons or nav (onStepChange); the router applies
  // that location in a transition, so renders in between still carry the
  // old step and must not move the wizard back.
  const wizardRef = React.useRef(wizard);
  wizardRef.current = wizard;
  React.useEffect(() => {
    const { activeStep, goToStepById } = wizardRef.current;
    if (activeStep?.id !== wanted) goToStepById(wanted);
  }, [wanted]);
  return null;
};

interface PropsToFooter {
  activeStep: WizardStepType;
  onNext: () => void;
  onBack: () => void;
  onNewTest: () => void;
}

/** Back / Next (legacy Prev / Next), and "New test" on the last step. */
const HbacTestFooter = (props: PropsToFooter) => {
  const { t } = useTranslation("hbactest");
  const step = stepOfId(props.activeStep.id);
  const isFirst = step === HBAC_TEST_STEPS[0];
  const isLast = step === "run";
  return (
    <WizardFooterWrapper>
      {!isLast && (
        <Button
          variant="primary"
          data-cy="hbac-test-button-next"
          icon={<AngleRightIcon />}
          iconPosition="end"
          onClick={() => props.onNext()}
        >
          {t("common:actions.next")}
        </Button>
      )}
      <Button
        variant="secondary"
        data-cy="hbac-test-button-back"
        isDisabled={isFirst}
        onClick={() => props.onBack()}
      >
        {t("common:actions.back")}
      </Button>
      {isLast && (
        <Button
          variant="secondary"
          data-cy="hbac-test-button-new-test"
          icon={<RedoIcon />}
          onClick={props.onNewTest}
        >
          {t("run.newTest")}
        </Button>
      )}
    </WizardFooterWrapper>
  );
};

/**
 * HBAC test (legacy hbactest.js): a wizard with the steps user, target
 * host, service, rules and run test. Each step has its own URL
 * (/hbac-test/<step>, legacy #/e/hbactest/<facet>).
 */
const HBACTest = () => {
  const { t } = useTranslation("hbactest");
  useUpdateRoute({ pathname: "hbac-test" });
  const navigate = useNavigate();
  const params = useParams();
  const step = stepOfPath(params.step);
  const [state, dispatch] = useHbacTestState();

  if (step === undefined) {
    return <Navigate to="/hbac-test" replace />;
  }

  const goToStep = (target: HbacTestStep) => {
    if (target !== step) {
      navigate("/hbac-test/" + HBAC_TEST_STEP_PATHS[target]);
    }
  };

  const onNewTest = () => {
    dispatch({ type: "reset" });
    goToStep("user");
  };

  // After "Run test" with missing values, the steps show an error status
  const invalid: HbacTestStep[] = state.validationFailed
    ? missingSteps(state.selections)
    : [];

  const content = (current: HbacTestStep) => {
    switch (current) {
      case "user":
      case "targethost":
      case "service":
        return (
          <HbacTestSelectionStep
            step={current}
            selection={state.selections[current]}
            view={state.views[current]}
            dispatch={dispatch}
          />
        );
      case "rules":
        return <HbacTestRulesStep state={state} dispatch={dispatch} />;
      case "run":
        return (
          <HbacTestRunStep
            state={state}
            dispatch={dispatch}
            onGoToStep={goToStep}
          />
        );
    }
  };

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout
          id="hbac-test title"
          headingLevel="h1"
          text={t("page.title")}
        />
      </PageSection>
      <PageSection
        type={PageSectionTypes.wizard}
        hasBodyWrapper={false}
        aria-label={t("page.title")}
      >
        <Wizard
          data-cy="hbac-test-wizard"
          navAriaLabel={t("page.wizardNavLabel")}
          startIndex={HBAC_TEST_STEPS.indexOf(step) + 1}
          header={<WizardUrlSync step={step} />}
          onStepChange={(_event, current) => {
            const target = stepOfId(current.id);
            if (target) goToStep(target);
          }}
          footer={(activeStep, onNext, onBack) => (
            <HbacTestFooter
              activeStep={activeStep}
              onNext={onNext as () => void}
              onBack={onBack as () => void}
              onNewTest={onNewTest}
            />
          )}
        >
          {HBAC_TEST_STEPS.map((current) => (
            <WizardStep
              key={current}
              id={stepId(current)}
              name={t(`steps.${current}`)}
              body={{ "aria-label": t(`steps.${current}`) }}
              status={invalid.includes(current) ? "error" : "default"}
              navItem={
                {
                  "data-cy": "hbac-test-nav-" + current,
                } as WizardNavItemType
              }
            >
              <Title headingLevel="h2" size="xl" className="pf-v6-u-mb-sm">
                {t(`steps.${current}`)}
              </Title>
              {content(current)}
            </WizardStep>
          ))}
        </Wizard>
      </PageSection>
    </>
  );
};

export default HBACTest;
