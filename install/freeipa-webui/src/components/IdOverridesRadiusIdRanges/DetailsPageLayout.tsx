import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  PageSection,
  Tab,
  Tabs,
  TabTitleText,
} from "@patternfly/react-core";
import { SearchIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// Layouts
import BreadCrumb, {
  BreadCrumbItem,
} from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
// i18n
import { useTranslation } from "src/i18n";
// Errors
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";

/** The query failed because the object does not exist. */
const isNotFoundError = (error: unknown): boolean =>
  getRpcError(error)?.code === IPA_ERROR_CODES.NOT_FOUND;

interface DetailsPageLayoutProps {
  breadcrumb: BreadCrumbItem[];
  /** Object type shown before the name in the title ("RADIUS server:"). */
  preText: string;
  name: string;
  isLoading: boolean;
  /** Error of the details query (not found -> empty state). */
  error?: unknown;
  onRetry: () => void;
  notFoundTitle: string;
  notFoundBody: string;
  backTo: string;
  backLabel: string;
  dataCy: string;
  /** Content of the "Settings" tab. */
  children: React.ReactNode;
}

/**
 * Details page of the area: breadcrumb, title, a "Settings" tab, and the
 * loading, not-found and error states of the details query.
 */
const DetailsPageLayout = (props: DetailsPageLayoutProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");

  const header = (
    <PageSection hasBodyWrapper={false}>
      <BreadCrumb
        className="pf-v6-u-mb-sm"
        breadcrumbItems={props.breadcrumb}
      />
      <TitleLayout
        id={props.dataCy + "-title"}
        preText={props.preText}
        text={props.name}
        headingLevel="h1"
      />
    </PageSection>
  );

  if (props.error !== undefined && isNotFoundError(props.error)) {
    return (
      <>
        {header}
        <PageSection hasBodyWrapper={false}>
          <EmptyState
            headingLevel="h2"
            titleText={props.notFoundTitle}
            icon={SearchIcon}
            data-cy={props.dataCy + "-not-found"}
          >
            <EmptyStateBody>{props.notFoundBody}</EmptyStateBody>
            <EmptyStateFooter>
              <EmptyStateActions>
                <Button
                  variant="primary"
                  component={(linkProps) => (
                    <Link {...linkProps} to={props.backTo} />
                  )}
                  data-cy={props.dataCy + "-button-back"}
                >
                  {props.backLabel}
                </Button>
              </EmptyStateActions>
            </EmptyStateFooter>
          </EmptyState>
        </PageSection>
      </>
    );
  }

  if (props.error !== undefined) {
    return (
      <>
        {header}
        <PageSection hasBodyWrapper={false}>
          <Alert
            variant="danger"
            isInline
            title={t("shared.loadFailed", { name: props.name })}
            data-cy={props.dataCy + "-load-error"}
            actionLinks={
              <AlertActionLink
                data-cy={props.dataCy + "-button-retry"}
                onClick={props.onRetry}
              >
                {t("common:actions.retry")}
              </AlertActionLink>
            }
          >
            {describeError(props.error as Parameters<typeof describeError>[0])}
          </Alert>
        </PageSection>
      </>
    );
  }

  if (props.isLoading) {
    return (
      <>
        {header}
        <DataSpinner />
      </>
    );
  }

  return (
    <>
      {header}
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey="settings"
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("shared.tabsLabel", { name: props.name })}
        >
          <Tab
            eventKey="settings"
            name="settings-details"
            title={<TabTitleText>{t("shared.settingsTab")}</TabTitleText>}
            data-cy={props.dataCy + "-tab-settings"}
          >
            {props.children}
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default DetailsPageLayout;
