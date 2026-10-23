import React from "react";
// PatternFly
import {
  Alert,
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateFooter,
  Flex,
  FlexItem,
  Label,
  PageSection,
  Tab,
  Tabs,
  TabTitleText,
} from "@patternfly/react-core";
import { SearchIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// Layouts
import BreadCrumb, { BreadCrumbItem } from "src/components/layouts/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
// Components
import CaAclsSettings from "./CaAclsSettings";
import { CaAclStatus } from "./CaAclsTable";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// RPC
import { useCaaclShowQuery } from "src/services/rpcCaAcls";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToTabs {
  section: "settings";
}

/** Details page of a CA ACL (legacy caacl details facet). */
const CaAclsTabs = (props: PropsToTabs) => {
  const { t } = useTranslation("caacl");
  const dispatch = useAppDispatch();
  const { cn } = useSafeParams<CnParams>(["cn"]);
  useUpdateRoute({ pathname: "ca-acls", noBreadcrumb: true });

  const query = useCaaclShowQuery(cn);

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t("nav:items.ca-acls"), url: "/ca-acls" },
      {
        name: cn,
        url: "/ca-acls/" + encodeURIComponent(cn),
        isActive: true,
      },
    ],
    [cn, t]
  );

  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [breadcrumbItems]);

  if (query.isLoading) {
    return <DataSpinner />;
  }

  if (query.isError || !query.data) {
    const notFound =
      getRpcError(query.error)?.code === IPA_ERROR_CODES.NOT_FOUND;
    return (
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          className="pf-v6-u-mb-sm"
          breadcrumbItems={breadcrumbItems}
        />
        {notFound ? (
          <EmptyState
            titleText={t("details.notFound", { name: cn })}
            headingLevel="h1"
            icon={SearchIcon}
            data-cy="ca-acls-not-found"
          >
            <EmptyStateFooter>
              <EmptyStateActions>
                <Button
                  data-cy="ca-acls-not-found-button-back"
                  variant="link"
                  component={(linkProps) => (
                    <Link {...linkProps} to="/ca-acls" />
                  )}
                >
                  {t("nav:items.ca-acls")}
                </Button>
              </EmptyStateActions>
            </EmptyStateFooter>
          </EmptyState>
        ) : (
          <Alert
            variant="danger"
            isInline
            title={t("details.loadError", { name: cn })}
            data-cy="ca-acls-details-load-error"
            actionLinks={
              <Button
                data-cy="ca-acls-details-button-retry"
                variant="link"
                isInline
                onClick={() => query.refetch()}
              >
                {t("common:actions.retry")}
              </Button>
            }
          >
            {describeError(query.error)}
          </Alert>
        )}
      </PageSection>
    );
  }

  const acl = query.data;

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          className="pf-v6-u-mb-sm"
          breadcrumbItems={breadcrumbItems}
        />
        <Flex alignItems={{ default: "alignItemsCenter" }}>
          <FlexItem>
            <TitleLayout
              id={"ca-acl-title-" + acl.cn}
              preText={t("details.preTitle")}
              text={acl.cn}
              headingLevel="h1"
            />
          </FlexItem>
          <FlexItem>
            <Label
              data-cy="ca-acls-status"
              color={acl.ipaenabledflag ? "green" : "grey"}
              isCompact
            >
              <CaAclStatus enabled={acl.ipaenabledflag} />
            </Label>
          </FlexItem>
        </Flex>
      </PageSection>
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={props.section}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
        >
          <Tab
            eventKey="settings"
            name="settings-details"
            data-cy="ca-acls-tab-settings"
            title={<TabTitleText>{t("details.settingsTab")}</TabTitleText>}
          >
            <CaAclsSettings
              acl={acl}
              isFetching={query.isFetching}
              onRefresh={() => query.refetch()}
            />
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default CaAclsTabs;
