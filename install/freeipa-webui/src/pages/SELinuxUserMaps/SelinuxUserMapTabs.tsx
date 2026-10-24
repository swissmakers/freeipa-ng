import React from "react";
// PatternFly
import {
  Label,
  PageSection,
  Tab,
  Tabs,
  TabTitleText,
} from "@patternfly/react-core";
import { CheckCircleIcon, MinusCircleIcon } from "@patternfly/react-icons";
// React Router
import { useNavigate } from "react-router";
// Components
import DetailsHeader from "src/components/AutomountSelinux/DetailsHeader";
import ConfirmModal from "src/components/AutomountSelinux/ConfirmModal";
import {
  ErrorState,
  isNotFoundError,
  LoadingState,
  NotFoundState,
} from "src/components/AutomountSelinux/States";
import SelinuxUserMapSettings from "src/pages/SELinuxUserMaps/SelinuxUserMapSettings";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useDeleteSelinuxUserMapsMutation,
  useDisableSelinuxUserMapsMutation,
  useEnableSelinuxUserMapsMutation,
  useSelinuxUserMapShowQuery,
} from "src/services/rpcSelinuxUserMaps";
import { describeError, getBatchRpcErrors } from "src/services/rpcErrors";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";
// i18n
import { useTranslation } from "src/i18n";

type Operation = "enable" | "disable" | "delete";

interface PropsToSelinuxUserMapTabs {
  section: "settings";
}

const LIST_URL = "/selinux-user-maps";

/** SELinux user map details (legacy `selinux_details_facet`). */
const SelinuxUserMapTabs = (props: PropsToSelinuxUserMapTabs) => {
  const { t } = useTranslation("automount-selinux");
  const { cn } = useSafeParams<CnParams>(["cn"]);
  const navigate = useNavigate();
  const dispatch = useAppDispatch();

  useUpdateRoute({ pathname: "selinux-user-maps", noBreadcrumb: true });
  useContextualHelpTopic("selinux-user-maps-settings");

  const mapQuery = useSelinuxUserMapShowQuery(cn);
  const [enableMaps, enableState] = useEnableSelinuxUserMapsMutation();
  const [disableMaps, disableState] = useDisableSelinuxUserMapsMutation();
  const [deleteMaps, deleteState] = useDeleteSelinuxUserMapsMutation();
  const [operation, setOperation] = React.useState<Operation | null>(null);

  const breadcrumbs = [
    { name: t("selinux.list.title"), url: LIST_URL },
    {
      name: cn,
      url: LIST_URL + "/" + encodeURIComponent(cn),
      isActive: true,
    },
  ];

  if (mapQuery.isLoading) {
    return <LoadingState />;
  }
  if (mapQuery.isError && isNotFoundError(mapQuery.error)) {
    return (
      <NotFoundState
        name={cn}
        backTo={LIST_URL}
        backLabel={t("selinux.list.backToList")}
      />
    );
  }

  const isEnabled = mapQuery.data?.ipaenabledflag ?? true;

  const onConfirm = () => {
    if (operation === null) return;
    const run =
      operation === "enable"
        ? enableMaps
        : operation === "disable"
          ? disableMaps
          : deleteMaps;
    run([cn]).then((response) => {
      const errors =
        "error" in response
          ? [describeError(response.error)]
          : getBatchRpcErrors(response.data).map((e) => e.message);
      if (errors.length > 0) {
        dispatch(
          addAlert({
            name: `${operation}-selinux-user-map-error`,
            title: errors.join("; "),
            variant: "danger",
          })
        );
        setOperation(null);
        return;
      }
      dispatch(
        addAlert({
          name: `${operation}-selinux-user-map-success`,
          title: t(`selinux.details.${operation}d`, { name: cn }),
          variant: "success",
        })
      );
      setOperation(null);
      if (operation === "delete") navigate(LIST_URL);
    });
  };

  const statusLabel = (
    <Label
      data-cy="selinux-user-map-status"
      color={isEnabled ? "green" : "grey"}
      icon={isEnabled ? <CheckCircleIcon /> : <MinusCircleIcon />}
    >
      {isEnabled ? t("common:labels.enabled") : t("common:labels.disabled")}
    </Label>
  );

  return (
    <>
      <DetailsHeader
        breadcrumbs={breadcrumbs}
        titleId="selinux-user-map-title"
        titlePrefix={t("selinux.details.titlePrefix")}
        title={cn}
        extra={mapQuery.data ? statusLabel : undefined}
      />
      {mapQuery.isError && (
        <PageSection hasBodyWrapper={false}>
          <ErrorState
            title={t("selinux.details.loadError", { name: cn })}
            error={mapQuery.error}
            dataCy="selinux-user-map-error"
            onRetry={mapQuery.refetch}
          />
        </PageSection>
      )}
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={props.section}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("selinux.details.tabsLabel")}
        >
          <Tab
            eventKey="settings"
            data-cy="selinux-user-map-tab-settings"
            title={<TabTitleText>{t("common:labels.settings")}</TabTitleText>}
          >
            {mapQuery.data && (
              <SelinuxUserMapSettings
                details={mapQuery.data}
                fetchedAt={mapQuery.fulfilledTimeStamp}
                isFetching={mapQuery.isFetching}
                onRefresh={mapQuery.refetch}
                onEnable={() => setOperation("enable")}
                onDisable={() => setOperation("disable")}
                onDelete={() => setOperation("delete")}
              />
            )}
          </Tab>
        </Tabs>
      </PageSection>
      <ConfirmModal
        dataCy={`selinux-user-map-${operation ?? "operation"}-modal`}
        title={operation ? t(`selinux.details.${operation}Title`) : ""}
        message={
          operation
            ? t(`selinux.details.${operation}Message`, { name: cn })
            : ""
        }
        items={[cn]}
        confirmLabel={
          operation ? t(`common:actions.${operation}`) : t("common:actions.ok")
        }
        variant={operation === "delete" ? "danger" : "primary"}
        isOpen={operation !== null}
        isSpinning={
          enableState.isLoading ||
          disableState.isLoading ||
          deleteState.isLoading
        }
        onConfirm={onConfirm}
        onClose={() => setOperation(null)}
      />
    </>
  );
};

export default SelinuxUserMapTabs;
