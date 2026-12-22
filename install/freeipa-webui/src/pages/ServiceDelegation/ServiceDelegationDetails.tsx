import React from "react";
// PatternFly
import {
  Alert,
  AlertActionLink,
  Button,
  Content,
  Flex,
  FlexItem,
  PageSection,
} from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Layouts
import BreadCrumb, { BreadCrumbItem } from "src/components/layouts/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import ToolbarLayout, {
  ToolbarItem,
} from "src/components/layouts/ToolbarLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
import { NotFound } from "src/components/errors/PageErrors";
// Components
import ValuesSection from "src/components/ServiceDelegation/ValuesSection";
import AddValuesModal from "src/components/ServiceDelegation/AddValuesModal";
import DeleteServiceDelegationsModal from "src/components/ServiceDelegation/DeleteServiceDelegationsModal";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
// RPC
import {
  MemberChangeResult,
  useServiceDelegationAddMemberMutation,
  useServiceDelegationFindQuery,
  useServiceDelegationPrincipalSearchQuery,
  useServiceDelegationRemoveMemberMutation,
  useServiceDelegationRuleAddTargetMutation,
  useServiceDelegationRuleRemoveTargetMutation,
  useServiceDelegationShowQuery,
} from "src/services/rpcServiceDelegation";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import {
  canWrite,
  isProtectedServiceDelegation,
  ServiceDelegationKind,
  serviceDelegationPath,
} from "src/utils/miscConfigUtils";

interface ServiceDelegationDetailsProps {
  kind: ServiceDelegationKind;
}

type Dialog = "members" | "targets" | null;

/**
 * Details of a service delegation rule or target: its member principals
 * and, for rules, the delegation targets the members may impersonate
 * users to.
 */
const ServiceDelegationDetails = ({ kind }: ServiceDelegationDetailsProps) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const { cn } = useSafeParams<{ cn: string }>(["cn"]);
  const path = serviceDelegationPath(kind);
  const realm = useAppSelector(
    (state) => state.global.environment.realm
  ) as string;
  const searchLimit = useSearchSizeLimit();
  const k = (
    key: "title" | "singular" | "membersDescription" | "membersEmpty"
  ) => `serviceDelegation.${kind}.${key}` as const;

  useUpdateRoute({ pathname: path, noBreadcrumb: true });

  const query = useServiceDelegationShowQuery({ kind, cn });
  const entry = query.currentData;

  const [dialog, setDialog] = React.useState<Dialog>(null);
  const [dialogError, setDialogError] = React.useState<string | null>(null);
  const [principalCriteria, setPrincipalCriteria] = React.useState("");
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);

  const principals = useServiceDelegationPrincipalSearchQuery(
    {
      criteria: principalCriteria,
      sizeLimit: searchLimit.sizeLimit,
      realm,
    },
    { skip: dialog !== "members" }
  );
  const targets = useServiceDelegationFindQuery(
    { kind: "target", criteria: "" },
    { skip: kind !== "rule" || dialog !== "targets" }
  );

  const [addMember, addMemberState] = useServiceDelegationAddMemberMutation();
  const [removeMember, removeMemberState] =
    useServiceDelegationRemoveMemberMutation();
  const [addTarget, addTargetState] =
    useServiceDelegationRuleAddTargetMutation();
  const [removeTarget, removeTargetState] =
    useServiceDelegationRuleRemoveTargetMutation();

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t(k("title")), url: "/" + path },
      {
        name: cn,
        url: "/" + path + "/" + encodeURIComponent(cn),
        isActive: true,
      },
    ],
    [cn, path, t]
  );
  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [breadcrumbItems, dispatch]);

  const memberValues = entry?.memberPrincipals ?? [];
  const targetValues = entry?.targets ?? [];
  const canEditMembers = canWrite(entry?.rights, "memberprincipal");
  const canEditTargets = canWrite(entry?.rights, "ipaallowedtarget");

  /** Alerts for a member change; true when something changed. */
  const report = (
    result: MemberChangeResult,
    successKey:
      | "serviceDelegation.membersAdded"
      | "serviceDelegation.membersRemoved"
      | "serviceDelegation.targetsAdded"
      | "serviceDelegation.targetsRemoved"
  ) => {
    if (result.completed > 0) {
      dispatch(
        addAlert({
          name: "service-delegation-members-success",
          title: t(successKey, { count: result.completed }),
          variant: "success",
        })
      );
    }
    result.failed.forEach((failure, idx) =>
      dispatch(
        addAlert({
          name: "service-delegation-members-failed-" + idx,
          title: t("serviceDelegation.failed", {
            name: failure.name,
            reason: failure.reason,
          }),
          variant: "danger",
        })
      )
    );
    return result.failed.length === 0 || result.completed > 0;
  };

  const closeDialog = () => {
    setDialog(null);
    setDialogError(null);
    setPrincipalCriteria("");
  };

  const onAdd = (values: string[]) => {
    setDialogError(null);
    const request =
      dialog === "targets"
        ? addTarget({ cn, values })
        : addMember({ kind, cn, values });
    request
      .unwrap()
      .then((result) => {
        if (result.completed === 0 && result.failed.length > 0) {
          // keep the dialog open with the reasons
          setDialogError(
            result.failed
              .map((f) =>
                t("serviceDelegation.failed", {
                  name: f.name,
                  reason: f.reason,
                })
              )
              .join("; ")
          );
          return;
        }
        report(
          result,
          dialog === "targets"
            ? "serviceDelegation.targetsAdded"
            : "serviceDelegation.membersAdded"
        );
        closeDialog();
      })
      .catch((error) => setDialogError(describeError(error)));
  };

  const removeValues = (
    which: "members" | "targets",
    values: string[]
  ): Promise<boolean> => {
    const request =
      which === "targets"
        ? removeTarget({ cn, values })
        : removeMember({ kind, cn, values });
    return request
      .unwrap()
      .then((result) =>
        report(
          result,
          which === "targets"
            ? "serviceDelegation.targetsRemoved"
            : "serviceDelegation.membersRemoved"
        )
      )
      .catch((error) => {
        dispatch(
          addAlert({
            name: "service-delegation-members-error",
            title: describeError(error),
            variant: "danger",
          })
        );
        return false;
      });
  };

  if (query.isLoading || (query.isFetching && !entry)) {
    return <DataSpinner />;
  }
  if (
    query.isError &&
    getRpcError(query.error)?.code === IPA_ERROR_CODES.NOT_FOUND
  ) {
    return <NotFound />;
  }

  const isProtected = isProtectedServiceDelegation(kind, cn);

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy={path + "-details-button-refresh"}
          isDisabled={query.isFetching}
          onClick={() => query.refetch()}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 1,
      element: (
        <Button
          variant="secondary"
          data-cy={path + "-details-button-delete"}
          isDisabled={isProtected || query.isFetching || !entry}
          onClick={() => setIsDeleteOpen(true)}
        >
          {t("common:actions.delete")}
        </Button>
      ),
    },
  ];

  const availableTargets = (targets.data?.items ?? [])
    .map((item) => item.cn)
    .filter((name) => !targetValues.includes(name));
  const availablePrincipals = (principals.data ?? []).filter(
    (p) => !memberValues.some((m) => m.toLowerCase() === p.toLowerCase())
  );

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          className="pf-v6-u-mb-sm"
          breadcrumbItems={breadcrumbItems}
        />
        <TitleLayout
          id={path + "-details-title"}
          preText={t(k("singular")) + ":"}
          text={cn}
          headingLevel="h1"
        />
      </PageSection>
      <PageSection hasBodyWrapper={false}>
        <ToolbarLayout
          className="pf-v6-u-pt-0 pf-v6-u-pl-lg pf-v6-u-pr-md"
          contentClassName="pf-v6-u-p-0"
          toolbarItems={toolbarItems}
        />
        <Flex direction={{ default: "column" }} className="pf-v6-u-px-lg">
          {query.isError && (
            <FlexItem>
              <Alert
                isInline
                variant="danger"
                title={t("serviceDelegation.loadError")}
                data-cy={path + "-details-error"}
                actionLinks={
                  <AlertActionLink
                    data-cy={path + "-details-button-retry"}
                    onClick={() => query.refetch()}
                  >
                    {t("common:actions.retry")}
                  </AlertActionLink>
                }
              >
                {describeError(query.error)}
              </Alert>
            </FlexItem>
          )}
          {isProtected && (
            <FlexItem>
              <Content component="p" className="pf-v6-u-text-color-subtle">
                {t("serviceDelegation.protectedHelp")}
              </Content>
            </FlexItem>
          )}
          <FlexItem>
            <ValuesSection
              id={path + "-members"}
              title={t("serviceDelegation.membersTitle")}
              description={t(k("membersDescription"))}
              valueLabel={t("serviceDelegation.principal")}
              values={memberValues}
              emptyText={t(k("membersEmpty"))}
              isLoading={query.isFetching}
              isReadOnly={!canEditMembers}
              addLabel={t("common:actions.add")}
              onAddClick={() => setDialog("members")}
              removeTitle={t("serviceDelegation.removeMembersTitle")}
              removeMessage={t("serviceDelegation.removeMembersMessage", {
                name: cn,
              })}
              isRemoving={removeMemberState.isLoading}
              onRemove={(values) => removeValues("members", values)}
            />
          </FlexItem>
          {kind === "rule" && (
            <FlexItem className="pf-v6-u-mt-lg">
              <ValuesSection
                id={path + "-targets"}
                title={t("serviceDelegation.targetsTitle")}
                description={t("serviceDelegation.rule.targetsDescription")}
                valueLabel={t("serviceDelegation.targetName")}
                values={targetValues}
                emptyText={t("serviceDelegation.targetsEmpty")}
                isLoading={query.isFetching}
                isReadOnly={!canEditTargets}
                addLabel={t("common:actions.add")}
                onAddClick={() => setDialog("targets")}
                removeTitle={t("serviceDelegation.removeTargetsTitle")}
                removeMessage={t("serviceDelegation.removeTargetsMessage", {
                  name: cn,
                })}
                isRemoving={removeTargetState.isLoading}
                onRemove={(values) => removeValues("targets", values)}
              />
            </FlexItem>
          )}
        </Flex>
      </PageSection>
      <AddValuesModal
        isOpen={dialog === "members"}
        title={t("serviceDelegation.addMembersTitle")}
        dataCy="add-principals-modal"
        valueLabel={t("serviceDelegation.principal")}
        options={availablePrincipals}
        isLoading={principals.isFetching}
        onSearch={setPrincipalCriteria}
        customLabel={t("serviceDelegation.otherPrincipal")}
        customHelp={t("serviceDelegation.otherPrincipalHelp", { realm })}
        emptyText={t("serviceDelegation.noPrincipals")}
        error={dialogError}
        isAdding={addMemberState.isLoading}
        onAdd={onAdd}
        onClose={closeDialog}
      />
      {kind === "rule" && (
        <AddValuesModal
          isOpen={dialog === "targets"}
          title={t("serviceDelegation.addTargetsTitle")}
          dataCy="add-targets-modal"
          valueLabel={t("serviceDelegation.targetName")}
          options={availableTargets}
          isLoading={targets.isFetching}
          emptyText={t("serviceDelegation.noTargets")}
          error={dialogError}
          isAdding={addTargetState.isLoading}
          onAdd={onAdd}
          onClose={closeDialog}
        />
      )}
      <DeleteServiceDelegationsModal
        kind={kind}
        names={[cn]}
        isOpen={isDeleteOpen}
        onClose={() => setIsDeleteOpen(false)}
        onDeleted={(names) => {
          if (names.includes(cn)) navigate("/" + path);
        }}
      />
    </>
  );
};

export default ServiceDelegationDetails;
