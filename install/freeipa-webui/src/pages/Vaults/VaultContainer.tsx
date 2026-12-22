import React from "react";
// PatternFly
import {
  Dropdown,
  DropdownItem,
  DropdownList,
  EmptyState,
  EmptyStateBody,
  Flex,
  FlexItem,
  MenuToggle,
  PageSection,
  Tab,
  Tabs,
  TabTitleText,
} from "@patternfly/react-core";
import { CubesIcon, EllipsisVIcon } from "@patternfly/react-icons";
// React Router
import { useNavigate, useParams } from "react-router";
// Layouts
import BreadCrumb, {
  BreadCrumbItem,
} from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
// Components
import VaultErrorState from "src/components/Vaults/VaultErrorState";
import VaultMembersTabs from "src/components/Vaults/VaultMembersTabs";
import VaultsTable from "src/components/Vaults/VaultsTable";
// Modals
import DeleteVaultContainerModal from "src/components/modals/VaultModals/DeleteVaultContainerModal";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// RPC
import {
  useVaultContainerOwnerModMutation,
  useVaultContainerShowQuery,
  useVaultFindQuery,
} from "src/services/rpcVaults";
import { getRpcError } from "src/services/rpcErrors";
// Utils
import {
  decodePrincipalParam,
  isVaultAttrWritable,
  MemberKind,
  SCOPE_PATHNAME,
  SCOPE_TITLE_KEY,
  scopeOfContainer,
  VaultContainer as VaultContainerRef,
  vaultContainerPath,
} from "src/utils/vaultUtils";

interface PropsToVaultContainer {
  kind: VaultContainerRef["kind"];
}

/**
 * A vault container (vaultcontainer_show/_del/_add_owner/_remove_owner):
 * its vaults and its owners, who may create vaults in it. Not in the legacy
 * UI (CLI only).
 */
const VaultContainer = ({ kind }: PropsToVaultContainer) => {
  const { t } = useTranslation("vaults");
  const navigate = useNavigate();
  const params = useParams<{ username: string; service: string }>();

  const container = React.useMemo((): VaultContainerRef => {
    switch (kind) {
      case "user":
        return { kind, username: params.username ?? "" };
      case "service":
        return { kind, service: decodePrincipalParam(params.service ?? "") };
      default:
        return { kind };
    }
  }, [kind, params.username, params.service]);
  const scope = scopeOfContainer(container);
  const pathname = SCOPE_PATHNAME[scope];
  useUpdateRoute({ pathname, noBreadcrumb: true });

  const query = useVaultContainerShowQuery(container);
  const vaults = useVaultFindQuery({ scope, criteria: "", container });
  const [modOwners] = useVaultContainerOwnerModMutation();

  const [tab, setTab] = React.useState<"vaults" | "owners">("vaults");
  const [ownerKind, setOwnerKind] = React.useState<MemberKind>("user");
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);

  const label =
    container.kind === "user"
      ? t("containerLabel.user", { name: container.username })
      : container.kind === "service"
        ? t("containerLabel.service", { name: container.service })
        : t(`containerLabel.${container.kind}`);

  const breadcrumbItems: BreadCrumbItem[] = [
    { name: t(SCOPE_TITLE_KEY[scope]), url: "/" + pathname },
    { name: label, url: vaultContainerPath(container), isActive: true },
  ];

  const notFound = query.isError && getRpcError(query.error)?.code === 4001;

  const header = (
    <PageSection hasBodyWrapper={false}>
      <BreadCrumb className="pf-v6-u-mb-sm" breadcrumbItems={breadcrumbItems} />
      <Flex justifyContent={{ default: "justifyContentSpaceBetween" }}>
        <FlexItem>
          <TitleLayout
            id="vault-container-title"
            preText={t("container.titlePrefix")}
            text={label}
            headingLevel="h1"
          />
        </FlexItem>
        {query.data && (
          <FlexItem>
            <Dropdown
              data-cy="vault-container-kebab-dropdown"
              isOpen={isKebabOpen}
              onOpenChange={setIsKebabOpen}
              onSelect={() => setIsKebabOpen(false)}
              popperProps={{ preventOverflow: true, position: "right" }}
              toggle={(toggleRef) => (
                <MenuToggle
                  ref={toggleRef}
                  data-cy="vault-container-kebab"
                  variant="plain"
                  aria-label={t("list.moreActions")}
                  isExpanded={isKebabOpen}
                  onClick={() => setIsKebabOpen(!isKebabOpen)}
                  icon={<EllipsisVIcon />}
                />
              )}
            >
              <DropdownList>
                <DropdownItem
                  data-cy="vault-container-kebab-delete"
                  onClick={() => setShowDelete(true)}
                >
                  {t("container.delete")}
                </DropdownItem>
              </DropdownList>
            </Dropdown>
          </FlexItem>
        )}
      </Flex>
    </PageSection>
  );

  if (query.isLoading) return <DataSpinner />;

  if (!query.data) {
    return (
      <>
        {header}
        <PageSection hasBodyWrapper={false}>
          {notFound ? (
            <EmptyState
              headingLevel="h2"
              icon={CubesIcon}
              titleText={t("container.missingTitle")}
              data-cy="vault-container-missing"
            >
              <EmptyStateBody>{t("container.missingBody")}</EmptyStateBody>
            </EmptyState>
          ) : (
            <VaultErrorState error={query.error} onRetry={query.refetch} />
          )}
        </PageSection>
      </>
    );
  }

  return (
    <>
      {header}
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={tab}
          onSelect={(_event, key) => setTab(key as "vaults" | "owners")}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("container.tabsAria")}
        >
          <Tab
            eventKey="vaults"
            data-cy="vault-container-tab-vaults"
            title={<TabTitleText>{t("container.tabs.vaults")}</TabTitleText>}
          >
            <div className="pf-v6-u-ml-lg pf-v6-u-mr-md">
              {vaults.isError ? (
                <VaultErrorState
                  error={vaults.error}
                  onRetry={vaults.refetch}
                />
              ) : (
                <VaultsTable
                  scope={scope}
                  vaults={vaults.data ?? []}
                  isLoading={vaults.isFetching}
                  ariaLabel={t("container.vaultsAria", { name: label })}
                  tableId="vault-container-vaults-table"
                />
              )}
            </div>
          </Tab>
          <Tab
            eventKey="owners"
            data-cy="vault-container-tab-owners"
            title={<TabTitleText>{t("details.tabs.owners")}</TabTitleText>}
          >
            <div className="pf-v6-u-ml-lg pf-v6-u-mr-md">
              <VaultMembersTabs
                relation="owner"
                entry={query.data}
                objectName={label}
                activeKind={ownerKind}
                onKindChange={setOwnerKind}
                isLoading={query.isFetching}
                canModify={isVaultAttrWritable(
                  query.data.attributelevelrights,
                  "owner"
                )}
                onModify={(ownerKindToChange, action, names) =>
                  modOwners({
                    container,
                    action,
                    kind: ownerKindToChange,
                    names,
                  }).unwrap()
                }
                onRefresh={query.refetch}
              />
            </div>
          </Tab>
        </Tabs>
      </PageSection>
      <DeleteVaultContainerModal
        isOpen={showDelete}
        onClose={() => setShowDelete(false)}
        container={container}
        label={label}
        onDeleted={() => navigate("/" + pathname)}
      />
    </>
  );
};

export default VaultContainer;
