import React from "react";
// PatternFly
import { PageSection, Tab, Tabs, TabTitleText } from "@patternfly/react-core";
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
// Pages
import VaultSettings from "src/pages/Vaults/VaultSettings";
import VaultSecret from "src/pages/Vaults/VaultSecret";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import { useVaultSettings } from "src/hooks/useVaultSettingsData";
// RPC
import { useVaultMemberModMutation } from "src/services/rpcVaults";
// Utils
import {
  containerFromParams,
  containerOwnerName,
  isVaultAttrWritable,
  MemberKind,
  MemberRelation,
  SCOPE_PATHNAME,
  SCOPE_TITLE_KEY,
  vaultContainerPath,
  vaultDetailsPath,
  VaultScope,
} from "src/utils/vaultUtils";

export type VaultSection =
  | "settings"
  | "member_user"
  | "member_group"
  | "member_service"
  | "owner_user"
  | "owner_group"
  | "owner_service"
  | "secret";

interface PropsToVaultTabs {
  scope: VaultScope;
  section: VaultSection;
}

const tabOf = (section: VaultSection) =>
  section.startsWith("member_")
    ? "member"
    : section.startsWith("owner_")
      ? "owner"
      : section;

const kindOf = (section: VaultSection): MemberKind =>
  (section.split("_")[1] as MemberKind | undefined) ?? "user";

/**
 * Details of a vault (legacy vault details facets vault, vault_user,
 * vault_service, vault_shared): settings, members, owners and the secret.
 */
const VaultTabs = ({ scope, section }: PropsToVaultTabs) => {
  const { t } = useTranslation("vaults");
  const navigate = useNavigate();
  const params = useParams<{ cn: string; username: string; service: string }>();
  const cn = params.cn ?? "";
  const containerJson = JSON.stringify(containerFromParams(scope, params));
  const container = React.useMemo(
    () => containerFromParams(scope, params),
    [containerJson]
  );
  const pathname = SCOPE_PATHNAME[scope];
  useUpdateRoute({ pathname, noBreadcrumb: true });

  const settings = useVaultSettings(cn, container);
  const [modMembers] = useVaultMemberModMutation();

  const owner = containerOwnerName(container);
  const breadcrumbItems: BreadCrumbItem[] = [
    { name: t(SCOPE_TITLE_KEY[scope]), url: "/" + pathname },
    ...(owner ? [{ name: owner, url: vaultContainerPath(container) }] : []),
    { name: cn, url: vaultDetailsPath(cn, container), isActive: true },
  ];

  const header = (
    <PageSection hasBodyWrapper={false}>
      <BreadCrumb className="pf-v6-u-mb-sm" breadcrumbItems={breadcrumbItems} />
      <TitleLayout
        id="vault-title"
        preText={t("details.titlePrefix")}
        text={cn}
        headingLevel="h1"
      />
    </PageSection>
  );

  if (settings.isLoading) return <DataSpinner />;

  if (!settings.vault) {
    return (
      <>
        {header}
        <PageSection hasBodyWrapper={false}>
          <VaultErrorState
            error={settings.error}
            title={
              settings.notFound
                ? t("details.notFound", { name: cn })
                : undefined
            }
            onRetry={settings.notFound ? undefined : settings.refetch}
            dataCy="vault-error"
          />
        </PageSection>
      </>
    );
  }

  const vault = settings.vault;
  const rights = vault.attributelevelrights;

  const onModify =
    (relation: MemberRelation) =>
    (kind: MemberKind, action: "add" | "remove", names: string[]) =>
      modMembers({ cn, container, relation, action, kind, names }).unwrap();

  const onTabSelect = (key: string | number) => {
    const next =
      key === "member" ? "member_user" : key === "owner" ? "owner_user" : key;
    navigate(vaultDetailsPath(cn, container, String(next)));
  };

  const relationTab = (relation: MemberRelation) => (
    <Tab
      eventKey={relation}
      data-cy={`vault-tab-${relation}s`}
      title={<TabTitleText>{t(`details.tabs.${relation}s`)}</TabTitleText>}
    >
      <div className="pf-v6-u-ml-lg pf-v6-u-mr-md">
        <VaultMembersTabs
          relation={relation}
          entry={vault}
          objectName={cn}
          activeKind={kindOf(section)}
          onKindChange={(kind) =>
            navigate(vaultDetailsPath(cn, container, `${relation}_${kind}`))
          }
          isLoading={settings.isFetching}
          canModify={isVaultAttrWritable(rights, relation)}
          onModify={onModify(relation)}
          onRefresh={settings.refetch}
        />
      </div>
    </Tab>
  );

  return (
    <>
      {header}
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={tabOf(section)}
          onSelect={(_event, key) => onTabSelect(key)}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("details.tabsAria")}
        >
          <Tab
            eventKey="settings"
            data-cy="vault-tab-settings"
            title={<TabTitleText>{t("details.tabs.settings")}</TabTitleText>}
          >
            <VaultSettings
              vault={vault}
              container={container}
              edited={settings.edited}
              onEditedChange={settings.setEdited}
              isModified={settings.modified}
              isFetching={settings.isFetching}
              onRefresh={settings.refetch}
              onRevert={settings.revert}
            />
          </Tab>
          {relationTab("member")}
          {relationTab("owner")}
          <Tab
            eventKey="secret"
            data-cy="vault-tab-secret"
            title={<TabTitleText>{t("details.tabs.secret")}</TabTitleText>}
          >
            <VaultSecret vault={vault} container={container} />
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default VaultTabs;
