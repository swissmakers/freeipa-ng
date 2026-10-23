import React from "react";
// PatternFly
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  JumpLinks,
  JumpLinksItem,
  MenuToggle,
  MenuToggleElement,
  Sidebar,
  SidebarContent,
  SidebarPanel,
  TextArea,
  TextInput,
  Title,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// React Router
import { useNavigate } from "react-router";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import CaAclCategorySection from "./CaAclCategorySection";
import CaAclActionModal, {
  CaAclAction,
} from "src/components/modals/CaAclModals/CaAclActionModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useCaaclSaveMutation } from "src/services/rpcCaAcls";
// Utils
import {
  CaAcl,
  CaAclCategory,
  CaAclDraft,
  canWrite,
  changedFields,
  draftOf,
  isProtectedCaAcl,
  membersToClear,
  mergeDraft,
} from "src/utils/caAclUtils";
import { alertBatchErrors, alertError } from "src/utils/caAclFeedback";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSettings {
  acl: CaAcl;
  isFetching: boolean;
  onRefresh: () => void;
}

/**
 * Settings of a CA ACL (legacy caacl details facet): description, the
 * categories and members (profiles, users, hosts, services, CAs) and the
 * enable / disable / delete actions.
 */
const CaAclsSettings = (props: PropsToSettings) => {
  const { t } = useTranslation("caacl");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [save, saveState] = useCaaclSaveMutation();

  const original = React.useMemo(() => draftOf(props.acl), [props.acl]);
  const [draft, setDraft] = React.useState<CaAclDraft>(original);
  const [base, setBase] = React.useState<CaAclDraft>(original);
  if (base !== original) {
    // New server data (refresh, member changes): keep unsaved edits
    setBase(original);
    setDraft(mergeDraft(base, draft, original));
  }

  const changes = changedFields(original, draft);
  const isModified = Object.keys(changes).length > 0;
  const rights = props.acl.attributelevelrights;

  const setField = (field: keyof CaAclDraft, value: string) =>
    setDraft((current) => ({ ...current, [field]: value }));

  const onSave = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified) return;
    const result = await save({
      cn: props.acl.cn,
      changes,
      clearMembers: membersToClear(props.acl, changes),
    });
    if ("error" in result && result.error) {
      alertError(dispatch, result.error, "caacl-save-error");
      return;
    }
    const errors = alertBatchErrors(dispatch, result.data, "caacl-save-error");
    if (errors === 0) {
      dispatch(
        addAlert({
          name: "caacl-save-success",
          title: t("details.saved"),
          variant: "success",
        })
      );
    } else {
      // partial result (e.g. members removed, mod refused): show the server state
      props.onRefresh();
    }
  };

  const onRevert = () => {
    setDraft(original);
    dispatch(
      addAlert({
        name: "caacl-revert-success",
        title: t("details.reverted"),
        variant: "success",
      })
    );
  };

  const onRefresh = () => {
    setDraft(original);
    props.onRefresh();
  };

  // Actions (legacy header actions: enable, disable, delete)
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [action, setAction] = React.useState<CaAclAction | null>(null);
  const isProtected = isProtectedCaAcl(props.acl.cn);

  const kebab = (
    <Dropdown
      data-cy="ca-acls-tab-settings-kebab-menu"
      isOpen={isKebabOpen}
      onOpenChange={(isOpen) => setIsKebabOpen(isOpen)}
      onSelect={() => setIsKebabOpen(false)}
      popperProps={{ direction: "up", position: "right" }}
      toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
        <MenuToggle
          ref={toggleRef}
          data-cy="ca-acls-tab-settings-kebab"
          variant="plain"
          aria-label={t("details.actions")}
          isExpanded={isKebabOpen}
          onClick={() => setIsKebabOpen(!isKebabOpen)}
          icon={<EllipsisVIcon />}
        />
      )}
    >
      <DropdownList>
        <DropdownItem
          key="enable"
          data-cy="ca-acls-tab-settings-kebab-enable"
          isDisabled={props.acl.ipaenabledflag}
          onClick={() => setAction("enable")}
        >
          {t("common:actions.enable")}
        </DropdownItem>
        <DropdownItem
          key="disable"
          data-cy="ca-acls-tab-settings-kebab-disable"
          isDisabled={!props.acl.ipaenabledflag}
          onClick={() => setAction("disable")}
        >
          {t("common:actions.disable")}
        </DropdownItem>
        <DropdownItem
          key="delete"
          data-cy="ca-acls-tab-settings-kebab-delete"
          isDisabled={isProtected}
          description={isProtected ? t("details.protected") : undefined}
          onClick={() => setAction("delete")}
        >
          {t("common:actions.delete")}
        </DropdownItem>
      </DropdownList>
    </Dropdown>
  );

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="ca-acls-tab-settings-button-refresh"
          onClick={onRefresh}
          isDisabled={props.isFetching || saveState.isLoading}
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
          data-cy="ca-acls-tab-settings-button-revert"
          onClick={onRevert}
          isDisabled={!isModified || saveState.isLoading}
        >
          {t("common:actions.revert")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          variant="primary"
          type="submit"
          form="ca-acls-settings-form"
          data-cy="ca-acls-tab-settings-button-save"
          isDisabled={!isModified || saveState.isLoading}
          isLoading={saveState.isLoading}
          spinnerAriaValueText={t("details.saving")}
        >
          {saveState.isLoading ? t("details.saving") : t("common:actions.save")}
        </Button>
      ),
    },
    { key: 3, element: kebab },
  ];

  const section = (
    category: CaAclCategory,
    title: string,
    anyLabel: string,
    specifiedLabel: string,
    options: { note?: string; headingLevel?: "h2" | "h3" } = {}
  ) => (
    <CaAclCategorySection
      acl={props.acl}
      category={category}
      title={title}
      anyLabel={anyLabel}
      specifiedLabel={specifiedLabel}
      note={options.note}
      headingLevel={options.headingLevel}
      value={draft[category]}
      onChange={(value) => setField(category, value)}
    />
  );

  return (
    <TabLayout id="ca-acls-settings-page" toolbarItems={toolbarItems}>
      <Sidebar isPanelRight>
        <SidebarPanel variant="sticky">
          <JumpLinks
            isVertical
            label={t("details.jumpTo")}
            scrollableSelector="#ca-acls-settings-page"
            expandable={{ default: "expandable", md: "nonExpandable" }}
          >
            <JumpLinksItem href="#caacl-general">
              {t("details.general")}
            </JumpLinksItem>
            <JumpLinksItem href="#ipacertprofilecategory">
              {t("sections.profiles")}
            </JumpLinksItem>
            <JumpLinksItem href="#caacl-who">{t("sections.who")}</JumpLinksItem>
            <JumpLinksItem href="#ipacacategory">
              {t("sections.cas")}
            </JumpLinksItem>
          </JumpLinks>
        </SidebarPanel>
        <SidebarContent className="pf-v6-u-mr-xl">
          <Title headingLevel="h2" id="caacl-general">
            {t("details.general")}
          </Title>
          <Form
            id="ca-acls-settings-form"
            className="pf-v6-u-mt-sm pf-v6-u-mr-md"
            onSubmit={onSave}
            isWidthLimited
          >
            <FormGroup label={t("fields.cn")} fieldId="caacl-settings-cn">
              <TextInput
                id="caacl-settings-cn"
                data-cy="ca-acls-tab-settings-textbox-cn"
                value={props.acl.cn}
                readOnlyVariant="plain"
              />
            </FormGroup>
            <FormGroup
              label={t("fields.description")}
              fieldId="caacl-settings-description"
            >
              <TextArea
                id="caacl-settings-description"
                data-cy="ca-acls-tab-settings-textbox-description"
                value={draft.description}
                onChange={(_event, value) => setField("description", value)}
                readOnlyVariant={
                  canWrite(rights, "description") ? undefined : "plain"
                }
                autoResize
              />
            </FormGroup>
          </Form>
          {section(
            "ipacertprofilecategory",
            t("sections.profiles"),
            t("categories.anyProfile"),
            t("categories.specifiedProfiles")
          )}
          <Title headingLevel="h2" id="caacl-who" className="pf-v6-u-mt-xl">
            {t("sections.who")}
          </Title>
          {section(
            "usercategory",
            t("sections.users"),
            t("categories.anyone"),
            t("categories.specifiedUsers"),
            { headingLevel: "h3" }
          )}
          {section(
            "hostcategory",
            t("sections.hosts"),
            t("categories.anyHost"),
            t("categories.specifiedHosts"),
            { headingLevel: "h3" }
          )}
          {section(
            "servicecategory",
            t("sections.services"),
            t("categories.anyService"),
            t("categories.specifiedServices"),
            { headingLevel: "h3" }
          )}
          {section(
            "ipacacategory",
            t("sections.cas"),
            t("categories.anyCa"),
            t("categories.specifiedCas"),
            { note: t("categories.noCaNote") }
          )}
        </SidebarContent>
      </Sidebar>
      {action !== null && (
        <CaAclActionModal
          action={action}
          show
          single
          cns={[props.acl.cn]}
          onClose={() => setAction(null)}
          onDone={(succeeded) => {
            if (action === "delete" && succeeded > 0) {
              navigate("/ca-acls");
            }
          }}
        />
      )}
    </TabLayout>
  );
};

export default CaAclsSettings;
