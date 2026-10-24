import React from "react";
// PatternFly
import {
  Button,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  JumpLinks,
  JumpLinksItem,
  Sidebar,
  SidebarContent,
  SidebarPanel,
  TextArea,
  TextInput,
  Title,
} from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Components
import TabLayout from "src/components/layouts/TabLayout";
import HelpTextWithIconLayout from "src/components/layouts/HelpTextWithIconLayout";
import ActionsMenu from "src/components/AutomountSelinux/ActionsMenu";
import HbacRuleSelect from "src/pages/SELinuxUserMaps/HbacRuleSelect";
import SelinuxCategorySection from "src/pages/SELinuxUserMaps/SelinuxCategorySection";
import SelinuxUserHelperText from "src/pages/SELinuxUserMaps/SelinuxUserHelperText";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
import { toggleHelpPanel } from "src/store/Global/contextual-help-slice";
// RPC
import {
  SelinuxUserMapSavedEntry,
  useSelinuxUserMapSaveMutation,
} from "src/services/rpcSelinuxUserMaps";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  canWriteSelinux,
  SELINUX_USER_INVALID_CHARS,
  selinuxFormChanges,
  selinuxFormOf,
  SelinuxUserMapDetails,
  SelinuxUserMapForm,
} from "src/utils/selinuxUserMapUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSelinuxUserMapSettings {
  details: SelinuxUserMapDetails;
  /** When `details` were fetched (`fulfilledTimeStamp` of the query). */
  fetchedAt: number | undefined;
  isFetching: boolean;
  onRefresh: () => void;
  onEnable: () => void;
  onDisable: () => void;
  onDelete: () => void;
}

/**
 * Legacy `selinux_details_facet`: general settings (description, SELinux
 * user, HBAC rule) and the user and host categories with their members.
 */
const SelinuxUserMapSettings = (props: PropsToSelinuxUserMapSettings) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const [save, saveState] = useSelinuxUserMapSaveMutation();

  // The map as saved, shown until the details are fetched again: the query
  // hook keeps returning the details from before the save while the refetch
  // runs, and the edits are dropped on success. Showing those would e.g.
  // display a host category saved as "all" as "specified", and adding a
  // host then skipped unsetting the category (MutuallyExclusiveError).
  const [saved, setSaved] = React.useState<{
    entry: SelinuxUserMapSavedEntry;
    fetchedAt: number | undefined;
  } | null>(null);
  const details: SelinuxUserMapDetails = React.useMemo(
    () =>
      saved !== null && saved.fetchedAt === props.fetchedAt
        ? { ...props.details, ...saved.entry }
        : props.details,
    [saved, props.details, props.fetchedAt]
  );

  const original = React.useMemo(() => selinuxFormOf(details), [details]);
  // Pending edits on top of the server's values. Members are added and
  // removed immediately (which refreshes the map) without losing them.
  const [edits, setEdits] = React.useState<Partial<SelinuxUserMapForm>>({});
  const form: SelinuxUserMapForm = { ...original, ...edits };

  const changes = selinuxFormChanges(original, form);
  const isModified = Object.keys(changes).length > 0;
  const selinuxUserInvalid =
    form.ipaselinuxuser.trim() === "" ||
    SELINUX_USER_INVALID_CHARS.test(form.ipaselinuxuser);

  const rights = details.rights;
  const writable = (attribute: string) => canWriteSelinux(rights, attribute);

  const update = (key: keyof SelinuxUserMapForm, value: string) =>
    setEdits((current) => ({ ...current, [key]: value }));

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || selinuxUserInvalid) return;
    const d = details;
    const fetchedAt = props.fetchedAt;
    save({
      cn: d.cn,
      changes,
      removeUsers:
        changes.usercategory === "all"
          ? { user: d.memberuser_user, group: d.memberuser_group }
          : undefined,
      removeHosts:
        changes.hostcategory === "all"
          ? { host: d.memberhost_host, hostgroup: d.memberhost_hostgroup }
          : undefined,
    }).then((response) => {
      const errors =
        "error" in response
          ? [describeError(response.error)]
          : (response.data?.removalErrors ?? []).map((e) => e.message);
      if (errors.length > 0) {
        dispatch(
          addAlert({
            name: "save-selinux-user-map-error",
            title: errors.join("; "),
            variant: "danger",
          })
        );
        // like the legacy facet: show what the server has now
        props.onRefresh();
        return;
      }
      const entry = "data" in response ? response.data?.saved : undefined;
      setSaved(entry ? { entry, fetchedAt } : null);
      setEdits({});
      dispatch(
        addAlert({
          name: "save-selinux-user-map-success",
          title: t("selinux.details.saved", { name: d.cn }),
          variant: "success",
        })
      );
    });
  };

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="selinux-user-map-tab-settings-button-refresh"
          onClick={props.onRefresh}
          isDisabled={props.isFetching}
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
          data-cy="selinux-user-map-tab-settings-button-revert"
          onClick={() => setEdits({})}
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
          data-cy="selinux-user-map-tab-settings-button-save"
          type="submit"
          form="selinux-user-map-settings-form"
          isDisabled={
            !isModified ||
            selinuxUserInvalid ||
            saveState.isLoading ||
            props.isFetching
          }
          isLoading={saveState.isLoading}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <ActionsMenu
          dataCy="selinux-user-map-tab-settings-kebab"
          items={[
            {
              key: "enable",
              label: t("common:actions.enable"),
              onClick: props.onEnable,
              isDisabled: details.ipaenabledflag,
            },
            {
              key: "disable",
              label: t("common:actions.disable"),
              onClick: props.onDisable,
              isDisabled: !details.ipaenabledflag,
            },
            {
              key: "delete",
              label: t("common:actions.delete"),
              onClick: props.onDelete,
              isDanger: true,
            },
          ]}
        />
      ),
    },
  ];

  return (
    <TabLayout id="selinux-user-map-settings" toolbarItems={toolbarItems}>
      <Sidebar isPanelRight>
        <SidebarPanel variant="sticky">
          <HelpTextWithIconLayout
            textContent={t("shared.help")}
            onClick={() => dispatch(toggleHelpPanel())}
          />
          <JumpLinks
            isVertical
            label={t("shared.jumpToSection")}
            scrollableSelector="#selinux-user-map-settings"
            expandable={{ default: "expandable", md: "nonExpandable" }}
          >
            <JumpLinksItem href="#selinux-user-map-section-general">
              {t("selinux.sections.general")}
            </JumpLinksItem>
            <JumpLinksItem href="#selinux-user-map-section-user">
              {t("selinux.sections.user")}
            </JumpLinksItem>
            <JumpLinksItem href="#selinux-user-map-section-host">
              {t("selinux.sections.host")}
            </JumpLinksItem>
          </JumpLinks>
        </SidebarPanel>
        <SidebarContent className="pf-v6-u-mr-xl">
          <Title
            headingLevel="h2"
            id="selinux-user-map-section-general"
            className="pf-v6-u-mt-md"
          >
            {t("selinux.sections.general")}
          </Title>
          <Form
            id="selinux-user-map-settings-form"
            isHorizontal
            className="pf-v6-u-mt-md pf-v6-u-mb-lg pf-v6-u-mr-md"
            onSubmit={onSave}
          >
            <FormGroup
              label={t("selinux.fields.cn")}
              fieldId="selinux-user-map-cn"
            >
              <TextInput
                id="selinux-user-map-cn"
                data-cy="selinux-user-map-tab-settings-textbox-cn"
                name="cn"
                value={details.cn}
                readOnlyVariant="plain"
              />
            </FormGroup>
            <FormGroup
              label={t("common:labels.description")}
              fieldId="selinux-user-map-description"
            >
              <TextArea
                id="selinux-user-map-description"
                data-cy="selinux-user-map-tab-settings-textarea-description"
                name="description"
                value={form.description}
                onChange={(_event, value) => update("description", value)}
                readOnlyVariant={writable("description") ? undefined : "plain"}
                resizeOrientation="vertical"
              />
            </FormGroup>
            <FormGroup
              label={t("selinux.fields.ipaselinuxuser")}
              fieldId="selinux-user-map-ipaselinuxuser"
              isRequired={writable("ipaselinuxuser")}
            >
              <TextInput
                id="selinux-user-map-ipaselinuxuser"
                data-cy="selinux-user-map-tab-settings-textbox-ipaselinuxuser"
                name="ipaselinuxuser"
                value={form.ipaselinuxuser}
                onChange={(_event, value) => update("ipaselinuxuser", value)}
                isRequired
                validated={selinuxUserInvalid ? "error" : "default"}
                readOnlyVariant={
                  writable("ipaselinuxuser") ? undefined : "plain"
                }
              />
              <SelinuxUserHelperText isInvalid={selinuxUserInvalid} />
            </FormGroup>
            <FormGroup
              label={t("selinux.fields.seealso")}
              fieldId="selinux-user-map-seealso"
            >
              <Flex alignItems={{ default: "alignItemsCenter" }}>
                <FlexItem grow={{ default: "grow" }}>
                  <HbacRuleSelect
                    id="selinux-user-map-seealso"
                    dataCy="selinux-user-map-tab-settings-select-seealso"
                    value={form.seealso}
                    onChange={(value) => update("seealso", value)}
                    isDisabled={!writable("seealso")}
                  />
                </FlexItem>
                {original.seealso && (
                  <FlexItem>
                    <Link
                      to={"/hbac-rules/" + encodeURIComponent(original.seealso)}
                      data-cy="selinux-user-map-tab-settings-link-seealso"
                    >
                      {t("selinux.fields.openHbacRule")}
                    </Link>
                  </FlexItem>
                )}
              </Flex>
              <FormHelperText>
                <HelperText>
                  <HelperTextItem>
                    {t("selinux.fields.seealsoHelp")}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          </Form>
          <SelinuxCategorySection
            category="usercategory"
            details={details}
            value={form.usercategory}
            onChange={(value) => update("usercategory", value)}
          />
          <SelinuxCategorySection
            category="hostcategory"
            details={details}
            value={form.hostcategory}
            onChange={(value) => update("hostcategory", value)}
          />
        </SidebarContent>
      </Sidebar>
    </TabLayout>
  );
};

export default SelinuxUserMapSettings;
