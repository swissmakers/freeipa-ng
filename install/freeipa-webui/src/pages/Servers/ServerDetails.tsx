import React from "react";
// PatternFly
import {
  Bullseye,
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Divider,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  Label,
  MenuToggle,
  PageSection,
  Spinner,
  TextInput,
  Title,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// Layouts
import BreadCrumb from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import TabLayout from "src/components/layouts/TabLayout";
// Components
import TopologyTable from "src/components/TopologyServers/TopologyTable";
import RoleStatusLabel from "src/components/TopologyServers/RoleStatusLabel";
import {
  isNotFound,
  LoadError,
  NotFoundState,
} from "src/components/TopologyServers/PageStates";
import DeleteServerModal from "src/components/TopologyServers/DeleteServerModal";
import ServerStateModal from "src/components/TopologyServers/ServerStateModal";
import ConncheckModal from "src/components/TopologyServers/ConncheckModal";
import { alertMessages } from "src/components/TopologyServers/messageAlerts";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useLocationFindQuery,
  useServerRoleFindQuery,
  useTopologyServerAttributesQuery,
  useTopologyServerModMutation,
  useTopologyServerShowQuery,
} from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import {
  DEFAULT_SERVICE_WEIGHT,
  isValidServiceWeight,
  MAX_SERVICE_WEIGHT,
  ServerRoleEntry,
  serverStateOf,
} from "src/utils/topologyServersUtils";

type ServerParams = { cn: string };

type OpenModal = "delete" | "hide" | "unhide" | "conncheck" | undefined;

/**
 * Details of an IPA server (legacy topology.js `server` details facet):
 * domain levels and managed suffixes, editable location and service weight,
 * the server roles with their status, and the actions hide/unhide
 * (server_state), connection check (server_conncheck) and delete
 * (server_del with its ignore flags).
 */
const ServerDetails = () => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const { cn } = useSafeParams<ServerParams>(["cn"]);
  useUpdateRoute({ pathname: "servers", noBreadcrumb: true });

  const localHost = useAppSelector(
    (state) => (state.global.environment.host as string | undefined) ?? ""
  );
  const { sizeLimit } = useSearchSizeLimit();

  const serverQuery = useTopologyServerShowQuery(cn);
  const rolesQuery = useServerRoleFindQuery({
    server: cn,
    includeMaster: true,
  });
  const attributesQuery = useTopologyServerAttributesQuery();
  const locationsQuery = useLocationFindQuery({ sizeLimit });
  const [modServer, { isLoading: isSaving }] = useTopologyServerModMutation();

  const server = serverQuery.data;
  const roles = rolesQuery.data ?? [];
  const state = serverStateOf(roles);
  const attributes = attributesQuery.data;

  // Form values (location, weight) start from the loaded server and follow
  // reloads (after saving, refresh)
  const [location, setLocation] = React.useState(
    server?.ipalocation_location ?? ""
  );
  const [weight, setWeight] = React.useState(server?.ipaserviceweight ?? "");
  const [loadedServer, setLoadedServer] = React.useState(server);
  if (server !== loadedServer) {
    setLoadedServer(server);
    if (server) {
      setLocation(server.ipalocation_location);
      setWeight(server.ipaserviceweight);
    }
  }

  const [openModal, setOpenModal] = React.useState<OpenModal>();
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);

  if (serverQuery.isError && isNotFound(serverQuery.error)) {
    return (
      <PageSection hasBodyWrapper={false}>
        <NotFoundState
          title={t("server.notFoundTitle")}
          body={t("server.notFoundBody", { name: cn })}
          backTo="/servers"
          backLabel={t("server.backToList")}
          dataCy="server-not-found"
        />
      </PageSection>
    );
  }

  const locationChanged =
    server !== undefined && location !== server.ipalocation_location;
  const weightChanged =
    server !== undefined && weight !== server.ipaserviceweight;
  const weightValid = isValidServiceWeight(weight);
  const isModified = locationChanged || weightChanged;

  const refresh = () => {
    serverQuery.refetch();
    rolesQuery.refetch();
    attributesQuery.refetch();
    locationsQuery.refetch();
  };

  const onRevert = () => {
    if (!server) return;
    setLocation(server.ipalocation_location);
    setWeight(server.ipaserviceweight);
  };

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || !weightValid) return;
    modServer({
      cn,
      location: locationChanged ? location : undefined,
      weight: weightChanged ? weight : undefined,
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "server-save-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "server-save-success",
          title: t("server.saved", { name: cn }),
          variant: "success",
        })
      );
      alertMessages(dispatch, response.data.messages, "server-save");
    });
  };

  // Locations offered: all locations, plus the current one if the search
  // size limit cut it off
  const locationNames = (locationsQuery.data?.locations ?? []).map(
    (l) => l.idnsname
  );
  if (
    server?.ipalocation_location &&
    !locationNames.includes(server.ipalocation_location)
  ) {
    locationNames.push(server.ipalocation_location);
  }

  const isRenewalMaster = attributes?.caRenewalMaster === cn;
  const isDnssecKeyMaster = attributes?.dnssecKeyMaster === cn;
  const yesNo = (value: boolean) =>
    value ? t("common:labels.yes") : t("common:labels.no");

  const kebabItems = [
    <DropdownItem
      key="hide"
      data-cy="server-kebab-hide"
      isDisabled={!state.canHide}
      onClick={() => setOpenModal("hide")}
    >
      {t("server.actions.hide")}
    </DropdownItem>,
    <DropdownItem
      key="unhide"
      data-cy="server-kebab-unhide"
      isDisabled={!state.canUnhide}
      onClick={() => setOpenModal("unhide")}
    >
      {t("server.actions.unhide")}
    </DropdownItem>,
    <DropdownItem
      key="conncheck"
      data-cy="server-kebab-conncheck"
      isDisabled={localHost === ""}
      onClick={() => setOpenModal("conncheck")}
    >
      {t("server.actions.conncheck")}
    </DropdownItem>,
    <Divider component="li" key="divider" />,
    <DropdownItem
      key="delete"
      data-cy="server-kebab-delete"
      isDanger
      onClick={() => setOpenModal("delete")}
    >
      {t("server.actions.delete")}
    </DropdownItem>,
  ];

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="server-button-refresh"
          onClick={refresh}
          isDisabled={serverQuery.isFetching}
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
          data-cy="server-button-revert"
          onClick={onRevert}
          isDisabled={!isModified || isSaving}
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
          form="server-settings-form"
          data-cy="server-button-save"
          isDisabled={!isModified || !weightValid || isSaving}
          isLoading={isSaving}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <Dropdown
          data-cy="server-kebab-menu"
          isOpen={isKebabOpen}
          onSelect={() => setIsKebabOpen(false)}
          onOpenChange={(open) => setIsKebabOpen(open)}
          popperProps={{
            preventOverflow: true,
            direction: "up",
            position: "right",
          }}
          toggle={(toggleRef) => (
            <MenuToggle
              ref={toggleRef}
              variant="plain"
              data-cy="server-kebab"
              aria-label={t("server.actions.menu")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
            >
              <EllipsisVIcon />
            </MenuToggle>
          )}
        >
          <DropdownList>{kebabItems}</DropdownList>
        </Dropdown>
      ),
    },
  ];

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          className="pf-v6-u-mb-sm"
          breadcrumbItems={[
            { name: t("servers.title"), url: "/servers" },
            {
              name: cn,
              url: "/servers/" + encodeURIComponent(cn),
              isActive: true,
            },
          ]}
        />
        <TitleLayout
          id="server-title"
          headingLevel="h1"
          preText={t("server.titlePrefix")}
          text={cn}
        />
      </PageSection>
      {serverQuery.isLoading ? (
        <Bullseye className="pf-v6-u-mt-xl">
          <Spinner aria-label={t("common:labels.loading")} />
        </Bullseye>
      ) : (
        <TabLayout id="server-details" toolbarItems={toolbarItems}>
          {serverQuery.isError && (
            <LoadError
              title={t("server.loadError")}
              error={serverQuery.error}
              onRetry={() => serverQuery.refetch()}
              dataCy="server-error"
            />
          )}
          <Title headingLevel="h2" className="pf-v6-u-mt-md pf-v6-u-mb-md">
            {t("server.sections.details")}
          </Title>
          <DescriptionList
            isHorizontal
            horizontalTermWidthModifier={{ default: "24ch" }}
            isCompact
            data-cy="server-details-list"
            aria-label={t("server.sections.details")}
          >
            <DescriptionListGroup>
              <DescriptionListTerm>{t("server.fields.cn")}</DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-cn">
                {server?.cn}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("server.fields.minLevel")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-min-level">
                {server?.ipamindomainlevel}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("server.fields.maxLevel")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-max-level">
                {server?.ipamaxdomainlevel}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("server.fields.suffixes")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-suffixes">
                {server?.iparepltopomanagedsuffix_topologysuffix.join(", ")}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("server.fields.state")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-state">
                {rolesQuery.isSuccess && (
                  <Label
                    isCompact
                    color={state.isHidden ? "blue" : "green"}
                    data-state={state.isHidden ? "hidden" : "enabled"}
                  >
                    {state.isHidden ? t("status.hidden") : t("status.enabled")}
                  </Label>
                )}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("server.fields.caRenewalMaster")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-ca-renewal-master">
                {attributes && yesNo(isRenewalMaster)}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("server.fields.dnssecKeyMaster")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="server-details-dnssec-key-master">
                {attributes && yesNo(isDnssecKeyMaster)}
              </DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>

          <Title headingLevel="h2" className="pf-v6-u-mt-xl pf-v6-u-mb-md">
            {t("server.sections.location")}
          </Title>
          <Form
            id="server-settings-form"
            isHorizontal
            onSubmit={onSave}
            className="pf-v6-u-mr-md"
            style={{ maxWidth: "48rem" }}
          >
            <FormGroup
              label={t("server.fields.location")}
              fieldId="server-location"
            >
              <FormSelect
                id="server-location"
                data-cy="server-select-location"
                value={location}
                onChange={(_e, value) => setLocation(value)}
                isDisabled={isSaving}
              >
                <FormSelectOption value="" label={t("server.noLocation")} />
                {locationNames.map((name) => (
                  <FormSelectOption key={name} value={name} label={name} />
                ))}
              </FormSelect>
            </FormGroup>
            <FormGroup
              label={t("server.fields.weight")}
              fieldId="server-weight"
            >
              <TextInput
                id="server-weight"
                data-cy="server-textbox-weight"
                type="number"
                min={0}
                max={MAX_SERVICE_WEIGHT}
                value={weight}
                placeholder={String(DEFAULT_SERVICE_WEIGHT)}
                validated={weightValid ? "default" : "error"}
                onChange={(_e, value) => setWeight(value)}
                isDisabled={isSaving}
              />
              <FormHelperText>
                <HelperText>
                  <HelperTextItem variant={weightValid ? "default" : "error"}>
                    {weightValid
                      ? t("server.weightHelp", {
                          default: DEFAULT_SERVICE_WEIGHT,
                          max: MAX_SERVICE_WEIGHT,
                        })
                      : t("server.weightInvalid", { max: MAX_SERVICE_WEIGHT })}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          </Form>

          <Title headingLevel="h2" className="pf-v6-u-mt-xl pf-v6-u-mb-md">
            {t("server.sections.roles")}
          </Title>
          {rolesQuery.isError && (
            <LoadError
              title={t("roles.loadError")}
              error={rolesQuery.error}
              onRetry={() => rolesQuery.refetch()}
              dataCy="server-roles-error"
            />
          )}
          <TopologyTable<ServerRoleEntry>
            ariaLabel={t("server.sections.roles")}
            dataCy="server-roles-table"
            rows={roles}
            rowKey={(role) => role.role_servrole}
            isLoading={rolesQuery.isFetching}
            emptyText={t("roles.empty")}
            columns={[
              {
                key: "role_servrole",
                title: t("roles.columns.role"),
                render: (role) => (
                  <Link
                    to={
                      "/server-roles/" + encodeURIComponent(role.role_servrole)
                    }
                  >
                    {role.role_servrole}
                  </Link>
                ),
              },
              {
                key: "status",
                title: t("roles.columns.status"),
                render: (role) => <RoleStatusLabel status={role.status} />,
              },
            ]}
          />
        </TabLayout>
      )}
      {openModal === "delete" && (
        <DeleteServerModal cn={cn} onClose={() => setOpenModal(undefined)} />
      )}
      {(openModal === "hide" || openModal === "unhide") && (
        <ServerStateModal
          cn={cn}
          mode={openModal}
          onClose={() => setOpenModal(undefined)}
        />
      )}
      {openModal === "conncheck" && (
        <ConncheckModal
          localHost={localHost}
          remoteServer={cn}
          onClose={() => setOpenModal(undefined)}
        />
      )}
    </>
  );
};

export default ServerDetails;
