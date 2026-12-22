import React from "react";
// PatternFly
import {
  Alert,
  Bullseye,
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  MenuToggle,
  PageSection,
  Spinner,
  TextArea,
  TextInput,
  Title,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// React Router
import { Link, useNavigate } from "react-router";
// Layouts
import BreadCrumb from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
import TabLayout from "src/components/layouts/TabLayout";
// Components
import TopologyTable from "src/components/TopologyServers/TopologyTable";
import {
  isNotFound,
  LoadError,
  NotFoundState,
} from "src/components/TopologyServers/PageStates";
import ConfirmListModal from "src/components/TopologyServers/ConfirmListModal";
import AddLocationServerModal from "src/components/TopologyServers/AddLocationServerModal";
import { alertMessages } from "src/components/TopologyServers/messageAlerts";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useLocationDeleteMutation,
  useLocationModMutation,
  useLocationShowQuery,
  useTopologyServersClearLocationMutation,
} from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import { LocationServer } from "src/utils/topologyServersUtils";

type LocationParams = { idnsname: string };

type OpenModal = "delete" | "addServer" | "removeServers" | undefined;

/**
 * Details of an IPA location (legacy topology.js `location` details
 * facet): name and description, the servers in the location with their
 * service weight and relative weight (add / remove via `server_mod
 * --location`), the DNS servers advertising it, and delete.
 */
const LocationDetails = () => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const { idnsname } = useSafeParams<LocationParams>(["idnsname"]);
  useUpdateRoute({ pathname: "locations", noBreadcrumb: true });

  const query = useLocationShowQuery(idnsname);
  const [modLocation, { isLoading: isSaving }] = useLocationModMutation();
  const [deleteLocation, { isLoading: isDeleting }] =
    useLocationDeleteMutation();
  const [clearLocation, { isLoading: isRemoving }] =
    useTopologyServersClearLocationMutation();

  const location = query.data?.location;
  const servers = query.data?.servers ?? [];
  const messages = query.data?.messages ?? [];

  // The description starts from the loaded location (and follows reloads)
  const [description, setDescription] = React.useState(
    location?.description ?? ""
  );
  const [loadedLocation, setLoadedLocation] = React.useState(location);
  if (location !== loadedLocation) {
    setLoadedLocation(location);
    if (location) setDescription(location.description);
  }

  // Selected servers; servers no longer in the location are ignored
  const [selectedState, setSelectedServers] = React.useState<string[]>([]);
  const selectedServers = selectedState.filter((name) =>
    servers.some((s) => s.cn === name)
  );

  const [openModal, setOpenModal] = React.useState<OpenModal>();
  const [modalErrors, setModalErrors] = React.useState<string[]>([]);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);

  if (query.isError && isNotFound(query.error)) {
    return (
      <PageSection hasBodyWrapper={false}>
        <NotFoundState
          title={t("location.notFoundTitle")}
          body={t("location.notFoundBody", { name: idnsname })}
          backTo="/locations"
          backLabel={t("location.backToList")}
          dataCy="location-not-found"
        />
      </PageSection>
    );
  }

  const isModified =
    location !== undefined && description !== location.description;

  const open = (modal: OpenModal) => {
    setModalErrors([]);
    setOpenModal(modal);
  };

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified) return;
    modLocation({ idnsname, description }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "location-save-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "location-save-success",
          title: t("location.saved", { name: idnsname }),
          variant: "success",
        })
      );
    });
  };

  const onDelete = () => {
    setModalErrors([]);
    deleteLocation([idnsname]).then((response) => {
      if ("error" in response) {
        setModalErrors([describeError(response.error)]);
        return;
      }
      if (response.data.errors.length > 0) {
        setModalErrors(response.data.errors.map((e) => e.error.message));
        return;
      }
      dispatch(
        addAlert({
          name: "delete-locations-success",
          title: t("locations.deleted", { count: 1 }),
          variant: "success",
        })
      );
      alertMessages(dispatch, response.data.messages, "delete-location");
      setOpenModal(undefined);
      navigate("/locations");
    });
  };

  const onRemoveServers = () => {
    setModalErrors([]);
    clearLocation(selectedServers).then((response) => {
      if ("error" in response) {
        setModalErrors([describeError(response.error)]);
        return;
      }
      const outcome = response.data;
      if (outcome.succeeded.length > 0) {
        dispatch(
          addAlert({
            name: "remove-location-servers-success",
            title: t("location.serversRemoved", {
              count: outcome.succeeded.length,
            }),
            variant: "success",
          })
        );
        alertMessages(dispatch, outcome.messages, "remove-location-servers");
      }
      if (outcome.errors.length > 0) {
        setSelectedServers(outcome.errors.map((e) => e.name));
        setModalErrors(
          outcome.errors.map((e) => `${e.name}: ${e.error.message}`)
        );
      } else {
        setSelectedServers([]);
        setOpenModal(undefined);
      }
    });
  };

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="location-button-refresh"
          onClick={() => query.refetch()}
          isDisabled={query.isFetching}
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
          data-cy="location-button-revert"
          onClick={() => location && setDescription(location.description)}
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
          form="location-settings-form"
          data-cy="location-button-save"
          isDisabled={!isModified || isSaving}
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
          data-cy="location-kebab-menu"
          isOpen={isKebabOpen}
          onSelect={() => setIsKebabOpen(false)}
          onOpenChange={(isOpen) => setIsKebabOpen(isOpen)}
          popperProps={{
            preventOverflow: true,
            direction: "up",
            position: "right",
          }}
          toggle={(toggleRef) => (
            <MenuToggle
              ref={toggleRef}
              variant="plain"
              data-cy="location-kebab"
              aria-label={t("location.actions.menu")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
            >
              <EllipsisVIcon />
            </MenuToggle>
          )}
        >
          <DropdownList>
            <DropdownItem
              key="delete"
              data-cy="location-kebab-delete"
              isDanger
              onClick={() => open("delete")}
            >
              {t("location.actions.delete")}
            </DropdownItem>
          </DropdownList>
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
            { name: t("locations.title"), url: "/locations" },
            {
              name: idnsname,
              url: "/locations/" + encodeURIComponent(idnsname),
              isActive: true,
            },
          ]}
        />
        <TitleLayout
          id="location-title"
          headingLevel="h1"
          preText={t("location.titlePrefix")}
          text={idnsname}
        />
      </PageSection>
      {query.isLoading ? (
        <Bullseye className="pf-v6-u-mt-xl">
          <Spinner aria-label={t("common:labels.loading")} />
        </Bullseye>
      ) : (
        <TabLayout id="location-details" toolbarItems={toolbarItems}>
          {query.isError && (
            <LoadError
              title={t("location.loadError")}
              error={query.error}
              onRetry={() => query.refetch()}
              dataCy="location-error"
            />
          )}
          {messages.map((message) => (
            <Alert
              key={message.name + message.message}
              variant={message.type === "warning" ? "warning" : "info"}
              isInline
              title={message.message}
              data-cy={"location-message-" + message.name}
              className="pf-v6-u-mb-md"
            />
          ))}
          <Title headingLevel="h2" className="pf-v6-u-mt-md pf-v6-u-mb-md">
            {t("location.sections.general")}
          </Title>
          <Form
            id="location-settings-form"
            isHorizontal
            onSubmit={onSave}
            className="pf-v6-u-mr-md"
            style={{ maxWidth: "48rem" }}
          >
            <FormGroup
              label={t("locations.fields.name")}
              fieldId="location-name"
            >
              <TextInput
                id="location-name"
                data-cy="location-textbox-name"
                value={location?.idnsname ?? idnsname}
                readOnlyVariant="plain"
              />
            </FormGroup>
            <FormGroup
              label={t("locations.fields.description")}
              fieldId="location-description"
            >
              <TextArea
                id="location-description"
                data-cy="location-textbox-description"
                value={description}
                onChange={(_e, value) => setDescription(value)}
                isDisabled={isSaving}
                autoResize
              />
            </FormGroup>
          </Form>
          <DescriptionList
            isHorizontal
            horizontalTermWidthModifier={{ default: "24ch" }}
            className="pf-v6-u-mt-md"
          >
            <DescriptionListGroup>
              <DescriptionListTerm>
                {t("location.fields.advertisedBy")}
              </DescriptionListTerm>
              <DescriptionListDescription data-cy="location-dns-servers">
                {location && location.dns_server.length > 0
                  ? location.dns_server.join(", ")
                  : t("roles.none")}
              </DescriptionListDescription>
            </DescriptionListGroup>
          </DescriptionList>

          <Title headingLevel="h2" className="pf-v6-u-mt-xl pf-v6-u-mb-sm">
            {t("location.sections.servers")}
          </Title>
          <Toolbar>
            <ToolbarContent className="pf-v6-u-p-0">
              <ToolbarItem>
                <Button
                  variant="secondary"
                  data-cy="location-servers-button-remove"
                  onClick={() => open("removeServers")}
                  isDisabled={selectedServers.length === 0 || query.isFetching}
                >
                  {t("common:actions.remove")}
                </Button>
              </ToolbarItem>
              <ToolbarItem>
                <Button
                  variant="secondary"
                  data-cy="location-servers-button-add"
                  onClick={() => open("addServer")}
                  isDisabled={query.isFetching}
                >
                  {t("common:actions.add")}
                </Button>
              </ToolbarItem>
            </ToolbarContent>
          </Toolbar>
          <TopologyTable<LocationServer>
            ariaLabel={t("location.sections.servers")}
            dataCy="location-servers-table"
            rows={servers}
            rowKey={(server) => server.cn}
            isLoading={query.isFetching}
            emptyText={t("location.noServers")}
            selection={{
              selected: selectedServers,
              onChange: setSelectedServers,
            }}
            columns={[
              {
                key: "cn",
                title: t("servers.columns.cn"),
                render: (server) => (
                  <Link
                    to={"/servers/" + encodeURIComponent(server.cn)}
                    data-cy={"location-servers-link-" + server.cn}
                  >
                    {server.cn}
                  </Link>
                ),
              },
              { key: "ipaserviceweight", title: t("server.fields.weight") },
              {
                key: "service_relative_weight",
                title: t("location.fields.relativeWeight"),
              },
            ]}
          />
        </TabLayout>
      )}
      {openModal === "delete" && (
        <ConfirmListModal
          dataCy="delete-location-modal"
          title={t("locations.deleteTitle")}
          question={t("locations.deleteQuestion", { count: 1 })}
          items={[idnsname]}
          confirmLabel={t("common:actions.delete")}
          isLoading={isDeleting}
          errors={modalErrors}
          errorTitle={t("locations.deleteFailed")}
          onConfirm={onDelete}
          onClose={() => setOpenModal(undefined)}
        />
      )}
      {openModal === "removeServers" && (
        <ConfirmListModal
          dataCy="remove-location-servers-modal"
          title={t("location.removeServersTitle", { name: idnsname })}
          question={t("location.removeServersQuestion", {
            count: selectedServers.length,
          })}
          items={selectedServers}
          confirmLabel={t("common:actions.remove")}
          isLoading={isRemoving}
          errors={modalErrors}
          errorTitle={t("location.removeServersFailed")}
          onConfirm={onRemoveServers}
          onClose={() => setOpenModal(undefined)}
        />
      )}
      {openModal === "addServer" && (
        <AddLocationServerModal
          location={idnsname}
          onClose={() => setOpenModal(undefined)}
        />
      )}
    </>
  );
};

export default LocationDetails;
