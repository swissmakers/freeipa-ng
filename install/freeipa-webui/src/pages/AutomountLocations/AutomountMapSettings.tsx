import React from "react";
// PatternFly
import {
  Button,
  Form,
  FormGroup,
  TextArea,
  TextInput,
  Title,
} from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Components
import TabLayout from "src/components/layouts/TabLayout";
import ActionsMenu from "src/components/AutomountSelinux/ActionsMenu";
import ConfirmModal from "src/components/AutomountSelinux/ConfirmModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useAutomountMapDeleteMutation,
  useAutomountMapModMutation,
} from "src/services/rpcAutomount";
import { describeError, getBatchRpcErrors } from "src/services/rpcErrors";
// Utils
import { AutomountMap, canWrite, locationUrl } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAutomountMapSettings {
  location: string;
  map: AutomountMap;
  isFetching: boolean;
  onRefresh: () => void;
}

/** Legacy details facet of `automountmap` (map name, description). */
const AutomountMapSettings = (props: PropsToAutomountMapSettings) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [modMap, modState] = useAutomountMapModMutation();
  const [deleteMaps, deleteState] = useAutomountMapDeleteMutation();

  const name = props.map.automountmapname;
  // Edited description; null shows the server's value
  const [draft, setDraft] = React.useState<string | null>(null);
  const description = draft ?? props.map.description;
  const [showDelete, setShowDelete] = React.useState(false);

  const isModified = description !== props.map.description;
  const isWritable = canWrite(props.map.rights, "description");

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified) return;
    modMap({ location: props.location, map: name, description }).then(
      (response) => {
        if ("error" in response) {
          dispatch(
            addAlert({
              name: "save-automount-map-error",
              title: describeError(response.error),
              variant: "danger",
            })
          );
          return;
        }
        setDraft(null);
        dispatch(
          addAlert({
            name: "save-automount-map-success",
            title: t("automount.map.saved", { name }),
            variant: "success",
          })
        );
      }
    );
  };

  const onDelete = () => {
    deleteMaps({ location: props.location, maps: [name] }).then((response) => {
      const errors =
        "error" in response
          ? [describeError(response.error)]
          : getBatchRpcErrors(response.data).map((e) => e.message);
      if (errors.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-map-error",
            title: errors.join("; "),
            variant: "danger",
          })
        );
        setShowDelete(false);
        return;
      }
      dispatch(
        addAlert({
          name: "remove-automount-map-success",
          title: t("automount.map.deleted", { name }),
          variant: "success",
        })
      );
      navigate(locationUrl(props.location));
    });
  };

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="automount-map-tab-settings-button-refresh"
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
          data-cy="automount-map-tab-settings-button-revert"
          onClick={() => setDraft(null)}
          isDisabled={!isModified || modState.isLoading}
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
          data-cy="automount-map-tab-settings-button-save"
          type="submit"
          form="automount-map-settings-form"
          isDisabled={!isModified || modState.isLoading || props.isFetching}
          isLoading={modState.isLoading}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <ActionsMenu
          dataCy="automount-map-tab-settings-kebab"
          items={[
            {
              key: "delete",
              label: t("common:actions.delete"),
              onClick: () => setShowDelete(true),
              isDanger: true,
            },
          ]}
        />
      ),
    },
  ];

  return (
    <TabLayout id="automount-map-settings" toolbarItems={toolbarItems}>
      <Title headingLevel="h2" className="pf-v6-u-mt-md">
        {t("automount.map.settings.heading")}
      </Title>
      <Form
        id="automount-map-settings-form"
        isHorizontal
        className="pf-v6-u-mt-md pf-v6-u-mb-lg pf-v6-u-mr-md"
        onSubmit={onSave}
      >
        <FormGroup
          label={t("automount.maps.columns.automountmapname")}
          fieldId="automount-map-automountmapname"
        >
          <TextInput
            id="automount-map-automountmapname"
            data-cy="automount-map-tab-settings-textbox-automountmapname"
            name="automountmapname"
            value={name}
            readOnlyVariant="plain"
          />
        </FormGroup>
        <FormGroup
          label={t("common:labels.description")}
          fieldId="automount-map-description"
        >
          <TextArea
            id="automount-map-description"
            data-cy="automount-map-tab-settings-textarea-description"
            name="description"
            value={description}
            onChange={(_event, value) => setDraft(value)}
            readOnlyVariant={isWritable ? undefined : "plain"}
            resizeOrientation="vertical"
          />
        </FormGroup>
      </Form>
      <ConfirmModal
        dataCy="automount-map-delete-modal"
        title={t("automount.maps.delete.title")}
        message={t("automount.maps.delete.message")}
        items={[name]}
        confirmLabel={t("common:actions.delete")}
        isOpen={showDelete}
        isSpinning={deleteState.isLoading}
        onConfirm={onDelete}
        onClose={() => setShowDelete(false)}
      />
    </TabLayout>
  );
};

export default AutomountMapSettings;
