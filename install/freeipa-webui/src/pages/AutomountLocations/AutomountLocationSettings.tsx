import React from "react";
// PatternFly
import {
  Button,
  Form,
  FormGroup,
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
import { useDeleteAutomountLocationsMutation } from "src/services/rpcAutomountLocations";
import { describeError, getBatchRpcErrors } from "src/services/rpcErrors";
// Utils
import { AutomountLocationDetails } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAutomountLocationSettings {
  location: AutomountLocationDetails;
  isFetching: boolean;
  onRefresh: () => void;
}

/** Legacy details facet of `automountlocation` (identity: `cn`). */
const AutomountLocationSettings = (props: PropsToAutomountLocationSettings) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [deleteLocations, deleteState] = useDeleteAutomountLocationsMutation();
  const [showDelete, setShowDelete] = React.useState(false);

  const cn = props.location.cn;

  const onDelete = () => {
    deleteLocations([cn]).then((response) => {
      const errors =
        "error" in response
          ? [describeError(response.error)]
          : getBatchRpcErrors(response.data).map((e) => e.message);
      if (errors.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-location-error",
            title: errors.join("; "),
            variant: "danger",
          })
        );
        setShowDelete(false);
        return;
      }
      dispatch(
        addAlert({
          name: "remove-automount-location-success",
          title: t("automount.location.deleted", { name: cn }),
          variant: "success",
        })
      );
      navigate("/automount-locations");
    });
  };

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="automount-location-tab-settings-button-refresh"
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
        <ActionsMenu
          dataCy="automount-location-tab-settings-kebab"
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
    <TabLayout id="automount-location-settings" toolbarItems={toolbarItems}>
      <Title headingLevel="h2" className="pf-v6-u-mt-md">
        {t("automount.location.settings.heading")}
      </Title>
      <Form
        isHorizontal
        className="pf-v6-u-mt-md pf-v6-u-mb-lg pf-v6-u-mr-md"
        onSubmit={(e) => e.preventDefault()}
      >
        <FormGroup
          label={t("automount.locations.columns.cn")}
          fieldId="automount-location-cn"
        >
          <TextInput
            id="automount-location-cn"
            data-cy="automount-location-tab-settings-textbox-cn"
            name="cn"
            value={cn}
            readOnlyVariant="plain"
          />
        </FormGroup>
      </Form>
      <ConfirmModal
        dataCy="automount-location-delete-modal"
        title={t("automount.locations.delete.title")}
        message={t("automount.locations.delete.message")}
        items={[cn]}
        confirmLabel={t("common:actions.delete")}
        isOpen={showDelete}
        isSpinning={deleteState.isLoading}
        onConfirm={onDelete}
        onClose={() => setShowDelete(false)}
      />
    </TabLayout>
  );
};

export default AutomountLocationSettings;
