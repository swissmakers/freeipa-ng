import React from "react";
// PatternFly
import { Form } from "@patternfly/react-core";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
// Components
import SettingsTextField from "src/components/IdOverridesRadiusIdRanges/SettingsTextField";
import ConfirmDialog from "src/components/IdOverridesRadiusIdRanges/ConfirmDialog";
import ChangeSecretModal from "src/components/IdOverridesRadiusIdRanges/ChangeSecretModal";
import { settingsToolbarItems } from "src/components/IdOverridesRadiusIdRanges/SettingsToolbar";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useRadiusServerDeleteMutation,
  useRadiusServerModMutation,
  useRadiusServerShowQuery,
} from "src/services/rpcRadiusServers";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  RADIUS_SERVER_FIELDS,
  RADIUS_SERVER_NUMBER_FIELDS,
} from "src/utils/radiusServersUtils";
import {
  isAttrWritable,
  isValidUnsignedInt,
  useEntryForm,
} from "src/utils/entryFormUtils";

interface RadiusServerSettingsProps {
  cn: string;
  onDeleted: () => void;
}

const DATA_CY = "radius-server-tab-settings";
const FORM_ID = "radius-server-settings-form";

/**
 * Settings of a RADIUS proxy server (legacy radiusproxy.js details facet):
 * name, description, server, user attribute, timeout and retries saved with
 * `radiusproxy_mod`, the "Change secret" action (`ipatokenradiussecret`)
 * and Delete.
 */
const RadiusServerSettings = (props: RadiusServerSettingsProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const dispatch = useAppDispatch();
  useUpdateRoute({ pathname: "radius-servers", noBreadcrumb: true });

  const query = useRadiusServerShowQuery(props.cn);
  const details = query.data;
  const [modServer, { isLoading: isSaving }] = useRadiusServerModMutation();
  const [delServer, { isLoading: isDeleting }] =
    useRadiusServerDeleteMutation();

  const form = useEntryForm(details?.values);
  const [dialog, setDialog] = React.useState<"secret" | "delete">();

  if (!details) return null;

  const writable = (attr: string) => isAttrWritable(details.rights, attr);
  const isServerMissing = form.text("ipatokenradiusserver").trim() === "";
  const isValid =
    !isServerMissing &&
    RADIUS_SERVER_NUMBER_FIELDS.every((attr) =>
      isValidUnsignedInt(form.text(attr))
    );

  const labels: Record<string, string> = {
    description: t("radius.fields.description"),
    ipatokenradiusserver: t("radius.fields.server"),
    ipatokenusermapattribute: t("radius.fields.userAttribute"),
    ipatokenradiustimeout: t("radius.fields.timeout"),
    ipatokenradiusretries: t("radius.fields.retries"),
  };
  const helperTexts: Record<string, string> = {
    ipatokenradiusserver: t("radius.help.server"),
    ipatokenusermapattribute: t("radius.help.userAttribute"),
    ipatokenradiustimeout: t("radius.help.timeout"),
    ipatokenradiusretries: t("radius.help.retries"),
  };

  const errorOf = (attr: string) => {
    if (attr === "ipatokenradiusserver" && isServerMissing) {
      return t("shared.required");
    }
    if (
      RADIUS_SERVER_NUMBER_FIELDS.includes(attr) &&
      !isValidUnsignedInt(form.text(attr))
    ) {
      return t("shared.invalidNumber");
    }
    return undefined;
  };

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!form.isModified || !isValid) return;
    modServer({
      cn: props.cn,
      changes: form.changes as Record<string, string>,
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "radius-server-save-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "radius-server-save-success",
          title: t("radius.saved", { name: props.cn }),
          variant: "success",
        })
      );
    });
  };

  const onChangeSecret = (secret: string) =>
    modServer({
      cn: props.cn,
      changes: { ipatokenradiussecret: secret },
    }).then((response) => {
      if ("error" in response) return describeError(response.error);
      dispatch(
        addAlert({
          name: "radius-server-secret-success",
          title: t("radius.secretChanged", { name: props.cn }),
          variant: "success",
        })
      );
      return undefined;
    });

  const onDelete = () => {
    delServer(props.cn).then((response) => {
      setDialog(undefined);
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "radius-server-delete-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "radius-server-delete-success",
          title: t("radius.deleted", { name: props.cn }),
          variant: "success",
        })
      );
      props.onDeleted();
    });
  };

  const toolbarItems = settingsToolbarItems({
    t,
    dataCy: DATA_CY,
    formId: FORM_ID,
    onRefresh: () => {
      form.revert();
      query.refetch();
    },
    onRevert: form.revert,
    isModified: form.isModified,
    isValid,
    isSaving,
    isFetching: query.isFetching,
    kebabActions: [
      {
        key: "change-secret",
        label: t("radius.changeSecret"),
        isDisabled: !writable("ipatokenradiussecret"),
        onClick: () => setDialog("secret"),
      },
      {
        key: "delete",
        label: t("common:actions.delete"),
        onClick: () => setDialog("delete"),
      },
    ],
  });

  return (
    <TabLayout id="settings-page" toolbarItems={toolbarItems} dataCy={DATA_CY}>
      <Form
        id={FORM_ID}
        className="pf-v6-u-mt-sm pf-v6-u-mr-md pf-v6-u-mb-lg"
        isHorizontal
        onSubmit={onSave}
      >
        <SettingsTextField
          id="radius-server-cn"
          label={t("radius.fields.name")}
          value={details.cn}
          readOnly
          dataCy={DATA_CY + "-textbox-cn"}
        />
        {RADIUS_SERVER_FIELDS.map((attr) => (
          <SettingsTextField
            key={attr}
            id={"radius-server-" + attr}
            label={labels[attr]}
            value={form.text(attr)}
            onChange={(value) => form.setValue(attr, value)}
            readOnly={!writable(attr)}
            multiline={attr === "description"}
            isRequired={attr === "ipatokenradiusserver"}
            inputMode={
              RADIUS_SERVER_NUMBER_FIELDS.includes(attr) ? "numeric" : undefined
            }
            error={errorOf(attr)}
            helperText={helperTexts[attr]}
            dataCy={
              DATA_CY +
              (attr === "description" ? "-textarea-" : "-textbox-") +
              attr
            }
          />
        ))}
      </Form>
      <ChangeSecretModal
        isOpen={dialog === "secret"}
        title={t("radius.changeSecretTitle", { name: props.cn })}
        onSubmit={onChangeSecret}
        onClose={() => setDialog(undefined)}
        dataCy="radius-server-secret-modal"
      />
      <ConfirmDialog
        isOpen={dialog === "delete"}
        title={t("radius.deleteTitle")}
        message={t("radius.deleteQuestion", { name: props.cn })}
        confirmLabel={t("common:actions.delete")}
        onConfirm={onDelete}
        onClose={() => setDialog(undefined)}
        isBusy={isDeleting}
        dataCy="radius-server-delete-modal"
      />
    </TabLayout>
  );
};

export default RadiusServerSettings;
