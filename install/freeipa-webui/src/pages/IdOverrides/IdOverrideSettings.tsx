import React from "react";
// PatternFly
import { Form, FormGroup } from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
// Components
import SettingsTextField from "src/components/IdOverridesRadiusIdRanges/SettingsTextField";
import SshPublicKeysField from "src/components/IdOverridesRadiusIdRanges/SshPublicKeysField";
import OverrideCertificates from "src/components/IdOverridesRadiusIdRanges/OverrideCertificates";
import ConfirmDialog from "src/components/IdOverridesRadiusIdRanges/ConfirmDialog";
import { settingsToolbarItems } from "src/components/IdOverridesRadiusIdRanges/SettingsToolbar";
import { alertServerMessages } from "src/components/IdOverridesRadiusIdRanges/serverMessages";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useIdOverrideGroupDeleteMutation,
  useIdOverrideGroupModMutation,
  useIdOverrideGroupShowQuery,
  useIdOverrideUserDeleteMutation,
  useIdOverrideUserModMutation,
  useIdOverrideUserShowQuery,
} from "src/services/rpcIdOverrides";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  ID_OVERRIDE_GROUP_FIELDS,
  ID_OVERRIDE_NUMBER_FIELDS,
  ID_OVERRIDE_USER_FIELDS,
  isDefaultTrustView,
} from "src/utils/idOverrideUtils";
import {
  isAttrWritable,
  isValidUnsignedInt,
  useEntryForm,
} from "src/utils/entryFormUtils";

export type IdOverrideKind = "user" | "group";

interface IdOverrideSettingsProps {
  kind: IdOverrideKind;
  idView: string;
  /** Overridden user/group (name, or raw anchor). */
  anchor: string;
  /**
   * AD self-service profile (legacy `aduser_idoverrideuser_pre_op`): no
   * delete action and no link to an IPA user.
   */
  selfService?: boolean;
  /** Called after the override has been deleted. */
  onDeleted?: () => void;
}

/**
 * Settings of a user or group ID override (legacy idviews.js details facets
 * of idoverrideuser and idoverridegroup): editable attributes saved with
 * `idoverride{user,group}_mod`, SSH public keys (saved with the form) and
 * certificates (added/removed immediately) of user overrides, and Delete.
 *
 * Can be embedded elsewhere (AD self-service profile) with `selfService`.
 */
const IdOverrideSettings = (props: IdOverrideSettingsProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const dispatch = useAppDispatch();
  const isUser = props.kind === "user";
  const object = isUser ? "idoverrideuser" : "idoverridegroup";
  const dataCy = object + "-tab-settings";
  const formId = object + "-settings-form";

  useUpdateRoute({
    pathname: props.selfService ? "profile" : "id-views",
    noBreadcrumb: true,
  });

  const key = { idView: props.idView, anchor: props.anchor };
  const userQuery = useIdOverrideUserShowQuery(key, { skip: !isUser });
  const groupQuery = useIdOverrideGroupShowQuery(key, { skip: isUser });
  const query = isUser ? userQuery : groupQuery;
  const details = query.data;

  const [modUser, userModState] = useIdOverrideUserModMutation();
  const [modGroup, groupModState] = useIdOverrideGroupModMutation();
  const [delUser, userDelState] = useIdOverrideUserDeleteMutation();
  const [delGroup, groupDelState] = useIdOverrideGroupDeleteMutation();
  const isSaving = isUser ? userModState.isLoading : groupModState.isLoading;
  const isDeleting = isUser ? userDelState.isLoading : groupDelState.isLoading;

  const form = useEntryForm(details?.values);
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);

  if (!details) return null;

  const writable = (attr: string) => isAttrWritable(details.rights, attr);
  const numberError = (attr: string) =>
    isValidUnsignedInt(form.text(attr)) ? undefined : t("shared.invalidNumber");
  const isValid = ID_OVERRIDE_NUMBER_FIELDS.every(
    (attr) => !(attr in form.values) || isValidUnsignedInt(form.text(attr))
  );
  const name = details.anchor || props.anchor;

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!form.isModified || !isValid) return;
    const mod = isUser ? modUser : modGroup;
    mod({ ...key, changes: form.changes }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: object + "-save-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: object + "-save-success",
          title: isUser
            ? t("overrideUser.saved", { name })
            : t("overrideGroup.saved", { name }),
          variant: "success",
        })
      );
      alertServerMessages(dispatch, response.data.result.messages, object);
    });
  };

  const onRefresh = () => {
    form.revert();
    query.refetch();
  };

  const onDelete = () => {
    const del = isUser ? delUser : delGroup;
    del(key).then((response) => {
      setIsDeleteOpen(false);
      if ("error" in response) {
        dispatch(
          addAlert({
            name: object + "-delete-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: object + "-delete-success",
          title: isUser
            ? t("overrideUser.deleted", { name })
            : t("overrideGroup.deleted", { name }),
          variant: "success",
        })
      );
      props.onDeleted?.();
    });
  };

  const toolbarItems = settingsToolbarItems({
    t,
    dataCy,
    formId,
    onRefresh,
    onRevert: form.revert,
    isModified: form.isModified,
    isValid,
    isSaving,
    isFetching: query.isFetching,
    kebabActions: props.selfService
      ? []
      : [
          {
            key: "delete",
            label: t("common:actions.delete"),
            onClick: () => setIsDeleteOpen(true),
          },
        ],
  });

  // Overridden IPA user/group (no page for objects of trusted domains)
  const anchorLink =
    props.selfService || isDefaultTrustView(props.idView)
      ? undefined
      : (isUser ? "/active-users/" : "/user-groups/") +
        encodeURIComponent(name);

  const label = (attr: string) => {
    switch (attr) {
      case "description":
        return t("overrideFields.description");
      case "uid":
        return t("overrideFields.uid");
      case "gecos":
        return t("overrideFields.gecos");
      case "uidnumber":
        return t("overrideFields.uidnumber");
      case "gidnumber":
        return t("overrideFields.gidnumber");
      case "loginshell":
        return t("overrideFields.loginshell");
      case "homedirectory":
        return t("overrideFields.homedirectory");
      default:
        return t("overrideFields.cn");
    }
  };

  const fields: readonly string[] = isUser
    ? ID_OVERRIDE_USER_FIELDS
    : ID_OVERRIDE_GROUP_FIELDS;

  return (
    <TabLayout id="settings-page" toolbarItems={toolbarItems} dataCy={dataCy}>
      <Form
        id={formId}
        className="pf-v6-u-mt-sm pf-v6-u-mr-md"
        isHorizontal
        onSubmit={onSave}
      >
        <FormGroup
          label={
            isUser
              ? t("overrideUser.anchorLabel")
              : t("overrideGroup.anchorLabel")
          }
          fieldId={object + "-anchor"}
          role="group"
        >
          <div
            id={object + "-anchor"}
            className="pf-v6-u-pt-sm"
            data-cy={dataCy + "-anchor"}
          >
            {anchorLink ? <Link to={anchorLink}>{name}</Link> : name}
          </div>
        </FormGroup>
        {fields.map((attr) => (
          <SettingsTextField
            key={attr}
            id={object + "-" + attr}
            label={label(attr)}
            value={form.text(attr)}
            onChange={(value) => form.setValue(attr, value)}
            readOnly={!writable(attr)}
            multiline={attr === "description"}
            inputMode={
              ID_OVERRIDE_NUMBER_FIELDS.includes(attr) ? "numeric" : undefined
            }
            error={
              ID_OVERRIDE_NUMBER_FIELDS.includes(attr)
                ? numberError(attr)
                : undefined
            }
            dataCy={
              dataCy +
              (attr === "description" ? "-textarea-" : "-textbox-") +
              attr
            }
          />
        ))}
        {isUser && (
          <SshPublicKeysField
            id={object + "-ipasshpubkey"}
            keys={form.list("ipasshpubkey")}
            savedKeys={(details.values.ipasshpubkey as string[]) ?? []}
            fingerprints={details.sshKeyFingerprints}
            onChange={(keys) => form.setValue("ipasshpubkey", keys)}
            readOnly={!writable("ipasshpubkey")}
            dataCy={dataCy + "-sshkeys"}
          />
        )}
      </Form>
      {isUser && (
        // Own form: the certificate dialogs submit their own forms
        <Form
          className="pf-v6-u-mt-md pf-v6-u-mr-md pf-v6-u-mb-lg"
          isHorizontal
          onSubmit={(event) => event.preventDefault()}
        >
          <OverrideCertificates
            id={object + "-usercertificate"}
            idView={props.idView}
            anchor={props.anchor}
            certificates={details.certificates}
            readOnly={!writable("usercertificate")}
            dataCy={dataCy + "-certificates"}
          />
        </Form>
      )}
      <ConfirmDialog
        isOpen={isDeleteOpen}
        title={
          isUser
            ? t("overrideUser.deleteTitle")
            : t("overrideGroup.deleteTitle")
        }
        message={
          isUser
            ? t("overrideUser.deleteQuestion", { name, view: props.idView })
            : t("overrideGroup.deleteQuestion", { name, view: props.idView })
        }
        confirmLabel={t("common:actions.delete")}
        onConfirm={onDelete}
        onClose={() => setIsDeleteOpen(false)}
        isBusy={isDeleting}
        dataCy={object + "-delete-modal"}
      />
    </TabLayout>
  );
};

export default IdOverrideSettings;
