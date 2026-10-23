import React from "react";
// PatternFly
import {
  Button,
  Form,
  FormGroup,
  PageSection,
  TextInput,
  Title,
} from "@patternfly/react-core";
// React Router
import { useNavigate, useSearchParams } from "react-router";
// Components
import TabLayout from "src/components/layouts/TabLayout";
import DetailsHeader from "src/components/AutomountSelinux/DetailsHeader";
import ActionsMenu from "src/components/AutomountSelinux/ActionsMenu";
import ConfirmModal from "src/components/AutomountSelinux/ConfirmModal";
import {
  ErrorState,
  isNotFoundError,
  LoadingState,
  NotFoundState,
} from "src/components/AutomountSelinux/States";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useAutomountKeyDeleteMutation,
  useAutomountKeyModMutation,
  useAutomountKeyShowQuery,
} from "src/services/rpcAutomount";
import { describeError, getBatchRpcErrors } from "src/services/rpcErrors";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import {
  canWrite,
  keyUrl,
  locationUrl,
  mapUrl,
} from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

type MapParams = { cn: string; mapname: string };

/**
 * Automount key details (legacy `key_details_facet`): the key is read-only,
 * the mount information is changed with `automountkey_mod
 * --newinfo`. Key and current mount information come from the URL
 * (`?key=...&info=...`).
 */
const AutomountKeyDetails = () => {
  const { t } = useTranslation("automount-selinux");
  const { cn, mapname } = useSafeParams<MapParams>(["cn", "mapname"]);
  const [params] = useSearchParams();
  const key = params.get("key") ?? "";
  const info = params.get("info") ?? "";
  const navigate = useNavigate();
  const dispatch = useAppDispatch();

  useUpdateRoute({ pathname: "automount-locations", noBreadcrumb: true });
  useContextualHelpTopic("automount-keys-settings");

  const keyQuery = useAutomountKeyShowQuery(
    { location: cn, map: mapname, key, info },
    { skip: key === "" }
  );
  const [modKey, modState] = useAutomountKeyModMutation();
  const [deleteKeys, deleteState] = useAutomountKeyDeleteMutation();

  const serverInfo = keyQuery.data?.automountinformation ?? info;
  // Edited mount information; null shows the server's value
  const [draft, setNewInfo] = React.useState<string | null>(null);
  const newInfo = draft ?? serverInfo;
  const [showDelete, setShowDelete] = React.useState(false);

  const breadcrumbs = [
    { name: t("automount.locations.title"), url: "/automount-locations" },
    { name: cn, url: locationUrl(cn) },
    { name: mapname, url: mapUrl(cn, mapname) },
    { name: key, url: keyUrl(cn, mapname, key, info), isActive: true },
  ];

  if (key === "" || (keyQuery.isError && isNotFoundError(keyQuery.error))) {
    return (
      <NotFoundState
        name={key}
        backTo={mapUrl(cn, mapname)}
        backLabel={t("automount.key.backToMap", { name: mapname })}
      />
    );
  }
  if (keyQuery.isLoading) {
    return <LoadingState />;
  }

  const isModified = newInfo.trim() !== serverInfo;
  const isWritable = canWrite(
    keyQuery.data?.rights ?? {},
    "automountinformation"
  );

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || newInfo.trim() === "") return;
    const value = newInfo.trim();
    modKey({
      location: cn,
      map: mapname,
      key,
      info: serverInfo,
      newInfo: value,
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "save-automount-key-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "save-automount-key-success",
          title: t("automount.key.saved", { name: key }),
          variant: "success",
        })
      );
      setNewInfo(null);
      // the key is identified by its mount information: follow the change
      navigate(keyUrl(cn, mapname, key, value), { replace: true });
    });
  };

  const onDelete = () => {
    deleteKeys({
      location: cn,
      map: mapname,
      keys: [{ key, info: serverInfo }],
    }).then((response) => {
      const errors =
        "error" in response
          ? [describeError(response.error)]
          : getBatchRpcErrors(response.data).map((e) => e.message);
      if (errors.length > 0) {
        dispatch(
          addAlert({
            name: "remove-automount-key-error",
            title: errors.join("; "),
            variant: "danger",
          })
        );
        setShowDelete(false);
        return;
      }
      dispatch(
        addAlert({
          name: "remove-automount-key-success",
          title: t("automount.key.deleted", { name: key }),
          variant: "success",
        })
      );
      navigate(mapUrl(cn, mapname));
    });
  };

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="automount-key-settings-button-refresh"
          onClick={keyQuery.refetch}
          isDisabled={keyQuery.isFetching}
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
          data-cy="automount-key-settings-button-revert"
          onClick={() => setNewInfo(null)}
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
          data-cy="automount-key-settings-button-save"
          type="submit"
          form="automount-key-settings-form"
          isDisabled={
            !isModified ||
            newInfo.trim() === "" ||
            modState.isLoading ||
            keyQuery.isFetching
          }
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
          dataCy="automount-key-settings-kebab"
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
    <>
      <DetailsHeader
        breadcrumbs={breadcrumbs}
        titleId="automount-key-title"
        titlePrefix={t("automount.key.titlePrefix")}
        title={key}
      />
      {keyQuery.isError && (
        <PageSection hasBodyWrapper={false}>
          <ErrorState
            title={t("automount.key.loadError", { name: key })}
            error={keyQuery.error}
            dataCy="automount-key-error"
            onRetry={keyQuery.refetch}
          />
        </PageSection>
      )}
      <PageSection hasBodyWrapper={false} isFilled className="pf-v6-u-p-0">
        <TabLayout id="automount-key-settings" toolbarItems={toolbarItems}>
          <Title headingLevel="h2" className="pf-v6-u-mt-md">
            {t("automount.key.heading")}
          </Title>
          <Form
            id="automount-key-settings-form"
            isHorizontal
            className="pf-v6-u-mt-md pf-v6-u-mb-lg pf-v6-u-mr-md"
            onSubmit={onSave}
          >
            <FormGroup
              label={t("automount.keys.columns.automountkey")}
              fieldId="automount-key-automountkey"
            >
              <TextInput
                id="automount-key-automountkey"
                data-cy="automount-key-settings-textbox-automountkey"
                name="automountkey"
                value={key}
                readOnlyVariant="plain"
              />
            </FormGroup>
            <FormGroup
              label={t("automount.keys.columns.automountinformation")}
              fieldId="automount-key-automountinformation"
              isRequired={isWritable}
            >
              <TextInput
                id="automount-key-automountinformation"
                data-cy="automount-key-settings-textbox-automountinformation"
                name="automountinformation"
                value={newInfo}
                onChange={(_event, value) => setNewInfo(value)}
                isRequired={isWritable}
                validated={newInfo.trim() === "" ? "error" : "default"}
                readOnlyVariant={isWritable ? undefined : "plain"}
              />
            </FormGroup>
          </Form>
        </TabLayout>
      </PageSection>
      <ConfirmModal
        dataCy="automount-key-delete-modal"
        title={t("automount.keys.delete.title")}
        message={t("automount.keys.delete.message")}
        items={[`${key} ${serverInfo}`]}
        confirmLabel={t("common:actions.delete")}
        isOpen={showDelete}
        isSpinning={deleteState.isLoading}
        onConfirm={onDelete}
        onClose={() => setShowDelete(false)}
      />
    </>
  );
};

export default AutomountKeyDetails;
