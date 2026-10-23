import React from "react";
// PatternFly
import { Alert, Button, Form, FormGroup } from "@patternfly/react-core";
import { DownloadIcon } from "@patternfly/react-icons";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import {
  ErrorAlert,
  LoadingState,
  RequestError,
} from "src/components/CasProfiles/PageStates";
import ProfileConfigEditor from "src/components/CasProfiles/ProfileConfigEditor";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useCertprofileConfigQuery,
  useCertprofileModMutation,
} from "src/services/rpcCasProfiles";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";
// Utils
import {
  CertProfile,
  downloadTextFile,
  safeFileName,
} from "src/utils/casProfilesUtils";

const DATA_CY = "certificate-profiles-tab-configuration";

/**
 * Raw configuration of a certificate profile: shown and edited as text
 * (or replaced by an uploaded file), saved with `certprofile_mod --file`
 * and downloadable. The UI does not interpret the format; the server's
 * validation messages are shown at the editor.
 */
const CertificateProfileConfiguration = (props: { profile: CertProfile }) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const cn = props.profile.cn;

  const configQuery = useCertprofileConfigQuery(cn);
  const original = configQuery.currentData;
  const [modProfile] = useCertprofileModMutation();

  // edits of the loaded configuration; dropped when another one is loaded
  const [edit, setEdit] = React.useState<{ base: string; text: string }>();
  const text =
    edit !== undefined && edit.base === original ? edit.text : (original ?? "");
  // re-mounting the editor makes it forget the name of an uploaded file
  const [editorKey, setEditorKey] = React.useState(0);
  const resetEditor = () => {
    setEdit(undefined);
    setEditorKey((key) => key + 1);
  };
  const [isSaving, setIsSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState<RequestError>(undefined);
  // the editor shows the server's message until the text is changed
  const [isRejectedText, setIsRejectedText] = React.useState(false);

  const isModified = original !== undefined && text !== original;
  const isBusy = isSaving || configQuery.isFetching;

  const onSave = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || isBusy) return;
    setIsSaving(true);
    setSaveError(undefined);
    setIsRejectedText(false);
    const result = await modProfile({ cn, file: text });
    setIsSaving(false);
    if ("error" in result) {
      setSaveError(result.error);
      // mark the text only if the server objected to it (not for missing
      // privileges or transport problems)
      const rpcError = getRpcError(result.error);
      setIsRejectedText(
        rpcError !== undefined && rpcError.code !== IPA_ERROR_CODES.ACI_ERROR
      );
      return;
    }
    // the edit is kept until the stored configuration has been reloaded
    // (tag invalidation), then the server's version is shown
    dispatch(
      addAlert({
        name: "save-certificate-profile-configuration-success",
        title: t("profile.config.saved", { name: cn }),
        variant: "success",
      })
    );
  };

  const onRevert = () => {
    resetEditor();
    setSaveError(undefined);
    setIsRejectedText(false);
  };

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-refresh`}
          variant="secondary"
          onClick={() => {
            onRevert();
            configQuery.refetch();
          }}
          isDisabled={isBusy}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 1,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-revert`}
          variant="secondary"
          onClick={onRevert}
          isDisabled={!isModified || isBusy}
        >
          {t("common:actions.revert")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-save`}
          variant="primary"
          type="submit"
          form="certificate-profile-configuration-form"
          isDisabled={!isModified || text.trim() === "" || isBusy}
          isLoading={isSaving}
        >
          {isSaving ? t("actions.saving") : t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-download`}
          variant="secondary"
          icon={<DownloadIcon />}
          isDisabled={original === undefined}
          onClick={() => downloadTextFile(`${safeFileName(cn)}.cfg`, text)}
        >
          {t("common:actions.download")}
        </Button>
      ),
    },
  ];

  let content: React.ReactNode;
  if (configQuery.isError && original === undefined) {
    content = (
      <ErrorAlert
        title={t("profile.config.loadFailed")}
        error={configQuery.error}
        dataCy={`${DATA_CY}-load-error`}
        onRetry={() => configQuery.refetch()}
      />
    );
  } else if (original === undefined) {
    content = <LoadingState />;
  } else {
    content = (
      <Form
        id="certificate-profile-configuration-form"
        onSubmit={onSave}
        className="pf-v6-u-mt-sm pf-v6-u-mb-lg pf-v6-u-mr-xl"
      >
        <Alert
          isInline
          isPlain
          variant="info"
          title={t("profile.config.intro")}
        />
        {saveError !== undefined && (
          <ErrorAlert
            title={t("profile.config.rejected")}
            error={saveError}
            dataCy={`${DATA_CY}-error`}
            onClose={() => setSaveError(undefined)}
          />
        )}
        <FormGroup
          label={t("profile.fields.config")}
          fieldId="profile-config"
          isRequired
        >
          <ProfileConfigEditor
            key={editorKey}
            id="profile-config"
            dataCyPrefix={DATA_CY}
            value={text}
            onChange={(value) => {
              if (original !== undefined) {
                setEdit({ base: original, text: value });
              }
              setIsRejectedText(false);
            }}
            errorText={
              isRejectedText && saveError !== undefined
                ? describeError(saveError)
                : undefined
            }
            helperText={
              isModified
                ? t("profile.config.unsaved")
                : t("profile.editor.help")
            }
            isRequired
            rows={24}
          />
        </FormGroup>
      </Form>
    );
  }

  return (
    <TabLayout
      id="certificate-profile-configuration"
      toolbarItems={toolbarItems}
    >
      {content}
    </TabLayout>
  );
};

export default CertificateProfileConfiguration;
