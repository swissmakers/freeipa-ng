import React from "react";
// PatternFly
import {
  Button,
  Checkbox,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  MenuToggle,
  MenuToggleElement,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// Router
import { useNavigate } from "react-router";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// Components
import {
  ErrorAlert,
  RequestError,
} from "src/components/CasProfiles/PageStates";
import useDraft from "src/components/CasProfiles/useDraft";
import { DeleteCertProfilesModal } from "src/components/CasProfiles/modals/CertProfileModals";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCertprofileModMutation } from "src/services/rpcCasProfiles";
// Utils
import { canWrite, CertProfile } from "src/utils/casProfilesUtils";

const DATA_CY = "certificate-profiles-tab-settings";
const EDITABLE = ["description", "ipacertprofilestoreissued"] as const;

interface Props {
  profile: CertProfile;
  isFetching: boolean;
  onRefresh: () => void;
}

/** Settings of a certificate profile: description and store flag. */
const CertificateProfileSettings = (props: Props) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [modProfile] = useCertprofileModMutation();

  const { draft, setField, modifiedFields, isModified, reset } = useDraft(
    props.profile,
    EDITABLE
  );
  const [isSaving, setIsSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState<RequestError>(undefined);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [showDelete, setShowDelete] = React.useState(false);

  const rights = props.profile.attributelevelrights;
  const descriptionValid = (draft?.description ?? "").trim() !== "";

  const onSave = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || !draft || !descriptionValid) return;
    setIsSaving(true);
    setSaveError(undefined);
    const changes: Partial<CertProfile> = {};
    modifiedFields.forEach((field) => {
      (changes as Record<string, unknown>)[field] = draft[field];
    });
    const result = await modProfile({
      cn: props.profile.cn,
      description: changes.description,
      ipacertprofilestoreissued: changes.ipacertprofilestoreissued,
    });
    setIsSaving(false);
    if ("error" in result) {
      setSaveError(result.error);
      return;
    }
    dispatch(
      addAlert({
        name: "save-certificate-profile-success",
        title: t("profile.settings.saved", { name: props.profile.cn }),
        variant: "success",
      })
    );
  };

  const onRevert = () => {
    reset();
    setSaveError(undefined);
    dispatch(
      addAlert({
        name: "revert-certificate-profile-success",
        title: t("states.reverted"),
        variant: "success",
      })
    );
  };

  const isBusy = isSaving || props.isFetching;

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-refresh`}
          variant="secondary"
          onClick={() => {
            reset();
            setSaveError(undefined);
            props.onRefresh();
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
          form="certificate-profile-settings-form"
          isDisabled={!isModified || !descriptionValid || isBusy}
          isLoading={isSaving}
        >
          {isSaving ? t("actions.saving") : t("common:actions.save")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <Dropdown
          data-cy={`${DATA_CY}-kebab-menu`}
          isOpen={isKebabOpen}
          onSelect={() => setIsKebabOpen(false)}
          onOpenChange={(isOpen) => setIsKebabOpen(isOpen)}
          popperProps={{ preventOverflow: true, direction: "up" }}
          toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
            <MenuToggle
              ref={toggleRef}
              data-cy={`${DATA_CY}-kebab`}
              variant="plain"
              aria-label={t("common:labels.actions")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>
            <DropdownItem
              key="configuration"
              data-cy={`${DATA_CY}-kebab-configuration`}
              onClick={() =>
                navigate(
                  `/certificate-profiles/${encodeURIComponent(
                    props.profile.cn
                  )}/configuration`
                )
              }
            >
              {t("profile.settings.editConfiguration")}
            </DropdownItem>
            <DropdownItem
              key="delete"
              data-cy={`${DATA_CY}-kebab-delete`}
              onClick={() => setShowDelete(true)}
            >
              {t("common:actions.delete")}
            </DropdownItem>
          </DropdownList>
        </Dropdown>
      ),
    },
  ];

  return (
    <TabLayout id="certificate-profile-settings" toolbarItems={toolbarItems}>
      {saveError !== undefined && (
        <ErrorAlert
          title={t("profile.settings.saveFailed")}
          error={saveError}
          dataCy={`${DATA_CY}-error`}
          onClose={() => setSaveError(undefined)}
          className="pf-v6-u-mb-md pf-v6-u-mr-xl"
        />
      )}
      <Form
        id="certificate-profile-settings-form"
        className="pf-v6-u-mt-sm pf-v6-u-mb-lg pf-v6-u-mr-xl"
        isHorizontal
        onSubmit={onSave}
      >
        <FormGroup label={t("profile.fields.cn")} fieldId="profile-cn">
          <TextInput
            id="profile-cn"
            data-cy={`${DATA_CY}-textbox-cn`}
            value={props.profile.cn}
            readOnlyVariant="plain"
          />
        </FormGroup>
        <FormGroup
          label={t("profile.fields.description")}
          fieldId="profile-description"
          isRequired
        >
          <TextArea
            id="profile-description"
            data-cy={`${DATA_CY}-textbox-description`}
            value={draft?.description ?? ""}
            onChange={(_event, value) => setField("description", value)}
            readOnlyVariant={
              canWrite(rights, "description") ? undefined : "plain"
            }
            validated={descriptionValid ? "default" : "error"}
            isRequired
            resizeOrientation="vertical"
            autoResize
          />
        </FormGroup>
        <FormGroup
          label={t("profile.fields.ipacertprofilestoreissued")}
          fieldId="profile-store-issued"
        >
          <Checkbox
            id="profile-store-issued"
            data-cy={`${DATA_CY}-checkbox-store-issued`}
            aria-label={t("profile.fields.ipacertprofilestoreissued")}
            description={t("profile.help.storeIssued")}
            isChecked={draft?.ipacertprofilestoreissued ?? false}
            isDisabled={!canWrite(rights, "ipacertprofilestoreissued")}
            onChange={(_event, checked) =>
              setField("ipacertprofilestoreissued", checked)
            }
          />
        </FormGroup>
      </Form>
      <DeleteCertProfilesModal
        isOpen={showDelete}
        names={[props.profile.cn]}
        onClose={() => setShowDelete(false)}
        onDone={(succeeded) => {
          if (succeeded.length > 0) navigate("/certificate-profiles");
        }}
      />
    </TabLayout>
  );
};

export default CertificateProfileSettings;
