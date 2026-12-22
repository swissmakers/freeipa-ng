import React from "react";
// PatternFly
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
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
import {
  DeleteCasModal,
  RenameCaModal,
  SetCasEnabledModal,
} from "src/components/CasProfiles/modals/CaModals";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCaModMutation } from "src/services/rpcCasProfiles";
// Utils
import {
  canWrite,
  CertificateAuthority,
  isMainCa,
} from "src/utils/casProfilesUtils";

const DATA_CY = "certificate-authorities-tab-settings";
const EDITABLE = ["description"] as const;

interface Props {
  ca: CertificateAuthority;
  isFetching: boolean;
  onRefresh: () => void;
}

/** Settings of a CA: description (editable) and the CA's identifiers. */
const CertificateAuthoritySettings = (props: Props) => {
  const { t } = useTranslation("cas-profiles");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [modCa] = useCaModMutation();

  const { draft, setField, isModified, reset } = useDraft(props.ca, EDITABLE);
  const [isSaving, setIsSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState<RequestError>(undefined);

  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [modal, setModal] = React.useState<
    "enable" | "disable" | "rename" | "delete" | null
  >(null);

  const mainCa = isMainCa(props.ca.cn);
  const descriptionWritable = canWrite(
    props.ca.attributelevelrights,
    "description"
  );

  const onSave = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || !draft) return;
    setIsSaving(true);
    setSaveError(undefined);
    const result = await modCa({
      cn: props.ca.cn,
      description: draft.description,
    });
    setIsSaving(false);
    if ("error" in result) {
      setSaveError(result.error);
      return;
    }
    dispatch(
      addAlert({
        name: "save-ca-success",
        title: t("ca.settings.saved", { name: props.ca.cn }),
        variant: "success",
      })
    );
  };

  const onRevert = () => {
    reset();
    setSaveError(undefined);
    dispatch(
      addAlert({
        name: "revert-ca-success",
        title: t("states.reverted"),
        variant: "success",
      })
    );
  };

  const isBusy = isSaving || props.isFetching;

  const kebabItems = [
    <DropdownItem
      key="enable"
      data-cy={`${DATA_CY}-kebab-enable`}
      onClick={() => setModal("enable")}
    >
      {t("common:actions.enable")}
    </DropdownItem>,
    <DropdownItem
      key="disable"
      data-cy={`${DATA_CY}-kebab-disable`}
      isDisabled={mainCa}
      onClick={() => setModal("disable")}
    >
      {t("common:actions.disable")}
    </DropdownItem>,
    <DropdownItem
      key="rename"
      data-cy={`${DATA_CY}-kebab-rename`}
      isDisabled={mainCa}
      onClick={() => setModal("rename")}
    >
      {t("actions.rename")}
    </DropdownItem>,
    <DropdownItem
      key="delete"
      data-cy={`${DATA_CY}-kebab-delete`}
      isDisabled={mainCa}
      onClick={() => setModal("delete")}
    >
      {t("common:actions.delete")}
    </DropdownItem>,
  ];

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
          form="ca-settings-form"
          isDisabled={!isModified || isBusy}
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
          <DropdownList>{kebabItems}</DropdownList>
        </Dropdown>
      ),
    },
  ];

  const readOnlyField = (
    name: keyof CertificateAuthority,
    label: string,
    value: string
  ) => (
    <FormGroup label={label} fieldId={`ca-${name}`}>
      <TextInput
        id={`ca-${name}`}
        data-cy={`${DATA_CY}-textbox-${name}`}
        value={value}
        readOnlyVariant="plain"
      />
    </FormGroup>
  );

  return (
    <TabLayout id="ca-settings" toolbarItems={toolbarItems}>
      {saveError !== undefined && (
        <ErrorAlert
          title={t("ca.settings.saveFailed")}
          error={saveError}
          dataCy={`${DATA_CY}-error`}
          onClose={() => setSaveError(undefined)}
          className="pf-v6-u-mb-md pf-v6-u-mr-xl"
        />
      )}
      <Form
        id="ca-settings-form"
        className="pf-v6-u-mt-sm pf-v6-u-mb-lg pf-v6-u-mr-xl"
        isHorizontal
        onSubmit={onSave}
      >
        <FormGroup label={t("ca.fields.cn")} fieldId="ca-cn">
          <TextInput
            id="ca-cn"
            data-cy={`${DATA_CY}-textbox-cn`}
            value={props.ca.cn}
            readOnlyVariant="plain"
            aria-describedby={mainCa ? "ca-cn-helper" : undefined}
          />
          {mainCa && (
            <FormHelperText>
              <HelperText id="ca-cn-helper">
                <HelperTextItem>{t("ca.details.mainCa")}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          )}
        </FormGroup>
        <FormGroup label={t("ca.fields.description")} fieldId="ca-description">
          <TextArea
            id="ca-description"
            data-cy={`${DATA_CY}-textbox-description`}
            value={draft?.description ?? ""}
            onChange={(_event, value) => setField("description", value)}
            readOnlyVariant={descriptionWritable ? undefined : "plain"}
            resizeOrientation="vertical"
            autoResize
          />
        </FormGroup>
        {props.ca.enabled !== undefined &&
          readOnlyField(
            "enabled",
            t("common:labels.status"),
            props.ca.enabled
              ? t("common:labels.enabled")
              : t("common:labels.disabled")
          )}
        {readOnlyField("ipacaid", t("ca.fields.ipacaid"), props.ca.ipacaid)}
        {readOnlyField(
          "ipacasubjectdn",
          t("ca.fields.ipacasubjectdn"),
          props.ca.ipacasubjectdn
        )}
        {readOnlyField(
          "ipacaissuerdn",
          t("ca.fields.ipacaissuerdn"),
          props.ca.ipacaissuerdn
        )}
        {props.ca.ipacarandomserialnumberversion !== "" &&
          readOnlyField(
            "ipacarandomserialnumberversion",
            t("ca.fields.ipacarandomserialnumberversion"),
            props.ca.ipacarandomserialnumberversion
          )}
      </Form>
      <SetCasEnabledModal
        isOpen={modal === "enable" || modal === "disable"}
        enable={modal === "enable"}
        names={[props.ca.cn]}
        onClose={() => setModal(null)}
        onDone={() => undefined}
      />
      {modal === "rename" && (
        <RenameCaModal isOpen cn={props.ca.cn} onClose={() => setModal(null)} />
      )}
      <DeleteCasModal
        isOpen={modal === "delete"}
        names={[props.ca.cn]}
        onClose={() => setModal(null)}
        onDone={(succeeded) => {
          if (succeeded.length > 0) navigate("/certificate-authorities");
        }}
      />
    </TabLayout>
  );
};

export default CertificateAuthoritySettings;
