/**
 * Settings of a topology suffix (legacy topologysuffix details facet):
 * suffix name and managed LDAP suffix DN. The DN is editable when the
 * ACIs allow it (`topologysuffix_mod`), after a confirmation, because it
 * changes what the topology plugin replicates. "Verify topology" runs
 * `topologysuffix_verify`.
 */
import React from "react";
// PatternFly
import {
  Alert,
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
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { EllipsisVIcon } from "@patternfly/react-icons";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import TitleLayout from "src/components/layouts/TitleLayout";
// Modals
import VerifyTopologyModal from "src/components/modals/TopologyModals/VerifyTopologyModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySuffixModMutation } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Utils
import { AttributeRights, canWriteAttribute } from "src/utils/topologyUtils";
import { TopologySuffix } from "src/utils/datatypes/globalDataTypes";

interface TopologySuffixSettingsProps {
  suffix: TopologySuffix;
  rights: AttributeRights | undefined;
  isFetching: boolean;
  onRefresh: () => void;
}

const TopologySuffixSettings = (props: TopologySuffixSettingsProps) => {
  const { t } = useTranslation("topology-replication");
  const dispatch = useAppDispatch();
  useUpdateRoute({ pathname: "topology-suffixes", noBreadcrumb: true });

  // null: not edited (show the server value)
  const [edited, setEdited] = React.useState<string | null>(null);
  const [isConfirmOpen, setIsConfirmOpen] = React.useState(false);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [isVerifyOpen, setIsVerifyOpen] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [modSuffix, { isLoading: isSaving }] = useTopologySuffixModMutation();

  const original = props.suffix.iparepltopoconfroot;
  const dn = edited ?? original;
  const isModified = edited !== null && edited !== original;
  const isWritable = canWriteAttribute(props.rights, "iparepltopoconfroot");

  const onSave = async () => {
    setIsConfirmOpen(false);
    setError(null);
    try {
      await modSuffix({
        cn: props.suffix.cn,
        iparepltopoconfroot: dn.trim(),
      }).unwrap();
      setEdited(null);
      dispatch(
        addAlert({
          name: "topology-suffix-modified",
          title: t("suffix.modified", { name: props.suffix.cn }),
          variant: "success",
        })
      );
    } catch (e) {
      setError(describeError(e as Parameters<typeof describeError>[0]));
    }
  };

  const toolbarItems = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="topology-suffixes-tab-settings-button-refresh"
          onClick={() => {
            setEdited(null);
            props.onRefresh();
          }}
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
          data-cy="topology-suffixes-tab-settings-button-revert"
          onClick={() => setEdited(null)}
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
          data-cy="topology-suffixes-tab-settings-button-save"
          type="submit"
          form="topology-suffix-settings-form"
          isDisabled={!isModified || isSaving || dn.trim() === ""}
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
          data-cy="topology-suffixes-tab-settings-kebab-menu"
          isOpen={isKebabOpen}
          onOpenChange={setIsKebabOpen}
          onSelect={() => setIsKebabOpen(false)}
          popperProps={{
            preventOverflow: true,
            direction: "up",
            position: "right",
          }}
          toggle={(ref: React.Ref<MenuToggleElement>) => (
            <MenuToggle
              ref={ref}
              variant="plain"
              data-cy="topology-suffixes-tab-settings-kebab"
              aria-label={t("common:labels.actions")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>
            <DropdownItem
              key="verify"
              data-cy="topology-suffixes-tab-settings-kebab-verify"
              onClick={() => setIsVerifyOpen(true)}
            >
              {t("verify.action")}
            </DropdownItem>
          </DropdownList>
        </Dropdown>
      ),
    },
  ];

  return (
    <TabLayout
      id="topology-suffix-settings"
      toolbarItems={toolbarItems}
      dataCy="topology-suffixes-tab-settings"
    >
      <TitleLayout
        id="topology-suffix-settings-title"
        headingLevel="h2"
        text={t("suffix.settingsTitle")}
        className="pf-v6-u-mb-md"
      />
      {error && (
        <Alert
          variant="danger"
          isInline
          title={t("suffix.modifyFailed")}
          data-cy="topology-suffix-settings-error"
          className="pf-v6-u-mb-md"
        >
          {error}
        </Alert>
      )}
      <Form
        id="topology-suffix-settings-form"
        isHorizontal
        onSubmit={(event) => {
          event.preventDefault();
          if (isModified) setIsConfirmOpen(true);
        }}
      >
        <FormGroup label={t("fields.suffixName")} fieldId="topology-suffix-cn">
          <TextInput
            id="topology-suffix-cn"
            data-cy="topology-suffixes-tab-settings-textbox-cn"
            value={props.suffix.cn}
            readOnlyVariant="plain"
          />
        </FormGroup>
        <FormGroup
          label={t("fields.iparepltopoconfroot")}
          fieldId="topology-suffix-iparepltopoconfroot"
          isRequired={isWritable}
        >
          <TextInput
            id="topology-suffix-iparepltopoconfroot"
            data-cy="topology-suffixes-tab-settings-textbox-iparepltopoconfroot"
            value={dn}
            onChange={(_event, value) => setEdited(value)}
            readOnlyVariant={isWritable ? undefined : "plain"}
            validated={isWritable && dn.trim() === "" ? "error" : "default"}
            aria-describedby="topology-suffix-iparepltopoconfroot-help"
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem id="topology-suffix-iparepltopoconfroot-help">
                {t("suffix.dnHelp")}
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>
      </Form>
      <Modal
        variant="small"
        isOpen={isConfirmOpen}
        onClose={() => setIsConfirmOpen(false)}
        data-cy="topology-suffix-confirm-dn-modal"
        aria-labelledby="topology-suffix-confirm-dn-title"
      >
        <ModalHeader
          title={t("suffix.confirmDnTitle")}
          labelId="topology-suffix-confirm-dn-title"
          titleIconVariant="warning"
          titleScreenReaderText={t("labels.warning")}
        />
        <ModalBody>
          {t("suffix.confirmDnBody", {
            name: props.suffix.cn,
            old: original,
            new: dn.trim(),
          })}
        </ModalBody>
        <ModalFooter>
          <Button
            data-cy="modal-button-save"
            variant="warning"
            onClick={() => void onSave()}
          >
            {t("common:actions.save")}
          </Button>
          <Button
            data-cy="modal-button-cancel"
            variant="link"
            onClick={() => setIsConfirmOpen(false)}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>
      <VerifyTopologyModal
        isOpen={isVerifyOpen}
        onClose={() => setIsVerifyOpen(false)}
        suffixes={[props.suffix.cn]}
      />
    </TabLayout>
  );
};

export default TopologySuffixSettings;
