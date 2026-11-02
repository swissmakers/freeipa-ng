import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Checkbox,
  Content,
  Form,
  FormGroup,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// React Router
import { useNavigate } from "react-router";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologyServerDeleteMutation } from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";
// Components
import { alertMessages } from "./messageAlerts";

interface DeleteServerModalProps {
  cn: string;
  onClose: () => void;
}

/**
 * Delete an IPA server (legacy `server_del` action with confirmation), with
 * the server_del flags to ignore topology and last-of-role checks or to
 * force the removal. Mount it only while open.
 */
const DeleteServerModal = (props: DeleteServerModalProps) => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const [deleteServer, { isLoading }] = useTopologyServerDeleteMutation();

  const [ignoreTopology, setIgnoreTopology] = React.useState(false);
  const [ignoreLastOfRole, setIgnoreLastOfRole] = React.useState(false);
  const [force, setForce] = React.useState(false);
  const [error, setError] = React.useState<string | undefined>();

  const onDelete = (event?: React.FormEvent) => {
    event?.preventDefault();
    setError(undefined);
    deleteServer({
      cn: props.cn,
      ignoreTopologyDisconnect: ignoreTopology,
      ignoreLastOfRole,
      force,
    }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "delete-server-success",
          title: t("deleteServer.success", { name: props.cn }),
          variant: "success",
        })
      );
      alertMessages(dispatch, response.data ?? [], "delete-server");
      props.onClose();
      navigate("/servers");
    });
  };

  return (
    <Modal
      variant="medium"
      isOpen
      onClose={props.onClose}
      aria-labelledby="delete-server-modal-title"
      data-cy="delete-server-modal"
    >
      <ModalHeader
        title={t("deleteServer.title")}
        titleIconVariant="danger"
        labelId="delete-server-modal-title"
      />
      <ModalBody>
        <Form id="delete-server-form" onSubmit={onDelete}>
          <Content component="p">
            {t("deleteServer.question", { name: props.cn })}
          </Content>
          <Alert
            variant="warning"
            isInline
            isPlain
            title={t("deleteServer.warning")}
          />
          <FormGroup
            role="group"
            isStack
            fieldId="delete-server-options"
            label={t("deleteServer.options")}
          >
            <Checkbox
              id="delete-server-ignore-topology"
              data-cy="delete-server-modal-checkbox-ignore-topology"
              label={t("deleteServer.ignoreTopology")}
              description={t("deleteServer.ignoreTopologyHelp")}
              isChecked={ignoreTopology}
              onChange={(_e, checked) => setIgnoreTopology(checked)}
            />
            <Checkbox
              id="delete-server-ignore-last-of-role"
              data-cy="delete-server-modal-checkbox-ignore-last-of-role"
              label={t("deleteServer.ignoreLastOfRole")}
              description={t("deleteServer.ignoreLastOfRoleHelp")}
              isChecked={ignoreLastOfRole}
              onChange={(_e, checked) => setIgnoreLastOfRole(checked)}
            />
            <Checkbox
              id="delete-server-force"
              data-cy="delete-server-modal-checkbox-force"
              label={t("deleteServer.force")}
              description={t("deleteServer.forceHelp")}
              isChecked={force}
              onChange={(_e, checked) => setForce(checked)}
            />
          </FormGroup>
          {error && (
            <Alert
              variant="danger"
              isInline
              title={t("deleteServer.failed")}
              data-cy="delete-server-modal-error"
            >
              {error}
            </Alert>
          )}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="danger"
          type="submit"
          form="delete-server-form"
          data-cy="modal-button-delete"
          isLoading={isLoading}
          isDisabled={isLoading}
        >
          {t("common:actions.delete")}
        </Button>
        <Button
          variant="link"
          onClick={props.onClose}
          data-cy="modal-button-cancel"
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default DeleteServerModal;
