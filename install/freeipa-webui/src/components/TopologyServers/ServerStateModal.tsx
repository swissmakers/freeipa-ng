import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologyServerStateMutation } from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";
// Components
import { alertMessages } from "./messageAlerts";

interface ServerStateModalProps {
  cn: string;
  /** "hide": server_state hidden, "unhide": server_state enabled. */
  mode: "hide" | "unhide";
  onClose: () => void;
}

/** Hide or unhide an IPA server (`server_state`). Mount it only while open. */
const ServerStateModal = (props: ServerStateModalProps) => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const [setState, { isLoading }] = useTopologyServerStateMutation();
  const [error, setError] = React.useState<string | undefined>();
  const hide = props.mode === "hide";

  const onConfirm = () => {
    setError(undefined);
    setState({ cn: props.cn, state: hide ? "hidden" : "enabled" }).then(
      (response) => {
        if ("error" in response) {
          setError(describeError(response.error));
          return;
        }
        dispatch(
          addAlert({
            name: hide ? "hide-server-success" : "unhide-server-success",
            title: hide
              ? t("serverState.hidden", { name: props.cn })
              : t("serverState.enabled", { name: props.cn }),
            variant: "success",
          })
        );
        alertMessages(dispatch, response.data ?? [], "server-state");
        props.onClose();
      }
    );
  };

  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      aria-labelledby="server-state-modal-title"
      data-cy="server-state-modal"
    >
      <ModalHeader
        title={hide ? t("serverState.hideTitle") : t("serverState.unhideTitle")}
        titleIconVariant={hide ? "warning" : undefined}
        labelId="server-state-modal-title"
      />
      <ModalBody>
        <Content component="p">
          {hide
            ? t("serverState.hideBody", { name: props.cn })
            : t("serverState.unhideBody", { name: props.cn })}
        </Content>
        {error && (
          <Alert
            variant="danger"
            isInline
            title={t("serverState.failed")}
            data-cy="server-state-modal-error"
            className="pf-v6-u-mt-md"
          >
            {error}
          </Alert>
        )}
      </ModalBody>
      <ModalFooter>
        <Button
          variant={hide ? "warning" : "primary"}
          onClick={onConfirm}
          data-cy="modal-button-confirm"
          isLoading={isLoading}
          isDisabled={isLoading}
        >
          {hide ? t("serverState.hide") : t("serverState.unhide")}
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

export default ServerStateModal;
