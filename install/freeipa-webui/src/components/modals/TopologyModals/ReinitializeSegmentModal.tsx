/**
 * Re-initialize one node of a topology segment from the other node, or stop
 * a re-initialization in progress (`topologysegment_reinitialize`).
 */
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
  Radio,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySegmentReinitializeMutation } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Utils
import { TopologySegmentData } from "src/utils/topologyUtils";

interface ReinitializeSegmentModalProps {
  isOpen: boolean;
  onClose: () => void;
  segment: TopologySegmentData;
}

const ReinitializeSegmentDialog = (props: ReinitializeSegmentModalProps) => {
  const { t } = useTranslation("topology-replication");
  const dispatch = useAppDispatch();
  const [node, setNode] = React.useState<"left" | "right">("left");
  const [stop, setStop] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [reinitialize, { isLoading }] =
    useTopologySegmentReinitializeMutation();

  const left = props.segment.iparepltoposegmentleftnode;
  const right = props.segment.iparepltoposegmentrightnode;
  const target = node === "left" ? left : right;

  const onSubmit = async () => {
    setError(null);
    try {
      await reinitialize({
        suffix: props.segment.suffix,
        cn: props.segment.cn,
        node,
        stop,
      }).unwrap();
      dispatch(
        addAlert({
          name: "reinitialize-topology-segment-success",
          title: stop
            ? t("reinitialize.stopRequested", { server: target })
            : t("reinitialize.requested", { server: target }),
          variant: "success",
        })
      );
      props.onClose();
    } catch (e) {
      setError(describeError(e as Parameters<typeof describeError>[0]));
    }
  };

  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      data-cy="reinitialize-topology-segment-modal"
      aria-labelledby="reinitialize-topology-segment-modal-title"
    >
      <ModalHeader
        title={t("reinitialize.title")}
        labelId="reinitialize-topology-segment-modal-title"
      />
      <ModalBody>
        {error && (
          <Alert
            variant="danger"
            isInline
            title={t("reinitialize.failed")}
            data-cy="reinitialize-topology-segment-modal-error"
            className="pf-v6-u-mb-md"
          >
            {error}
          </Alert>
        )}
        <Content component="p">{t("reinitialize.description")}</Content>
        <Form
          id="reinitialize-topology-segment-form"
          onSubmit={(event) => {
            event.preventDefault();
            void onSubmit();
          }}
        >
          <FormGroup
            role="radiogroup"
            isStack
            fieldId="reinitialize-topology-segment-node"
            label={t("reinitialize.nodeLabel")}
          >
            <Radio
              id="reinitialize-topology-segment-node-left"
              name="reinitialize-topology-segment-node"
              data-cy="modal-radio-left-node"
              isChecked={node === "left"}
              onChange={() => setNode("left")}
              label={t("reinitialize.leftNode", { server: left })}
              description={t("reinitialize.fromServer", { server: right })}
            />
            <Radio
              id="reinitialize-topology-segment-node-right"
              name="reinitialize-topology-segment-node"
              data-cy="modal-radio-right-node"
              isChecked={node === "right"}
              onChange={() => setNode("right")}
              label={t("reinitialize.rightNode", { server: right })}
              description={t("reinitialize.fromServer", { server: left })}
            />
          </FormGroup>
          <Checkbox
            id="reinitialize-topology-segment-stop"
            data-cy="modal-checkbox-stop"
            isChecked={stop}
            onChange={(_event, checked) => setStop(checked)}
            label={t("reinitialize.stop")}
          />
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-reinitialize"
          variant={stop ? "secondary" : "primary"}
          type="submit"
          form="reinitialize-topology-segment-form"
          isDisabled={isLoading}
          isLoading={isLoading}
        >
          {stop ? t("reinitialize.stopButton") : t("reinitialize.button")}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

const ReinitializeSegmentModal = (props: ReinitializeSegmentModalProps) =>
  props.isOpen ? <ReinitializeSegmentDialog {...props} /> : null;

export default ReinitializeSegmentModal;
