/**
 * Delete topology segments (legacy deleter dialog of the segment search
 * facet and the graph's "segment_del" action).
 */
import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Content,
  List,
  ListItem,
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
import {
  TopologySegmentRef,
  useTopologySegmentDeleteMutation,
} from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";

interface DeleteTopologySegmentsModalProps {
  isOpen: boolean;
  onClose: () => void;
  segments: TopologySegmentRef[];
  /** Called with the segments that were deleted (also on partial success). */
  onDeleted?: (deleted: TopologySegmentRef[]) => void;
}

const DeleteTopologySegmentsDialog = (
  props: DeleteTopologySegmentsModalProps
) => {
  const { t } = useTranslation("topology-replication");
  const dispatch = useAppDispatch();
  const [deleteSegments, { isLoading }] = useTopologySegmentDeleteMutation();
  const [errors, setErrors] = React.useState<string[]>([]);
  // Segments still to delete (failed ones stay after a partial failure)
  const [pending, setPending] = React.useState(props.segments);

  const onDelete = async () => {
    setErrors([]);
    try {
      const result = await deleteSegments(pending).unwrap();
      if (result.deleted.length > 0) {
        dispatch(
          addAlert({
            name: "delete-topology-segments-success",
            title: t("deleteSegments.deleted", {
              count: result.deleted.length,
            }),
            variant: "success",
          })
        );
        props.onDeleted?.(result.deleted);
      }
      if (result.failed.length === 0) {
        props.onClose();
        return;
      }
      setPending(result.failed.map(({ suffix, cn }) => ({ suffix, cn })));
      setErrors(
        result.failed.map((f) =>
          t("deleteSegments.failedItem", { name: f.cn, message: f.message })
        )
      );
    } catch (e) {
      setErrors([describeError(e as Parameters<typeof describeError>[0])]);
    }
  };

  const showSuffix = new Set(pending.map((s) => s.suffix)).size > 1;

  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      data-cy="delete-topology-segments-modal"
      aria-labelledby="delete-topology-segments-modal-title"
    >
      <ModalHeader
        title={t("deleteSegments.title")}
        labelId="delete-topology-segments-modal-title"
        titleIconVariant="warning"
        titleScreenReaderText={t("labels.warning")}
      />
      <ModalBody>
        {errors.length > 0 && (
          <Alert
            variant="danger"
            isInline
            title={t("deleteSegments.failed")}
            data-cy="delete-topology-segments-modal-error"
            className="pf-v6-u-mb-md"
          >
            {errors.map((message) => (
              <p key={message}>{message}</p>
            ))}
          </Alert>
        )}
        <Content component="p">
          {t("deleteSegments.confirm", { count: pending.length })}
        </Content>
        <List data-cy="delete-topology-segments-list">
          {pending.map((segment) => (
            <ListItem key={segment.suffix + "/" + segment.cn}>
              {showSuffix
                ? t("deleteSegments.item", {
                    suffix: segment.suffix,
                    name: segment.cn,
                  })
                : segment.cn}
            </ListItem>
          ))}
        </List>
      </ModalBody>
      <ModalFooter>
        <Button
          key="delete"
          data-cy="modal-button-delete"
          variant="danger"
          onClick={() => void onDelete()}
          isDisabled={isLoading || pending.length === 0}
          isLoading={isLoading}
        >
          {t("common:actions.delete")}
        </Button>
        <Button
          key="cancel"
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

/** Renders the dialog only while open (fresh state on every opening). */
const DeleteTopologySegmentsModal = (
  props: DeleteTopologySegmentsModalProps
) => (props.isOpen ? <DeleteTopologySegmentsDialog {...props} /> : null);

export default DeleteTopologySegmentsModal;
