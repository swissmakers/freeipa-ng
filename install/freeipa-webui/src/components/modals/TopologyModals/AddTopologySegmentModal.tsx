/**
 * Add topology segment (legacy topologysegment adder dialog and
 * topology.create_add_dialog of the graph): suffix, optional name, left
 * and right node, optional replication attributes.
 */
import React from "react";
// PatternFly
import {
  Alert,
  Button,
  ExpandableSection,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Router
import { useNavigate } from "react-router";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useTopologySegmentAddMutation,
  useTopologyServersQuery,
  useTopologySuffixFindQuery,
} from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// Utils
import {
  SegmentReplicationAttr,
  TopologySegmentData,
} from "src/utils/topologyUtils";
// Components
import TopologySelect from "./TopologySelect";

export interface AddTopologySegmentDefaults {
  suffix?: string;
  left?: string;
  right?: string;
}

interface AddTopologySegmentModalProps {
  isOpen: boolean;
  onClose: () => void;
  /** Fixed suffix (segments of a suffix); otherwise the user selects it. */
  suffix?: string;
  /** Prefilled values (e.g. from dragging in the topology graph). */
  defaults?: AddTopologySegmentDefaults;
  onAdded?: (segment: TopologySegmentData) => void;
}

type Replication = Record<SegmentReplicationAttr, string>;

const EMPTY_REPLICATION: Replication = {
  nsds5replicatimeout: "",
  nsds5replicastripattrs: "",
  nsds5replicatedattributelist: "",
  nsds5replicatedattributelisttotal: "",
};

const isValidTimeout = (value: string) =>
  value.trim() === "" || /^\d+$/.test(value.trim());

const AddTopologySegmentDialog = (props: AddTopologySegmentModalProps) => {
  const { t } = useTranslation("topology-replication");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const { sizeLimit } = useSearchSizeLimit();

  const [suffix, setSuffix] = React.useState(
    props.suffix ?? props.defaults?.suffix ?? ""
  );
  const [name, setName] = React.useState("");
  const [left, setLeft] = React.useState(props.defaults?.left ?? "");
  const [right, setRight] = React.useState(props.defaults?.right ?? "");
  const [replication, setReplication] =
    React.useState<Replication>(EMPTY_REPLICATION);
  const [showReplication, setShowReplication] = React.useState(false);
  const [submitted, setSubmitted] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const serversQuery = useTopologyServersQuery({ sizeLimit });
  const suffixesQuery = useTopologySuffixFindQuery("", {
    skip: props.suffix !== undefined,
  });
  const [addSegment, { isLoading: isAdding }] = useTopologySegmentAddMutation();

  const suffixOptions = (suffixesQuery.data ?? []).map((s) => ({
    value: s.cn,
    label: s.cn,
  }));
  // Only servers that manage the suffix can be nodes of its segments
  const servers = (serversQuery.data ?? []).filter(
    (s) => !suffix || s.suffixes.length === 0 || s.suffixes.includes(suffix)
  );
  const leftOptions = servers.map((s) => ({ value: s.cn, label: s.cn }));
  const rightOptions = leftOptions.filter((o) => o.value !== left);

  const errors = {
    suffix: suffix === "" ? t("addSegment.errors.suffixRequired") : "",
    left: left === "" ? t("addSegment.errors.leftRequired") : "",
    right:
      right === ""
        ? t("addSegment.errors.rightRequired")
        : right === left
          ? t("addSegment.errors.sameNodes")
          : "",
    timeout: isValidTimeout(replication.nsds5replicatimeout)
      ? ""
      : t("addSegment.errors.timeout"),
  };
  const isValid = Object.values(errors).every((e) => e === "");

  const setReplicationValue = (key: SegmentReplicationAttr, value: string) =>
    setReplication({ ...replication, [key]: value });

  const onSubmit = async (edit: boolean) => {
    setSubmitted(true);
    if (!isValid) return;
    setError(null);
    try {
      const segment = await addSegment({
        suffix,
        cn: name,
        leftNode: left,
        rightNode: right,
        replication,
      }).unwrap();
      dispatch(
        addAlert({
          name: "add-topology-segment-success",
          title: t("addSegment.added", { name: segment.cn }),
          variant: "success",
        })
      );
      props.onAdded?.(segment);
      props.onClose();
      if (edit) {
        navigate(
          `/topology-suffixes/${encodeURIComponent(
            suffix
          )}/segments/${encodeURIComponent(segment.cn)}`
        );
      }
    } catch (e) {
      setError(describeError(e as Parameters<typeof describeError>[0]));
    }
  };

  const fieldError = (message: string, id: string) =>
    submitted && message ? (
      <FormHelperText>
        <HelperText>
          <HelperTextItem variant="error" id={id}>
            {message}
          </HelperTextItem>
        </HelperText>
      </FormHelperText>
    ) : null;

  const loadError = serversQuery.error ?? suffixesQuery.error;

  return (
    <Modal
      variant="medium"
      position="top"
      isOpen
      onClose={props.onClose}
      data-cy="add-topology-segment-modal"
      aria-labelledby="add-topology-segment-modal-title"
    >
      <ModalHeader
        title={t("addSegment.title")}
        labelId="add-topology-segment-modal-title"
      />
      <ModalBody>
        {error && (
          <Alert
            variant="danger"
            isInline
            title={t("addSegment.failed")}
            data-cy="add-topology-segment-modal-error"
            className="pf-v6-u-mb-md"
          >
            {error}
          </Alert>
        )}
        {loadError && (
          <Alert
            variant="danger"
            isInline
            title={t("addSegment.loadFailed")}
            className="pf-v6-u-mb-md"
          >
            {describeError(loadError)}
          </Alert>
        )}
        <Form
          id="add-topology-segment-form"
          onSubmit={(event) => {
            event.preventDefault();
            void onSubmit(false);
          }}
        >
          <FormGroup
            label={t("fields.suffix")}
            fieldId="add-topology-segment-suffix"
            isRequired
          >
            {props.suffix !== undefined ? (
              <TextInput
                id="add-topology-segment-suffix"
                data-cy="modal-textbox-suffix"
                value={props.suffix}
                readOnlyVariant="default"
              />
            ) : (
              <TopologySelect
                id="add-topology-segment-suffix"
                dataCy="modal-select-suffix"
                value={suffix}
                options={suffixOptions}
                placeholder={t("addSegment.selectSuffix")}
                noOptionsText={t("addSegment.noSuffixes")}
                onChange={(value) => {
                  setSuffix(value);
                  setLeft("");
                  setRight("");
                }}
                validated={submitted && errors.suffix ? "error" : "default"}
              />
            )}
            {fieldError(errors.suffix, "add-topology-segment-suffix-error")}
          </FormGroup>
          <FormGroup
            label={t("fields.segmentName")}
            fieldId="add-topology-segment-name"
          >
            <TextInput
              id="add-topology-segment-name"
              data-cy="modal-textbox-segment-name"
              value={name}
              placeholder={t("addSegment.autogenerated")}
              onChange={(_event, value) => setName(value)}
              aria-describedby="add-topology-segment-name-help"
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem id="add-topology-segment-name-help">
                  {t("addSegment.nameHelp")}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("fields.leftNode")}
            fieldId="add-topology-segment-left-node"
            isRequired
          >
            <TopologySelect
              id="add-topology-segment-left-node"
              dataCy="modal-select-left-node"
              value={left}
              options={leftOptions}
              placeholder={t("addSegment.selectServer")}
              noOptionsText={t("addSegment.noServers")}
              onChange={(value) => {
                setLeft(value);
                if (value === right) setRight("");
              }}
              isDisabled={!suffix}
              validated={submitted && errors.left ? "error" : "default"}
            />
            {fieldError(errors.left, "add-topology-segment-left-node-error")}
          </FormGroup>
          <FormGroup
            label={t("fields.rightNode")}
            fieldId="add-topology-segment-right-node"
            isRequired
          >
            <TopologySelect
              id="add-topology-segment-right-node"
              dataCy="modal-select-right-node"
              value={right}
              options={rightOptions}
              placeholder={t("addSegment.selectServer")}
              noOptionsText={t("addSegment.noOtherServers")}
              onChange={setRight}
              isDisabled={!suffix}
              validated={submitted && errors.right ? "error" : "default"}
            />
            {fieldError(errors.right, "add-topology-segment-right-node-error")}
          </FormGroup>
          <ExpandableSection
            toggleText={t("addSegment.replicationToggle")}
            isExpanded={showReplication}
            onToggle={(_event, expanded) => setShowReplication(expanded)}
            data-cy="modal-expandable-replication"
          >
            <FormGroup
              label={t("fields.nsds5replicatimeout")}
              fieldId="add-topology-segment-timeout"
            >
              <TextInput
                id="add-topology-segment-timeout"
                data-cy="modal-textbox-timeout"
                type="number"
                min={0}
                value={replication.nsds5replicatimeout}
                onChange={(_event, value) =>
                  setReplicationValue("nsds5replicatimeout", value)
                }
                validated={submitted && errors.timeout ? "error" : "default"}
              />
              {fieldError(errors.timeout, "add-topology-segment-timeout-error")}
            </FormGroup>
            <FormGroup
              label={t("fields.nsds5replicastripattrs")}
              fieldId="add-topology-segment-stripattrs"
            >
              <TextInput
                id="add-topology-segment-stripattrs"
                data-cy="modal-textbox-stripattrs"
                value={replication.nsds5replicastripattrs}
                onChange={(_event, value) =>
                  setReplicationValue("nsds5replicastripattrs", value)
                }
              />
            </FormGroup>
            <FormGroup
              label={t("fields.nsds5replicatedattributelist")}
              fieldId="add-topology-segment-replattrs"
            >
              <TextArea
                id="add-topology-segment-replattrs"
                data-cy="modal-textbox-replattrs"
                value={replication.nsds5replicatedattributelist}
                onChange={(_event, value) =>
                  setReplicationValue("nsds5replicatedattributelist", value)
                }
                autoResize
              />
            </FormGroup>
            <FormGroup
              label={t("fields.nsds5replicatedattributelisttotal")}
              fieldId="add-topology-segment-replattrstotal"
            >
              <TextArea
                id="add-topology-segment-replattrstotal"
                data-cy="modal-textbox-replattrstotal"
                value={replication.nsds5replicatedattributelisttotal}
                onChange={(_event, value) =>
                  setReplicationValue(
                    "nsds5replicatedattributelisttotal",
                    value
                  )
                }
                autoResize
              />
            </FormGroup>
          </ExpandableSection>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          key="add"
          data-cy="modal-button-add"
          variant="primary"
          type="submit"
          form="add-topology-segment-form"
          isDisabled={isAdding}
          isLoading={isAdding}
        >
          {t("common:actions.add")}
        </Button>
        <Button
          key="add-and-edit"
          data-cy="modal-button-add-and-edit"
          variant="secondary"
          onClick={() => void onSubmit(true)}
          isDisabled={isAdding}
        >
          {t("addSegment.addAndEdit")}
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

/** Renders the dialog only while open, so every opening starts empty. */
const AddTopologySegmentModal = (props: AddTopologySegmentModalProps) =>
  props.isOpen ? <AddTopologySegmentDialog {...props} /> : null;

export default AddTopologySegmentModal;
