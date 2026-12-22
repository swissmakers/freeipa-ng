/**
 * Settings of a topology segment (legacy topologysegment details facet):
 * "Segment details" (name, nodes, connectivity: fixed after creation) and
 * "Replication configuration" (agreement state, session timeout,
 * attributes to strip / replicate / for total update; `topologysegment_mod`).
 * Actions: re-initialize a node, delete the segment.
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
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import TitleLayout from "src/components/layouts/TitleLayout";
// Modals
import DeleteTopologySegmentsModal from "src/components/modals/TopologyModals/DeleteTopologySegmentsModal";
import ReinitializeSegmentModal from "src/components/modals/TopologyModals/ReinitializeSegmentModal";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySegmentModMutation } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  AttributeRights,
  canWriteAttribute,
  SEGMENT_REPLICATION_ATTRS,
  SegmentReplicationAttr,
  TOPOLOGY_REQUIRED_DOMAIN_LEVEL,
  TopologySegmentData,
} from "src/utils/topologyUtils";
import { useDirectionLabel } from "./topologyLabels";

interface TopologySegmentSettingsProps {
  segment: TopologySegmentData;
  /** When `segment` was fetched (`fulfilledTimeStamp` of the query). */
  fetchedAt: number | undefined;
  rights: AttributeRights | undefined;
  isFetching: boolean;
  onRefresh: () => void;
  onDeleted: () => void;
}

type Edits = Partial<Record<SegmentReplicationAttr, string>>;

const DATA_CY = "topology-segment-tab-settings";

const TopologySegmentSettings = (props: TopologySegmentSettingsProps) => {
  const { t } = useTranslation("topology-replication");
  const dispatch = useAppDispatch();
  const directionLabel = useDirectionLabel();
  const domainLevel = useAppSelector((state) => state.global.domainLevel);
  const isManaged = domainLevel >= TOPOLOGY_REQUIRED_DOMAIN_LEVEL;

  const [edits, setEdits] = React.useState<Edits>({});
  const [error, setError] = React.useState<string | null>(null);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [isReinitOpen, setIsReinitOpen] = React.useState(false);
  const [isDeleteOpen, setIsDeleteOpen] = React.useState(false);
  const [modSegment, { isLoading: isSaving }] = useTopologySegmentModMutation();

  // The segment as saved (`topologysegment_mod` result), shown until it is
  // fetched again: the query hook keeps returning the values from before
  // the save while the refetch runs, and the edits are dropped on success.
  const [saved, setSaved] = React.useState<{
    entry: TopologySegmentData;
    fetchedAt: number | undefined;
  } | null>(null);
  const segment =
    saved !== null && saved.fetchedAt === props.fetchedAt
      ? saved.entry
      : props.segment;
  const valueOf = (attr: SegmentReplicationAttr) =>
    edits[attr] ?? segment[attr];
  const changes = SEGMENT_REPLICATION_ATTRS.reduce<Edits>((acc, attr) => {
    const value = edits[attr];
    if (value !== undefined && value.trim() !== segment[attr]) {
      acc[attr] = value;
    }
    return acc;
  }, {});
  const isModified = Object.keys(changes).length > 0;
  const timeout = valueOf("nsds5replicatimeout").trim();
  const isTimeoutValid = timeout === "" || /^\d+$/.test(timeout);
  const writable = (attr: string) =>
    isManaged && canWriteAttribute(props.rights, attr);

  const setValue = (attr: SegmentReplicationAttr, value: string) =>
    setEdits({ ...edits, [attr]: value });

  const onSave = async () => {
    if (!isModified || !isTimeoutValid) return;
    setError(null);
    const fetchedAt = props.fetchedAt;
    try {
      const entry = await modSegment({
        suffix: segment.suffix,
        cn: segment.cn,
        changes,
      }).unwrap();
      setSaved({ entry, fetchedAt });
      setEdits({});
      dispatch(
        addAlert({
          name: "topology-segment-modified",
          title: t("segment.modified", { name: segment.cn }),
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
          data-cy={`${DATA_CY}-button-refresh`}
          onClick={() => {
            setEdits({});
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
          data-cy={`${DATA_CY}-button-revert`}
          onClick={() => setEdits({})}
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
          data-cy={`${DATA_CY}-button-save`}
          type="submit"
          form="topology-segment-settings-form"
          isDisabled={!isModified || !isTimeoutValid || isSaving}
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
          data-cy={`${DATA_CY}-kebab-menu`}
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
              data-cy={`${DATA_CY}-kebab`}
              aria-label={t("common:labels.actions")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>
            <DropdownItem
              key="reinitialize"
              data-cy={`${DATA_CY}-kebab-reinitialize`}
              onClick={() => setIsReinitOpen(true)}
              isDisabled={!isManaged}
            >
              {t("reinitialize.action")}
            </DropdownItem>
            <DropdownItem
              key="delete"
              data-cy={`${DATA_CY}-kebab-delete`}
              onClick={() => setIsDeleteOpen(true)}
              isDisabled={!isManaged}
            >
              {t("segment.deleteAction")}
            </DropdownItem>
          </DropdownList>
        </Dropdown>
      ),
    },
  ];

  const readOnlyField = (id: string, label: string, value: string) => (
    <FormGroup label={label} fieldId={`topology-segment-${id}`}>
      <TextInput
        id={`topology-segment-${id}`}
        data-cy={`${DATA_CY}-textbox-${id}`}
        value={value}
        readOnlyVariant="plain"
      />
    </FormGroup>
  );

  const textField = (
    attr: SegmentReplicationAttr,
    multiline: boolean,
    help?: string
  ) => {
    const id = `topology-segment-${attr}`;
    const isWritable = writable(attr);
    const common = {
      id,
      "data-cy": `${DATA_CY}-textbox-${attr}`,
      value: valueOf(attr),
      readOnlyVariant: isWritable ? undefined : ("plain" as const),
      "aria-describedby": help ? `${id}-help` : undefined,
    };
    return (
      <FormGroup label={t(`fields.${attr}` as const)} fieldId={id}>
        {multiline ? (
          <TextArea
            {...common}
            onChange={(_event, value) => setValue(attr, value)}
            autoResize
          />
        ) : (
          <TextInput
            {...common}
            onChange={(_event, value) => setValue(attr, value)}
          />
        )}
        {help && (
          <FormHelperText>
            <HelperText>
              <HelperTextItem id={`${id}-help`}>{help}</HelperTextItem>
            </HelperText>
          </FormHelperText>
        )}
      </FormGroup>
    );
  };

  return (
    <TabLayout
      id="topology-segment-settings"
      toolbarItems={toolbarItems}
      dataCy={DATA_CY}
    >
      {error && (
        <Alert
          variant="danger"
          isInline
          title={t("segment.modifyFailed")}
          data-cy="topology-segment-settings-error"
          className="pf-v6-u-mb-md"
        >
          {error}
        </Alert>
      )}
      <Form
        id="topology-segment-settings-form"
        isHorizontal
        onSubmit={(event) => {
          event.preventDefault();
          void onSave();
        }}
      >
        <TitleLayout
          id="topology-segment-details"
          headingLevel="h2"
          text={t("segment.detailsTitle")}
        />
        {readOnlyField("cn", t("fields.segmentName"), segment.cn)}
        {readOnlyField(
          "leftnode",
          t("fields.leftNode"),
          segment.iparepltoposegmentleftnode
        )}
        {readOnlyField(
          "rightnode",
          t("fields.rightNode"),
          segment.iparepltoposegmentrightnode
        )}
        {readOnlyField(
          "direction",
          t("fields.direction"),
          directionLabel(segment.iparepltoposegmentdirection)
        )}

        <TitleLayout
          id="topology-segment-replication"
          headingLevel="h2"
          text={t("segment.replicationTitle")}
          className="pf-v6-u-mt-lg"
        />
        {readOnlyField(
          "enabled",
          t("fields.nsds5replicaenabled"),
          segment.nsds5replicaenabled === "off"
            ? t("common:labels.disabled")
            : t("common:labels.enabled")
        )}
        <FormGroup
          label={t("fields.nsds5replicatimeout")}
          fieldId="topology-segment-nsds5replicatimeout"
        >
          <TextInput
            id="topology-segment-nsds5replicatimeout"
            data-cy={`${DATA_CY}-textbox-nsds5replicatimeout`}
            type="number"
            min={0}
            value={valueOf("nsds5replicatimeout")}
            onChange={(_event, value) => setValue("nsds5replicatimeout", value)}
            readOnlyVariant={
              writable("nsds5replicatimeout") ? undefined : "plain"
            }
            validated={isTimeoutValid ? "default" : "error"}
            aria-describedby="topology-segment-nsds5replicatimeout-help"
          />
          <FormHelperText>
            <HelperText>
              <HelperTextItem
                id="topology-segment-nsds5replicatimeout-help"
                variant={isTimeoutValid ? "default" : "error"}
              >
                {isTimeoutValid
                  ? t("segment.timeoutHelp")
                  : t("addSegment.errors.timeout")}
              </HelperTextItem>
            </HelperText>
          </FormHelperText>
        </FormGroup>
        {textField("nsds5replicastripattrs", false, t("segment.stripHelp"))}
        {textField(
          "nsds5replicatedattributelist",
          true,
          t("segment.replattrsHelp")
        )}
        {textField(
          "nsds5replicatedattributelisttotal",
          true,
          t("segment.replattrsTotalHelp")
        )}
      </Form>
      <ReinitializeSegmentModal
        isOpen={isReinitOpen}
        onClose={() => setIsReinitOpen(false)}
        segment={segment}
      />
      <DeleteTopologySegmentsModal
        isOpen={isDeleteOpen}
        onClose={() => setIsDeleteOpen(false)}
        segments={[{ suffix: segment.suffix, cn: segment.cn }]}
        onDeleted={props.onDeleted}
      />
    </TabLayout>
  );
};

export default TopologySegmentSettings;
