import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import {
  useTopologyServerFindQuery,
  useTopologyServerModMutation,
} from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  DEFAULT_SERVICE_WEIGHT,
  isValidServiceWeight,
  MAX_SERVICE_WEIGHT,
} from "src/utils/topologyServersUtils";
// Components
import { alertMessages } from "./messageAlerts";

interface AddLocationServerModalProps {
  location: string;
  onClose: () => void;
}

/**
 * Add an IPA server to a location (legacy location_server_adder_dialog:
 * `server_mod <server> --location=<location> [--service-weight=N]`), the
 * server list excludes servers already in the location. Mount it only
 * while open.
 */
const AddLocationServerModal = (props: AddLocationServerModalProps) => {
  const { t } = useTranslation("topology-servers");
  const dispatch = useAppDispatch();
  const { sizeLimit } = useSearchSizeLimit();
  const serversQuery = useTopologyServerFindQuery({
    notInLocation: props.location,
    sizeLimit,
  });
  const [modServer, { isLoading }] = useTopologyServerModMutation();

  const candidates = (serversQuery.data?.servers ?? []).map((s) => s.cn);
  const [server, setServer] = React.useState("");
  const [weight, setWeight] = React.useState("");
  const [error, setError] = React.useState<string | undefined>();
  const weightValid = isValidServiceWeight(weight);

  const onAdd = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (server === "" || !weightValid) return;
    setError(undefined);
    modServer({
      cn: server,
      location: props.location,
      weight: weight === "" ? undefined : weight,
    }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "add-location-server-success",
          title: t("location.serverAdded", {
            server,
            location: props.location,
          }),
          variant: "success",
        })
      );
      alertMessages(dispatch, response.data.messages, "add-location-server");
      props.onClose();
    });
  };

  return (
    <Modal
      variant="small"
      isOpen
      onClose={props.onClose}
      aria-labelledby="add-location-server-modal-title"
      data-cy="add-location-server-modal"
    >
      <ModalHeader
        title={t("location.addServerTitle", { name: props.location })}
        labelId="add-location-server-modal-title"
      />
      <ModalBody>
        <Form id="add-location-server-form" onSubmit={onAdd}>
          <FormGroup
            label={t("location.fields.server")}
            fieldId="add-location-server-server"
            isRequired
          >
            <FormSelect
              id="add-location-server-server"
              data-cy="add-location-server-modal-select-server"
              value={server}
              onChange={(_e, value) => setServer(value)}
              isDisabled={serversQuery.isFetching}
            >
              <FormSelectOption
                value=""
                label={t("location.selectServer")}
                isPlaceholder
              />
              {candidates.map((name) => (
                <FormSelectOption key={name} value={name} label={name} />
              ))}
            </FormSelect>
            {serversQuery.isSuccess && candidates.length === 0 && (
              <FormHelperText>
                <HelperText>
                  <HelperTextItem data-cy="add-location-server-modal-no-servers">
                    {t("location.noCandidates")}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            )}
          </FormGroup>
          <FormGroup
            label={t("server.fields.weight")}
            fieldId="add-location-server-weight"
          >
            <TextInput
              id="add-location-server-weight"
              data-cy="add-location-server-modal-textbox-weight"
              type="number"
              min={0}
              max={MAX_SERVICE_WEIGHT}
              value={weight}
              placeholder={String(DEFAULT_SERVICE_WEIGHT)}
              validated={weightValid ? "default" : "error"}
              onChange={(_e, value) => setWeight(value)}
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem variant={weightValid ? "default" : "error"}>
                  {weightValid
                    ? t("server.weightHelp", {
                        default: DEFAULT_SERVICE_WEIGHT,
                        max: MAX_SERVICE_WEIGHT,
                      })
                    : t("server.weightInvalid", { max: MAX_SERVICE_WEIGHT })}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          {serversQuery.isError && (
            <Alert variant="danger" isInline title={t("servers.loadError")}>
              {describeError(serversQuery.error)}
            </Alert>
          )}
          {error && (
            <Alert
              variant="danger"
              isInline
              title={t("location.addServerFailed")}
              data-cy="add-location-server-modal-error"
            >
              {error}
            </Alert>
          )}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form="add-location-server-form"
          data-cy="modal-button-add"
          isLoading={isLoading}
          isDisabled={server === "" || !weightValid || isLoading}
        >
          {t("common:actions.add")}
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

export default AddLocationServerModal;
