import React from "react";
// PatternFly
import {
  Alert,
  Button,
  CodeBlock,
  CodeBlockCode,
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
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import {
  ConncheckResult,
  useTopologyServerConncheckMutation,
  useTopologyServerFindQuery,
} from "src/services/rpcTopologyServers";
import { describeError } from "src/services/rpcErrors";

interface ConncheckModalProps {
  /** Host name of the server answering the API (env.host). */
  localHost: string;
  /** Preselected remote server. */
  remoteServer: string;
  onClose: () => void;
}

/**
 * Connection check between the IPA server the UI talks to and another IPA
 * server (`server_conncheck`, the check ipa-replica-install runs). The
 * server only runs it for its own host name. Mount it only while open.
 */
const ConncheckModal = (props: ConncheckModalProps) => {
  const { t } = useTranslation("topology-servers");
  const { sizeLimit } = useSearchSizeLimit();
  const serversQuery = useTopologyServerFindQuery({ sizeLimit });
  const [conncheck, { isLoading }] = useTopologyServerConncheckMutation();

  const [remote, setRemote] = React.useState(props.remoteServer);
  const [result, setResult] = React.useState<ConncheckResult | undefined>();
  const [error, setError] = React.useState<string | undefined>();

  const serverNames = Array.from(
    new Set([
      props.remoteServer,
      ...(serversQuery.data?.servers ?? []).map((s) => s.cn),
    ])
  ).filter((name) => name !== "");

  const onCheck = (event?: React.FormEvent) => {
    event?.preventDefault();
    setResult(undefined);
    setError(undefined);
    conncheck({ cn: props.localHost, remoteCn: remote }).then((response) => {
      if ("error" in response) {
        setError(describeError(response.error));
      } else {
        setResult(response.data);
      }
    });
  };

  return (
    <Modal
      variant="medium"
      isOpen
      onClose={props.onClose}
      aria-labelledby="conncheck-modal-title"
      data-cy="conncheck-modal"
    >
      <ModalHeader
        title={t("conncheck.title")}
        description={t("conncheck.description")}
        labelId="conncheck-modal-title"
      />
      <ModalBody>
        <Form id="conncheck-form" onSubmit={onCheck} isHorizontal>
          <FormGroup label={t("conncheck.from")} fieldId="conncheck-from">
            <TextInput
              id="conncheck-from"
              data-cy="conncheck-modal-textbox-from"
              value={props.localHost}
              readOnlyVariant="default"
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem>{t("conncheck.fromHelp")}</HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("conncheck.to")}
            fieldId="conncheck-to"
            isRequired
          >
            <FormSelect
              id="conncheck-to"
              data-cy="conncheck-modal-select-to"
              value={remote}
              onChange={(_e, value) => setRemote(value)}
              isDisabled={isLoading}
            >
              {serverNames.map((name) => (
                <FormSelectOption key={name} value={name} label={name} />
              ))}
            </FormSelect>
          </FormGroup>
        </Form>
        {isLoading && (
          <Alert
            variant="info"
            isInline
            isPlain
            title={t("conncheck.running")}
            className="pf-v6-u-mt-md"
          />
        )}
        {error && (
          <Alert
            variant="danger"
            isInline
            title={t("conncheck.error")}
            data-cy="conncheck-modal-error"
            className="pf-v6-u-mt-md"
          >
            {error}
          </Alert>
        )}
        {result && (
          <>
            <Alert
              variant={result.ok ? "success" : "danger"}
              isInline
              title={
                result.ok
                  ? t("conncheck.succeeded", { name: remote })
                  : t("conncheck.failed", { name: remote })
              }
              data-cy={
                result.ok
                  ? "conncheck-modal-result-ok"
                  : "conncheck-modal-result-failed"
              }
              className="pf-v6-u-mt-md"
            />
            {result.lines.length > 0 && (
              <CodeBlock
                className="pf-v6-u-mt-md"
                aria-label={t("conncheck.output")}
                data-cy="conncheck-modal-output"
              >
                <CodeBlockCode>{result.lines.join("\n")}</CodeBlockCode>
              </CodeBlock>
            )}
          </>
        )}
      </ModalBody>
      <ModalFooter>
        <Button
          variant="primary"
          type="submit"
          form="conncheck-form"
          data-cy="modal-button-check"
          isLoading={isLoading}
          isDisabled={isLoading || remote === "" || props.localHost === ""}
        >
          {t("conncheck.check")}
        </Button>
        <Button
          variant="link"
          onClick={props.onClose}
          data-cy="modal-button-close"
        >
          {t("common:actions.close")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default ConncheckModal;
