/**
 * Verify the replication topology of suffixes (`topologysuffix_verify`):
 * disconnected servers and servers with more replication agreements than
 * recommended. Same messages as `ipa topologysuffix-verify`.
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
  Spinner,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useTopologySuffixVerifyMutation } from "src/services/rpcTopology";
import { describeError } from "src/services/rpcErrors";
// Utils
import { TopologyVerifyResult } from "src/utils/topologyUtils";

interface VerifyTopologyModalProps {
  isOpen: boolean;
  onClose: () => void;
  /** Suffixes to verify (one result each). */
  suffixes: string[];
}

const VerifyResult = ({ result }: { result: TopologyVerifyResult }) => {
  const { t } = useTranslation("topology-replication");
  const dataCy = `verify-topology-result-${result.suffix}`;

  if (result.error) {
    return (
      <Alert
        variant="danger"
        isInline
        title={t("verify.failed", { suffix: result.suffix })}
        data-cy={dataCy}
        data-status="error"
      >
        {result.error}
      </Alert>
    );
  }
  if (result.inOrder) {
    return (
      <Alert
        variant="success"
        isInline
        title={t("verify.inOrder", { suffix: result.suffix })}
        data-cy={dataCy}
        data-status="in-order"
      />
    );
  }
  return (
    <Alert
      variant="danger"
      isInline
      title={t("verify.notInOrder", { suffix: result.suffix })}
      data-cy={dataCy}
      data-status="errors"
    >
      {result.connectErrors.length > 0 && (
        <>
          <Content component="h4">{t("verify.disconnected")}</Content>
          <List>
            {result.connectErrors.map((err) => (
              <ListItem key={err.server}>
                {t("verify.cannotContact", {
                  server: err.server,
                  servers: err.unreachable.join(", "),
                })}
              </ListItem>
            ))}
          </List>
        </>
      )}
      {result.maxAgreementsErrors.length > 0 && (
        <>
          <Content component="h4">{t("verify.tooManyAgreements")}</Content>
          <Content component="p">
            {t("verify.maxAgreements", { max: result.maxAgreements })}
          </Content>
          <List>
            {result.maxAgreementsErrors.map((err) => (
              <ListItem key={err.server}>
                {t("verify.agreementsOf", {
                  server: err.server,
                  count: err.replicas.length,
                  servers: err.replicas.join(", "),
                })}
              </ListItem>
            ))}
          </List>
        </>
      )}
    </Alert>
  );
};

const VerifyTopologyDialog = (props: VerifyTopologyModalProps) => {
  const { t } = useTranslation("topology-replication");
  const [verify, { data, error, isLoading }] =
    useTopologySuffixVerifyMutation();
  const suffixes = props.suffixes.join("\n");

  React.useEffect(() => {
    if (suffixes !== "") void verify(suffixes.split("\n"));
  }, [verify, suffixes]);

  return (
    <Modal
      variant="medium"
      isOpen
      onClose={props.onClose}
      data-cy="verify-topology-modal"
      aria-labelledby="verify-topology-modal-title"
    >
      <ModalHeader
        title={t("verify.title")}
        labelId="verify-topology-modal-title"
        description={t("verify.description")}
      />
      <ModalBody aria-live="polite" aria-busy={isLoading}>
        {isLoading && <Spinner size="lg" aria-label={t("verify.running")} />}
        {error && (
          <Alert
            variant="danger"
            isInline
            title={t("verify.requestFailed")}
            data-cy="verify-topology-modal-error"
          >
            {describeError(error)}
          </Alert>
        )}
        {!isLoading &&
          data?.map((result) => (
            <div key={result.suffix} className="pf-v6-u-mb-md">
              <VerifyResult result={result} />
            </div>
          ))}
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-verify-again"
          variant="secondary"
          onClick={() => void verify(props.suffixes)}
          isDisabled={isLoading}
        >
          {t("verify.again")}
        </Button>
        <Button
          data-cy="modal-button-close"
          variant="link"
          onClick={props.onClose}
        >
          {t("common:actions.close")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

const VerifyTopologyModal = (props: VerifyTopologyModalProps) =>
  props.isOpen ? <VerifyTopologyDialog {...props} /> : null;

export default VerifyTopologyModal;
