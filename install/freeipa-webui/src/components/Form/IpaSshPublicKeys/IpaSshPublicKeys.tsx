import React from "react";
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  MenuToggle,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { EllipsisHIcon, KeyIcon, PlusIcon } from "@patternfly/react-icons";
import { Modal } from "src/components/Localized/Modal";
import CopyButton from "src/components/CopyButton";
import { useTranslation } from "src/i18n";
import { Metadata } from "src/utils/datatypes/globalDataTypes";
import { getParamProperties } from "src/utils/ipaObjectUtils";
import { allValues, firstValue } from "src/utils/selfServiceUtils";
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
import { useSimpleMutCommandMutation } from "src/services/rpc";
import { describeError, getRpcError } from "src/services/rpcErrors";

export interface PropsToSshPublicKeysModal {
  dataCy: string;
  ipaObject: Record<string, unknown>;
  onChange: (ipaObject: Record<string, unknown>) => void;
  metadata: Metadata;
  onRefresh: () => void;
  from: "active-users" | "stage-users" | "preserved-users" | "hosts";
}

const keyInfo = (value: string, serverFingerprint?: string) => {
  const parts =
    /(?:^|\s)((?:ssh-|ecdsa-|sk-)\S+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$/.exec(
      value
    );
  const name = parts?.[1] ?? "SSH";
  const algorithm =
    name === "ssh-ed25519"
      ? "Ed25519"
      : name === "ssh-rsa"
        ? "RSA"
        : name.startsWith("ecdsa-")
          ? "ECDSA"
          : name;
  return {
    algorithm,
    comment: parts?.[3] ?? "",
    fingerprint: serverFingerprint?.split(" ")[0] ?? "",
  };
};

type Dialog = { mode: "add" } | { mode: "show" | "delete"; key: string };

const IpaSshPublicKeys = (props: PropsToSshPublicKeysModal) => {
  const { t } = useTranslation();
  const dispatch = useAppDispatch();
  const [update] = useSimpleMutCommandMutation();
  const objectName =
    props.from === "hosts"
      ? "host"
      : props.from === "stage-users"
        ? "stageuser"
        : "user";
  const id = firstValue(
    props.ipaObject[objectName === "host" ? "fqdn" : "uid"]
  );
  const { readOnly } = getParamProperties({
    name: "ipasshpubkey",
    ipaObject: props.ipaObject,
    metadata: props.metadata,
    objectName,
  });
  const writable = !readOnly && props.from !== "preserved-users";
  const saved = props.ipaObject.ipasshpubkey;
  const original = allValues(saved);
  const fingerprints = allValues(props.ipaObject.sshpubkeyfp);
  const [changed, setChanged] = React.useState<{
    source: unknown;
    keys: string[];
  }>();
  const keys =
    changed && changed.source === saved
      ? changed.keys
      : original.filter(Boolean);
  const [dialog, setDialog] = React.useState<Dialog>();
  const [menu, setMenu] = React.useState<string>();
  const [draft, setDraft] = React.useState("");
  const [pending, setPending] = React.useState(false);
  const info = (key: string) =>
    keyInfo(
      key,
      fingerprints.length === original.length
        ? fingerprints[original.indexOf(key)]
        : undefined
    );
  const selected = dialog && dialog.mode !== "add" ? dialog.key : "";
  const details = info(selected);
  const title =
    dialog?.mode === "add"
      ? t("ssh.add")
      : dialog?.mode === "delete"
        ? t("ssh.remove")
        : t("ssh.title");
  const close = () => {
    if (!pending) {
      setDialog(undefined);
      setDraft("");
    }
  };
  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!dialog || !writable || pending || dialog.mode === "show") return;
    const adding = dialog.mode === "add";
    const key = adding ? draft.trim() : selected;
    if (!key) return;
    setPending(true);
    try {
      const result = await update({
        method: objectName + "_mod",
        params: [
          [id],
          adding
            ? { addattr: "ipasshpubkey=" + key }
            : { delattr: "ipasshpubkey=" + key },
        ],
      });
      if (result.error || result.data?.error || !result.data?.result) {
        dispatch(
          addAlert({
            name: "ssh-key-error",
            title: describeError(result.error ?? getRpcError(result.data)),
            variant: "danger",
          })
        );
        if (!adding) setDialog(undefined);
        return;
      }
      setChanged({
        source: saved,
        keys: adding ? [...keys, key] : keys.filter((v) => v !== key),
      });
      dispatch(
        addAlert({
          name: "ssh-key-changed",
          title: t(adding ? "ssh.added" : "ssh.removed", { name: id }),
          variant: "success",
        })
      );
      setDraft("");
      setDialog(undefined);
      props.onRefresh();
    } finally {
      setPending(false);
    }
  };
  return (
    <div className="ipa-keys">
      <div className="ipa-key-tools">
        <span>
          {t("misc-config:user.ssh")} <small>{keys.length}</small>
        </span>
        {writable && (
          <Button
            data-cy={props.dataCy + "-button-add-ssh-public-key"}
            variant="secondary"
            size="sm"
            type="button"
            icon={<PlusIcon />}
            onClick={() => setDialog({ mode: "add" })}
          >
            {t("ssh.add")}
          </Button>
        )}
      </div>
      {!keys.length && <small>{t("ssh.empty")}</small>}
      {keys.map((key) => {
        const { algorithm, comment, fingerprint } = info(key);
        return (
          <div key={key} className="ipa-key-row">
            <KeyIcon />
            <div className="ipa-key-info">
              <strong>{algorithm}</strong> <span>{comment}</span>
              {fingerprint && (
                <code title={fingerprint}>
                  {fingerprint.slice(0, 17)}…{fingerprint.slice(-7)}
                </code>
              )}
            </div>
            <Button
              type="button"
              data-cy={props.dataCy + "-show-ssh-public-key"}
              variant="link"
              isInline
              onClick={() => setDialog({ mode: "show", key })}
            >
              {t("ssh.show")}
            </Button>
            <CopyButton value={key} label={t("ssh.copy")} />
            {writable && (
              <Dropdown
                data-cy="ssh-key-actions"
                isOpen={menu === key}
                onOpenChange={(open) => setMenu(open ? key : undefined)}
                popperProps={{ preventOverflow: true, position: "right" }}
                toggle={(ref) => (
                  <MenuToggle
                    ref={ref}
                    data-cy="ssh-key-toggle"
                    variant="plain"
                    aria-label={
                      t("labels.actions") + " " + algorithm + " " + comment
                    }
                    isExpanded={menu === key}
                    onClick={() => setMenu(menu === key ? undefined : key)}
                    icon={<EllipsisHIcon />}
                  />
                )}
              >
                <DropdownList>
                  <DropdownItem
                    data-cy={props.dataCy + "-remove-ssh-public-key"}
                    isDanger
                    onClick={() => {
                      setMenu(undefined);
                      setDialog({ mode: "delete", key });
                    }}
                  >
                    {t("actions.delete")}
                  </DropdownItem>
                </DropdownList>
              </Dropdown>
            )}
          </div>
        );
      })}
      {dialog && (
        <Modal
          className="ipa-key-modal"
          data-cy={
            dialog.mode === "delete"
              ? "remove-ssh-public-key-modal"
              : "ssh-public-key-modal"
          }
          variant="medium"
          isOpen
          aria-labelledby="ssh-key-title"
          onClose={close}
        >
          <ModalHeader title={title} labelId="ssh-key-title" description={id} />
          <ModalBody>
            {dialog.mode === "show" && (
              <dl className="ipa-key-details">
                <div>
                  <dt>{t("ssh.type")}</dt>
                  <dd>{details.algorithm}</dd>
                </div>
                {details.comment && (
                  <div>
                    <dt>{t("ssh.comment")}</dt>
                    <dd>{details.comment}</dd>
                  </div>
                )}
                {details.fingerprint && (
                  <div className="ipa-fingerprint">
                    <dt>{t("ssh.fingerprint")}</dt>
                    <dd>
                      <code>{details.fingerprint}</code>
                      <CopyButton
                        display="link"
                        value={details.fingerprint}
                        label={t("actions.copy")}
                      />
                    </dd>
                  </div>
                )}
              </dl>
            )}
            {dialog.mode === "delete" ? (
              <>
                <p>{t("ssh.confirm", { name: id })}</p>
                <pre className="ipa-key-value">{selected}</pre>
              </>
            ) : (
              <form id="set-ssh-public-key-form" onSubmit={submit}>
                <label htmlFor="ipasshpubkey">{t("ssh.title")}</label>
                <textarea
                  className="ipa-key-value"
                  data-cy="modal-textbox-ssh-public-key"
                  id="ipasshpubkey"
                  spellCheck={false}
                  rows={Math.max(
                    4,
                    Math.min(10, Math.ceil(selected.length / 83) + 1)
                  )}
                  value={selected || draft}
                  readOnly={dialog.mode === "show"}
                  onChange={(e) => setDraft(e.target.value)}
                />
              </form>
            )}
          </ModalBody>
          <ModalFooter>
            {dialog.mode === "show" && <small>{t("ssh.hint")}</small>}
            <Button
              type="button"
              data-cy="modal-button-cancel"
              variant="secondary"
              isDisabled={pending}
              onClick={close}
            >
              {dialog.mode === "show"
                ? t("actions.close")
                : t("actions.cancel")}
            </Button>
            {dialog.mode === "show" ? (
              <CopyButton
                display="primary"
                value={selected}
                label={t("ssh.copy")}
              />
            ) : (
              <Button
                data-cy={
                  dialog.mode === "add"
                    ? "modal-button-set"
                    : "modal-button-delete"
                }
                variant={dialog.mode === "add" ? "primary" : "danger"}
                type="button"
                onClick={submit}
                isLoading={pending}
                isDisabled={
                  !writable ||
                  pending ||
                  (dialog.mode === "add" && !draft.trim())
                }
              >
                {dialog.mode === "add" ? t("ssh.set") : t("actions.delete")}
              </Button>
            )}
          </ModalFooter>
        </Modal>
      )}
    </div>
  );
};
export default IpaSshPublicKeys;
