import React from "react";
// PatternFly
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Content,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Divider,
  Dropdown,
  DropdownItem,
  DropdownList,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  Label,
  MenuToggle,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Spinner,
  TextArea,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import { EllipsisVIcon } from "@patternfly/react-icons";
// Modals (shared certificate actions)
import RevokeCertificate from "src/components/modals/CertificateModals/RevokeCertificate";
import RemoveHoldCertificate from "src/components/modals/CertificateModals/RemoveHoldCertificate";
// Components
import ConfirmDialog from "./ConfirmDialog";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useIdOverrideCertificatesInfoQuery,
  useIdOverrideUserAddCertMutation,
  useIdOverrideUserRemoveCertMutation,
} from "src/services/rpcIdOverrides";
import { describeError } from "src/services/rpcErrors";
// Data types
import { Certificate } from "src/utils/datatypes/globalDataTypes";
// Utils
import { parseDn } from "src/utils/utils";
import { base64ToPem, certificateToBase64 } from "src/utils/entryFormUtils";

interface OverrideCertificatesProps {
  /** DOM id prefix. */
  id: string;
  idView: string;
  anchor: string;
  /** Certificates (base64 DER) of the override. */
  certificates: string[];
  readOnly: boolean;
  dataCy: string;
}

type OpenDialog =
  | { kind: "add" }
  | { kind: "view" | "get" | "revoke" | "removeHold" | "remove"; index: number }
  | undefined;

const certificateTitle = (info: Certificate | undefined) => {
  if (!info) return undefined;
  if (info.san_rfc822name && info.san_rfc822name.length > 0) {
    return info.san_rfc822name[0];
  }
  return parseDn(info.subject).cn || info.subject;
};

/** Issued by an IPA CA, not expired and not revoked (legacy rule). */
const canBeRevoked = (info: Certificate | undefined) =>
  info !== undefined &&
  info.cacn !== undefined &&
  !info.revoked &&
  new Date(info.valid_not_after) > new Date();

/** On hold (CRL reason 6). */
const canHoldBeRemoved = (info: Certificate | undefined) =>
  info !== undefined && info.revocation_reason === 6;

/**
 * Certificates of a user ID override (legacy `idviews_certs_widget`): list
 * with subject, serial number, issuer and validity (via `cert_find`), and
 * the actions view, get (PEM), download, revoke, remove hold, add
 * (`idoverrideuser_add_cert`) and remove (`idoverrideuser_remove_cert`).
 * Adding and removing take effect immediately.
 */
const OverrideCertificates = (props: OverrideCertificatesProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const dispatch = useAppDispatch();

  const infoQuery = useIdOverrideCertificatesInfoQuery(props.certificates, {
    skip: props.certificates.length === 0,
  });
  const infos =
    infoQuery.data && infoQuery.data.length === props.certificates.length
      ? infoQuery.data
      : [];
  const [addCert, { isLoading: isAdding }] = useIdOverrideUserAddCertMutation();
  const [removeCert, { isLoading: isRemoving }] =
    useIdOverrideUserRemoveCertMutation();

  const [dialog, setDialog] = React.useState<OpenDialog>();
  const [openKebab, setOpenKebab] = React.useState<number | undefined>();
  const [newCertificate, setNewCertificate] = React.useState("");
  const [addError, setAddError] = React.useState<string | undefined>();

  const selected = dialog && dialog.kind !== "add" ? dialog.index : -1;
  const selectedInfo = selected >= 0 ? infos[selected] : undefined;
  const selectedTitle =
    certificateTitle(selectedInfo) ??
    t("certificates.unnamed", { index: selected + 1 });

  const openAdd = () => {
    setNewCertificate("");
    setAddError(undefined);
    setDialog({ kind: "add" });
  };

  const onAdd = (event?: React.FormEvent) => {
    // the modal is portalled, but React events still bubble to the
    // settings form around this component
    event?.preventDefault();
    event?.stopPropagation();
    const certificate = certificateToBase64(newCertificate);
    if (certificate === "") {
      setAddError(t("certificates.invalid"));
      return;
    }
    addCert({
      idView: props.idView,
      anchor: props.anchor,
      certificates: [certificate],
    }).then((response) => {
      if ("error" in response) {
        setAddError(describeError(response.error));
        return;
      }
      dispatch(
        addAlert({
          name: "idoverride-add-certificate-success",
          title: t("certificates.added", { name: props.anchor }),
          variant: "success",
        })
      );
      setDialog(undefined);
    });
  };

  const onRemove = () => {
    if (selected < 0) return;
    removeCert({
      idView: props.idView,
      anchor: props.anchor,
      certificates: [props.certificates[selected]],
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "idoverride-remove-certificate-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
      } else {
        dispatch(
          addAlert({
            name: "idoverride-remove-certificate-success",
            title: t("certificates.removed", { name: props.anchor }),
            variant: "success",
          })
        );
      }
      setDialog(undefined);
    });
  };

  const onDownload = (index: number) => {
    const blob = new Blob([base64ToPem(props.certificates[index])], {
      type: "application/x-pem-file",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "certificate-" + (index + 1) + ".pem";
    link.click();
    // revoking right away can cancel the download in some browsers
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  const actions = (index: number) => {
    const info = infos[index];
    return [
      <DropdownItem
        key="view"
        data-cy={props.dataCy + "-view"}
        isDisabled={!info}
        onClick={() => setDialog({ kind: "view", index })}
      >
        {t("certificates.view")}
      </DropdownItem>,
      <DropdownItem
        key="get"
        data-cy={props.dataCy + "-get"}
        onClick={() => setDialog({ kind: "get", index })}
      >
        {t("certificates.get")}
      </DropdownItem>,
      <DropdownItem
        key="download"
        data-cy={props.dataCy + "-download"}
        onClick={() => onDownload(index)}
      >
        {t("certificates.download")}
      </DropdownItem>,
      <DropdownItem
        key="revoke"
        data-cy={props.dataCy + "-revoke"}
        isDisabled={props.readOnly || !canBeRevoked(info)}
        onClick={() => setDialog({ kind: "revoke", index })}
      >
        {t("certificates.revoke")}
      </DropdownItem>,
      <DropdownItem
        key="remove-hold"
        data-cy={props.dataCy + "-remove-hold"}
        isDisabled={props.readOnly || !canHoldBeRemoved(info)}
        onClick={() => setDialog({ kind: "removeHold", index })}
      >
        {t("certificates.removeHold")}
      </DropdownItem>,
      <Divider component="li" key="separator" />,
      <DropdownItem
        key="remove"
        data-cy={props.dataCy + "-remove"}
        isDisabled={props.readOnly}
        onClick={() => setDialog({ kind: "remove", index })}
      >
        {t("certificates.remove")}
      </DropdownItem>,
    ];
  };

  const details = (info: Certificate, full: boolean) => {
    const rows: [string, string | undefined][] = [
      [t("certificates.serial"), info.serial_number],
      [t("certificates.issuedBy"), parseDn(info.issuer).cn || info.issuer],
      [t("certificates.validFrom"), info.valid_not_before],
      [t("certificates.validTo"), info.valid_not_after],
    ];
    if (full) {
      rows.unshift([t("certificates.subject"), info.subject]);
      rows.splice(3, 0, [t("certificates.issuer"), info.issuer]);
      rows.push(
        [t("certificates.serialHex"), info.serial_number_hex],
        [t("certificates.sha1"), info.sha1_fingerprint],
        [t("certificates.sha256"), info.sha256_fingerprint],
        [t("certificates.status"), info.status]
      );
    }
    return (
      <DescriptionList isCompact isHorizontal>
        {rows
          .filter(([, value]) => value !== undefined && value !== "")
          .map(([term, value]) => (
            <DescriptionListGroup key={term}>
              <DescriptionListTerm>{term}</DescriptionListTerm>
              <DescriptionListDescription className="pf-v6-u-text-break-word">
                {value}
              </DescriptionListDescription>
            </DescriptionListGroup>
          ))}
      </DescriptionList>
    );
  };

  const certificateData =
    selected >= 0
      ? {
          certificate: { __base64__: props.certificates[selected] },
          certInfo: selectedInfo,
        }
      : undefined;

  return (
    <FormGroup label={t("certificates.label")} fieldId={props.id} role="group">
      <div id={props.id} data-cy={props.dataCy}>
        {props.certificates.length === 0 && (
          <Content component="small" data-cy={props.dataCy + "-empty"}>
            {t("certificates.empty")}
          </Content>
        )}
        {infoQuery.isFetching && props.certificates.length > 0 && (
          <Spinner size="md" aria-label={t("shared.loading")} />
        )}
        {props.certificates.map((certificate, index) => {
          const info = infos[index];
          const title =
            certificateTitle(info) ??
            t("certificates.unnamed", { index: index + 1 });
          return (
            <Card
              key={certificate}
              isCompact
              className="pf-v6-u-mb-sm"
              data-cy={props.dataCy + "-card-" + index}
            >
              <CardHeader
                actions={{
                  actions: (
                    <Dropdown
                      data-cy={props.dataCy + "-actions-" + index}
                      isOpen={openKebab === index}
                      onOpenChange={(open) =>
                        setOpenKebab(open ? index : undefined)
                      }
                      onSelect={() => setOpenKebab(undefined)}
                      popperProps={{ preventOverflow: true, position: "right" }}
                      toggle={(toggleRef) => (
                        <MenuToggle
                          ref={toggleRef}
                          variant="plain"
                          data-cy={props.dataCy + "-kebab-" + index}
                          aria-label={t("certificates.actionsLabel", {
                            name: title,
                          })}
                          isExpanded={openKebab === index}
                          onClick={() =>
                            setOpenKebab(
                              openKebab === index ? undefined : index
                            )
                          }
                          icon={<EllipsisVIcon />}
                        />
                      )}
                    >
                      <DropdownList>{actions(index)}</DropdownList>
                    </Dropdown>
                  ),
                }}
              >
                <CardTitle>
                  {title}
                  {info?.revoked && (
                    <Label color="red" isCompact className="pf-v6-u-ml-sm">
                      {t("certificates.revoked")}
                    </Label>
                  )}
                </CardTitle>
              </CardHeader>
              {info && <CardBody>{details(info, false)}</CardBody>}
            </Card>
          );
        })}
        <Button
          variant="secondary"
          size="sm"
          data-cy={props.dataCy + "-button-add"}
          isDisabled={props.readOnly}
          onClick={openAdd}
        >
          {t("certificates.add")}
        </Button>
      </div>

      {/* Add (paste PEM) */}
      <Modal
        variant="medium"
        isOpen={dialog?.kind === "add"}
        onClose={() => setDialog(undefined)}
        aria-labelledby={props.id + "-add-title"}
        data-cy="idoverride-add-certificate-modal"
      >
        <ModalHeader
          title={t("certificates.addTitle")}
          labelId={props.id + "-add-title"}
        />
        <ModalBody>
          <Form id={props.id + "-add-form"} onSubmit={onAdd}>
            <FormGroup
              label={t("certificates.pemLabel")}
              fieldId={props.id + "-add-textarea"}
              isRequired
            >
              <TextArea
                id={props.id + "-add-textarea"}
                data-cy="modal-textbox-certificate"
                value={newCertificate}
                onChange={(_event, value) => {
                  setNewCertificate(value);
                  setAddError(undefined);
                }}
                validated={addError ? "error" : "default"}
                aria-describedby={props.id + "-add-helper"}
                resizeOrientation="vertical"
                rows={12}
              />
              <FormHelperText>
                <HelperText id={props.id + "-add-helper"}>
                  <HelperTextItem variant={addError ? "error" : "default"}>
                    {addError ?? t("certificates.pemHelp")}
                  </HelperTextItem>
                </HelperText>
              </FormHelperText>
            </FormGroup>
          </Form>
        </ModalBody>
        <ModalFooter>
          <Button
            data-cy="modal-button-add"
            variant="primary"
            type="submit"
            form={props.id + "-add-form"}
            isDisabled={newCertificate.trim() === "" || isAdding}
            isLoading={isAdding}
          >
            {t("common:actions.add")}
          </Button>
          <Button
            data-cy="modal-button-cancel"
            variant="link"
            onClick={() => setDialog(undefined)}
          >
            {t("common:actions.cancel")}
          </Button>
        </ModalFooter>
      </Modal>

      {/* View / get */}
      <Modal
        variant="medium"
        isOpen={dialog?.kind === "view" || dialog?.kind === "get"}
        onClose={() => setDialog(undefined)}
        aria-labelledby={props.id + "-show-title"}
        data-cy="idoverride-certificate-modal"
      >
        <ModalHeader
          title={t("certificates.certificateFor", { name: selectedTitle })}
          labelId={props.id + "-show-title"}
        />
        <ModalBody>
          {dialog?.kind === "view" &&
            selectedInfo &&
            details(selectedInfo, true)}
          {dialog?.kind === "get" && (
            <TextArea
              aria-label={t("certificates.pemLabel")}
              data-cy="modal-textbox-certificate-pem"
              value={base64ToPem(props.certificates[selected] ?? "")}
              readOnlyVariant="default"
              resizeOrientation="vertical"
              rows={14}
              className="pf-v6-u-font-family-monospace"
            />
          )}
        </ModalBody>
        <ModalFooter>
          <Button
            data-cy="modal-button-close"
            variant="primary"
            onClick={() => setDialog(undefined)}
          >
            {t("common:actions.close")}
          </Button>
        </ModalFooter>
      </Modal>

      <ConfirmDialog
        isOpen={dialog?.kind === "remove"}
        title={t("certificates.removeTitle")}
        message={
          selectedInfo
            ? t("certificates.removeQuestion", {
                serial: selectedInfo.serial_number,
                name: props.anchor,
              })
            : t("certificates.removeQuestionUnknown", { name: props.anchor })
        }
        confirmLabel={t("common:actions.remove")}
        onConfirm={onRemove}
        onClose={() => setDialog(undefined)}
        isBusy={isRemoving}
        dataCy="idoverride-remove-certificate-modal"
      />
      {certificateData && (
        <>
          <RevokeCertificate
            certificate={certificateData}
            isOpen={dialog?.kind === "revoke"}
            onClose={() => setDialog(undefined)}
            onRefresh={() => infoQuery.refetch()}
          />
          <RemoveHoldCertificate
            certificate={certificateData}
            isOpen={dialog?.kind === "removeHold"}
            onClose={() => setDialog(undefined)}
            onRefresh={() => infoQuery.refetch()}
          />
        </>
      )}
    </FormGroup>
  );
};

export default OverrideCertificates;
