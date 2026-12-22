import React from "react";
// PatternFly
import { Label } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  certStatusKey,
  certStatusVariant,
  revocationReasonKey,
} from "src/utils/certificateUtils";

interface CertificateStatusLabelProps {
  /** cert_find `status` (VALID, REVOKED, ...). */
  status?: string;
  /** Known revocation reason (cert_show), shown with revoked certificates. */
  revocationReason?: number;
  /** cert_show has no `status`, only `revoked`. */
  revoked?: boolean;
  dataCy?: string;
  compact?: boolean;
}

/** Status of a certificate as a coloured label (legacy status_widget). */
const CertificateStatusLabel = (props: CertificateStatusLabelProps) => {
  const { t } = useTranslation("certificates");
  const status =
    props.status ??
    (props.revoked === true
      ? "REVOKED"
      : props.revoked === false
        ? "VALID"
        : undefined);
  const reasonKey = revocationReasonKey(props.revocationReason);
  const text =
    status === "REVOKED" && reasonKey
      ? t("status.revokedWithReason", { reason: t(`reasons.${reasonKey}`) })
      : t(`status.${certStatusKey(status)}`);

  if (props.compact)
    return (
      <span className={"ipa-status " + certStatusKey(status)}>{text}</span>
    );
  return (
    <Label
      data-cy={props.dataCy}
      status={certStatusVariant(status)}
      variant="outline"
      isCompact
    >
      {text}
    </Label>
  );
};

export default CertificateStatusLabel;
