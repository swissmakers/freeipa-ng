import React from "react";
// PatternFly
import { Button } from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { DownloadIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  downloadFile,
  formatDate,
  parseCertificateSummary,
  toPem,
} from "src/utils/certificateUtils";

interface CertificateChainProps {
  /** Base64 DER certificates, the certificate itself first. */
  chain: string[];
  serialNumber: string;
}

/**
 * Certificate chain returned by cert_show --chain: subject, issuer and
 * expiry of each certificate (read from the DER data) with a download per
 * certificate.
 */
const CertificateChain = (props: CertificateChainProps) => {
  const { t, language } = useTranslation("certificates");
  const entries = React.useMemo(
    () =>
      props.chain.map((der) => ({
        der,
        summary: parseCertificateSummary(der),
      })),
    [props.chain]
  );

  return (
    <Table
      aria-label={t("details.chainLabel")}
      variant="compact"
      data-cy="certificate-details-chain"
    >
      <Thead>
        <Tr>
          <Th modifier="fitContent">{t("details.chainPosition")}</Th>
          <Th>{t("details.chainSubject")}</Th>
          <Th>{t("details.chainIssuer")}</Th>
          <Th modifier="nowrap">{t("details.chainValidity")}</Th>
          <Th screenReaderText={t("common:labels.actions")} />
        </Tr>
      </Thead>
      <Tbody>
        {entries.map(({ der, summary }, index) => (
          <Tr key={der} data-cy={`certificate-details-chain-${index}`}>
            <Td dataLabel={t("details.chainPosition")}>
              {index === 0 ? t("details.chainThis") : index + 1}
            </Td>
            <Td dataLabel={t("details.chainSubject")} modifier="breakWord">
              {summary ? summary.subject : t("details.chainUnreadable")}
            </Td>
            <Td dataLabel={t("details.chainIssuer")} modifier="breakWord">
              {summary?.issuer ?? ""}
            </Td>
            <Td dataLabel={t("details.chainValidity")} modifier="nowrap">
              {formatDate(summary?.notAfter, language)}
            </Td>
            <Td isActionCell>
              <Button
                variant="plain"
                data-cy={`certificate-details-chain-download-${index}`}
                aria-label={t("details.chainDownload", {
                  position: index + 1,
                })}
                icon={<DownloadIcon />}
                onClick={() =>
                  downloadFile(
                    `certificate-${props.serialNumber}-chain-${index + 1}.pem`,
                    toPem(der) + "\n",
                    "application/x-pem-file"
                  )
                }
              />
            </Td>
          </Tr>
        ))}
      </Tbody>
    </Table>
  );
};

export default CertificateChain;
