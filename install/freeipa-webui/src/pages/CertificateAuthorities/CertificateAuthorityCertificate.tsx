import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  ClipboardCopy,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Flex,
  Label,
} from "@patternfly/react-core";
import { DownloadIcon } from "@patternfly/react-icons";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  CertificateAuthority,
  derToPem,
  downloadTextFile,
  parseCertificate,
  safeFileName,
  sha256Fingerprint,
} from "src/utils/casProfilesUtils";

const DATA_CY = "certificate-authorities-tab-certificate";

interface Props {
  ca: CertificateAuthority;
  /** Server messages of ca_show (certificate not available yet, ...). */
  messages: string[];
  isFetching: boolean;
  onRefresh: () => void;
}

const useFingerprint = (b64: string | undefined) => {
  const [result, setResult] = React.useState<{ b64: string; value?: string }>();
  React.useEffect(() => {
    let active = true;
    if (b64) {
      sha256Fingerprint(b64).then((value) => {
        if (active) setResult({ b64, value });
      });
    }
    return () => {
      active = false;
    };
  }, [b64]);
  return result !== undefined && result.b64 === b64 ? result.value : undefined;
};

/** Subject, issuer, validity, serial number and fingerprint of a certificate. */
const CertificateSummaryList = (props: { b64: string; dataCy: string }) => {
  const { t, language } = useTranslation("cas-profiles");
  const summary = React.useMemo(() => parseCertificate(props.b64), [props.b64]);
  const fingerprint = useFingerprint(props.b64);
  const formatDate = (date: Date | undefined) =>
    date ? date.toLocaleString(language) : "";

  const item = (key: string, term: string, value: React.ReactNode) => (
    <DescriptionListGroup key={key}>
      <DescriptionListTerm>{term}</DescriptionListTerm>
      <DescriptionListDescription data-cy={`${props.dataCy}-${key}`}>
        {value}
      </DescriptionListDescription>
    </DescriptionListGroup>
  );

  return (
    <DescriptionList isHorizontal isCompact>
      {summary && item("subject", t("ca.certificate.subject"), summary.subject)}
      {summary && item("issuer", t("ca.certificate.issuer"), summary.issuer)}
      {summary &&
        item(
          "validity",
          t("ca.certificate.validity"),
          t("ca.certificate.validityRange", {
            from: formatDate(summary.notBefore),
            to: formatDate(summary.notAfter),
          })
        )}
      {summary &&
        item(
          "serial",
          t("ca.certificate.serialNumber"),
          <code>{summary.serialNumber}</code>
        )}
      {fingerprint &&
        item(
          "fingerprint",
          t("ca.certificate.fingerprint"),
          <code className="pf-v6-u-text-break-word">{fingerprint}</code>
        )}
    </DescriptionList>
  );
};

/**
 * The CA certificate and its chain (ca_show --all), to inspect, copy and
 * download as PEM.
 */
const CertificateAuthorityCertificate = (props: Props) => {
  const { t } = useTranslation("cas-profiles");
  const { ca } = props;
  const fileBase = safeFileName(ca.cn);
  const pem = ca.certificate ? derToPem(ca.certificate) : "";
  const chainPem = ca.certificateChain.map(derToPem).join("");

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-refresh`}
          variant="secondary"
          onClick={props.onRefresh}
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
          data-cy={`${DATA_CY}-button-download-certificate`}
          variant="secondary"
          icon={<DownloadIcon />}
          isDisabled={!ca.certificate}
          onClick={() =>
            downloadTextFile(`${fileBase}.pem`, pem, "application/x-pem-file")
          }
        >
          {t("ca.certificate.downloadCertificate")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          data-cy={`${DATA_CY}-button-download-chain`}
          variant="secondary"
          icon={<DownloadIcon />}
          isDisabled={ca.certificateChain.length === 0}
          onClick={() =>
            downloadTextFile(
              `${fileBase}-chain.pem`,
              chainPem,
              "application/x-pem-file"
            )
          }
        >
          {t("ca.certificate.downloadChain")}
        </Button>
      ),
    },
  ];

  return (
    <TabLayout id="ca-certificate" toolbarItems={toolbarItems}>
      <Flex
        direction={{ default: "column" }}
        className="pf-v6-u-mt-sm pf-v6-u-mb-lg pf-v6-u-mr-xl"
      >
        {props.messages.map((message) => (
          <Alert
            key={message}
            isInline
            variant="warning"
            title={message}
            data-cy={`${DATA_CY}-message`}
          />
        ))}
        <Card isPlain data-cy={`${DATA_CY}-card-certificate`}>
          <CardHeader>
            <CardTitle component="h2">{t("ca.certificate.title")}</CardTitle>
          </CardHeader>
          <CardBody>
            {ca.certificate ? (
              <>
                <CertificateSummaryList
                  b64={ca.certificate}
                  dataCy={`${DATA_CY}-certificate`}
                />
                <ClipboardCopy
                  className="pf-v6-u-mt-md"
                  isCode
                  isReadOnly
                  variant="expansion"
                  hoverTip={t("common:actions.copy")}
                  clickTip={t("ca.certificate.copied")}
                  textAriaLabel={t("ca.certificate.pem")}
                  toggleAriaLabel={t("ca.certificate.showPem")}
                  data-cy={`${DATA_CY}-pem`}
                >
                  {pem}
                </ClipboardCopy>
              </>
            ) : (
              <Alert
                isInline
                isPlain
                variant="info"
                title={t("ca.certificate.notAvailable")}
              />
            )}
          </CardBody>
        </Card>
        <Card isPlain data-cy={`${DATA_CY}-card-chain`}>
          <CardHeader>
            <CardTitle component="h2">
              {t("ca.certificate.chainTitle")}{" "}
              <Label isCompact data-cy={`${DATA_CY}-chain-count`}>
                {t("ca.certificate.chainCount", {
                  count: ca.certificateChain.length,
                })}
              </Label>
            </CardTitle>
          </CardHeader>
          <CardBody>
            {ca.certificateChain.length === 0 ? (
              <Alert
                isInline
                isPlain
                variant="info"
                title={t("ca.certificate.chainNotAvailable")}
              />
            ) : (
              ca.certificateChain.map((b64, idx) => (
                <Card
                  key={b64}
                  isCompact
                  className="pf-v6-u-mb-sm"
                  data-cy={`${DATA_CY}-chain-${idx}`}
                >
                  <CardHeader>
                    <CardTitle component="h3">
                      {t("ca.certificate.chainItem", { index: idx + 1 })}
                    </CardTitle>
                  </CardHeader>
                  <CardBody>
                    <CertificateSummaryList
                      b64={b64}
                      dataCy={`${DATA_CY}-chain-${idx}`}
                    />
                  </CardBody>
                </Card>
              ))
            )}
          </CardBody>
        </Card>
      </Flex>
    </TabLayout>
  );
};

export default CertificateAuthorityCertificate;
