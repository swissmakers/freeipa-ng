import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  CodeBlock,
  CodeBlockAction,
  CodeBlockCode,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Dropdown,
  DropdownItem,
  DropdownList,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  Flex,
  FlexItem,
  Grid,
  GridItem,
  List,
  ListItem,
  MenuToggle,
  MenuToggleElement,
  PageSection,
  Spinner,
  Tooltip,
} from "@patternfly/react-core";
import { CopyIcon, SearchIcon } from "@patternfly/react-icons";
// Router
import { Link, useSearchParams } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Layouts
import BreadCrumb, {
  BreadCrumbItem,
} from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
// RPC
import {
  CertificateDetails as CertificateData,
  SanAttribute,
  useCertShowQuery,
} from "src/services/rpcCertificates";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
} from "src/services/rpcErrors";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import {
  base64ToBytes,
  CERTIFICATE_HOLD,
  certificateUrl,
  downloadFile,
  formatIpaDate,
  parseIpaDate,
  revocationReasonKey,
  toPem,
} from "src/utils/certificateUtils";
// Components
import CertificateStatusLabel from "./CertificateStatusLabel";
import CertificateChain from "./CertificateChain";
import CertificatesToolbar, { CertToolbarItem } from "./CertificatesToolbar";
// Modals
import RevokeCertificateModal from "./modals/RevokeCertificateModal";
import RemoveHoldModal from "./modals/RemoveHoldModal";

const PATHNAME = "certificates";

type SerialParams = { serial: string };

const ownerLinks = {
  user: (uid: string) => `/active-users/${encodeURIComponent(uid)}`,
  host: (fqdn: string) => `/hosts/${encodeURIComponent(fqdn)}`,
  // the services pages expect a double encoded principal
  service: (principal: string) =>
    `/services/${encodeURIComponent(encodeURIComponent(principal))}`,
};

/**
 * Details of one certificate (legacy cert details facet: serial number (dec,
 * hex), issuing CA, subject, issuer, validity, fingerprints, revocation
 * reason and the PEM text; actions revoke, remove hold and download), plus
 * subject alternative names, owners and the certificate chain.
 * Route: /certificates/:serial?cacn=<CA>
 */
const CertificateDetails = () => {
  const { t, language } = useTranslation("certificates");
  const dispatch = useAppDispatch();
  const { serial } = useSafeParams<SerialParams>(["serial"]);
  const [params] = useSearchParams();
  const cacn = params.get("cacn") || undefined;
  useUpdateRoute({ pathname: PATHNAME, noBreadcrumb: true });

  const query = useCertShowQuery({ serialNumber: serial, cacn });
  const cert = query.data;
  const expires = parseIpaDate(cert?.validNotAfter);
  const starts = parseIpaDate(cert?.validNotBefore);
  const status =
    expires && expires.getTime() < Date.now()
      ? cert?.revoked
        ? "REVOKED_EXPIRED"
        : "EXPIRED"
      : starts && starts.getTime() > Date.now() && !cert?.revoked
        ? "INVALID"
        : cert?.status;

  const [isDownloadOpen, setIsDownloadOpen] = React.useState(false);
  const [showRevoke, setShowRevoke] = React.useState(false);
  const [showRemoveHold, setShowRemoveHold] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t("nav:items.certificates"), url: "/" + PATHNAME },
      {
        name: serial,
        url: certificateUrl(serial, cacn),
        isActive: true,
      },
    ],
    [t, serial, cacn]
  );

  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [dispatch, breadcrumbItems]);

  const header = (
    <PageSection hasBodyWrapper={false}>
      <BreadCrumb className="pf-v6-u-mb-sm" breadcrumbItems={breadcrumbItems} />
      <Flex alignItems={{ default: "alignItemsCenter" }}>
        <FlexItem>
          <TitleLayout
            id="certificate-details-title"
            headingLevel="h1"
            preText={t("details.titlePrefix")}
            text={serial}
          />
        </FlexItem>
        {cert && (
          <FlexItem>
            <CertificateStatusLabel
              dataCy="certificate-details-status"
              status={status}
              revoked={cert.revoked}
              revocationReason={cert.revocationReason}
            />
          </FlexItem>
        )}
      </Flex>
    </PageSection>
  );

  if (query.isLoading) {
    return (
      <>
        {header}
        <PageSection hasBodyWrapper={false}>
          <Spinner aria-label={t("common:labels.loading")} />
        </PageSection>
      </>
    );
  }

  if (!cert) {
    const notFound =
      getRpcError(query.error)?.code === IPA_ERROR_CODES.NOT_FOUND;
    return (
      <>
        {header}
        <PageSection hasBodyWrapper={false}>
          {notFound ? (
            <EmptyState
              headingLevel="h2"
              icon={SearchIcon}
              titleText={t("details.notFoundTitle")}
              data-cy="certificate-details-not-found"
            >
              <EmptyStateBody>{describeError(query.error)}</EmptyStateBody>
              <EmptyStateFooter>
                <EmptyStateActions>
                  <Link to={"/" + PATHNAME}>{t("details.backToList")}</Link>
                </EmptyStateActions>
              </EmptyStateFooter>
            </EmptyState>
          ) : (
            <Alert
              isInline
              variant="danger"
              title={t("details.loadError")}
              data-cy="certificate-details-error"
              actionLinks={
                <Button
                  data-cy="certificate-details-button-retry"
                  variant="link"
                  isInline
                  onClick={() => query.refetch()}
                >
                  {t("common:actions.retry")}
                </Button>
              }
            >
              {describeError(query.error)}
            </Alert>
          )}
        </PageSection>
      </>
    );
  }

  const pem = toPem(cert.certificate);
  const isRevoked = cert.revoked === true;
  const isOnHold = cert.revocationReason === CERTIFICATE_HOLD;
  const issuingCa = cert.cacn ?? cacn;
  const reasonKey = revocationReasonKey(cert.revocationReason);

  const onDownload = (kind: "pem" | "der" | "chain") => {
    setIsDownloadOpen(false);
    const base = `certificate-${cert.serialNumber}`;
    if (kind === "pem") {
      downloadFile(`${base}.pem`, pem + "\n", "application/x-pem-file");
    } else if (kind === "der") {
      downloadFile(
        `${base}.der`,
        base64ToBytes(cert.certificate),
        "application/pkix-cert"
      );
    } else {
      downloadFile(
        `${base}-chain.pem`,
        cert.chain.map((der) => toPem(der)).join("\n") + "\n",
        "application/x-pem-file"
      );
    }
  };

  const onCopy = () => {
    navigator.clipboard?.writeText(pem);
    setCopied(true);
  };

  const toolbarItems: CertToolbarItem[] = [
    {
      id: "certificate-details-toolbar-refresh",
      element: (
        <Button
          data-cy="certificate-details-button-refresh"
          variant="secondary"
          size="sm"
          onClick={() => query.refetch()}
          isDisabled={query.isFetching}
        >
          {t("details.refresh")}
        </Button>
      ),
    },
    {
      id: "certificate-details-toolbar-revoke",
      element: (
        <Button
          data-cy="certificate-details-button-revoke"
          variant="secondary"
          isDanger
          size="sm"
          onClick={() => setShowRevoke(true)}
          isDisabled={isRevoked || query.isFetching}
        >
          {t("details.revoke")}
        </Button>
      ),
    },
    {
      id: "certificate-details-toolbar-remove-hold",
      element: (
        <Button
          data-cy="certificate-details-button-remove-hold"
          variant="secondary"
          size="sm"
          onClick={() => setShowRemoveHold(true)}
          isDisabled={!isOnHold || query.isFetching}
        >
          {t("details.removeHold")}
        </Button>
      ),
    },
    { id: "certificate-details-toolbar-separator", variant: "separator" },
    {
      id: "certificate-details-toolbar-download",
      element: (
        <Dropdown
          data-cy="certificate-details-download-menu"
          isOpen={isDownloadOpen}
          onOpenChange={(isOpen) => setIsDownloadOpen(isOpen)}
          toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
            <MenuToggle
              ref={toggleRef}
              data-cy="certificate-details-button-download"
              size="sm"
              isExpanded={isDownloadOpen}
              onClick={() => setIsDownloadOpen(!isDownloadOpen)}
            >
              {t("details.download")}
            </MenuToggle>
          )}
        >
          <DropdownList>
            <DropdownItem
              key="pem"
              data-cy="certificate-details-download-pem"
              onClick={() => onDownload("pem")}
            >
              {t("details.downloadPem")}
            </DropdownItem>
            <DropdownItem
              key="der"
              data-cy="certificate-details-download-der"
              onClick={() => onDownload("der")}
            >
              {t("details.downloadDer")}
            </DropdownItem>
            <DropdownItem
              key="chain"
              data-cy="certificate-details-download-chain"
              onClick={() => onDownload("chain")}
              isDisabled={cert.chain.length === 0}
            >
              {t("details.downloadChain")}
            </DropdownItem>
          </DropdownList>
        </Dropdown>
      ),
    },
  ];

  const row = (
    label: string,
    value: React.ReactNode,
    dataCy: string,
    monospace = false
  ) => (
    <DescriptionListGroup>
      <DescriptionListTerm>{label}</DescriptionListTerm>
      <DescriptionListDescription
        data-cy={dataCy}
        className={
          monospace
            ? "pf-v6-u-font-family-monospace pf-v6-u-word-break-break-all"
            : "pf-v6-u-word-break-break-word"
        }
      >
        {value}
      </DescriptionListDescription>
    </DescriptionListGroup>
  );

  const sanAttributes = Object.keys(cert.san) as SanAttribute[];
  const owners = (
    ["user", "host", "service"] as (keyof CertificateData["owners"])[]
  ).filter((kind) => cert.owners[kind].length > 0);
  const ownerLabel = {
    user: t("details.ownerUser"),
    host: t("details.ownerHost"),
    service: t("details.ownerService"),
  };

  const card = (title: string, dataCy: string, children: React.ReactNode) => (
    <Card isFullHeight data-cy={dataCy}>
      <CardTitle component="h2">{title}</CardTitle>
      <CardBody>{children}</CardBody>
    </Card>
  );

  return (
    <>
      {header}
      <PageSection hasBodyWrapper={false}>
        <CertificatesToolbar
          items={toolbarItems}
          className="pf-v6-u-pt-0"
          contentClassName="pf-v6-u-p-0"
        />
        <Grid hasGutter>
          <GridItem span={12} xl={7}>
            {card(
              t("details.sectionCertificate"),
              "certificate-details-section-certificate",
              <DescriptionList isHorizontal>
                {row(
                  t("details.serialNumber"),
                  cert.serialNumber,
                  "certificate-details-serial-number"
                )}
                {row(
                  t("details.serialNumberHex"),
                  cert.serialNumberHex,
                  "certificate-details-serial-number-hex",
                  true
                )}
                {row(
                  t("details.issuingCa"),
                  issuingCa ?? "",
                  "certificate-details-cacn"
                )}
                {row(
                  t("details.subject"),
                  cert.subject,
                  "certificate-details-subject"
                )}
                {row(
                  t("details.issuer"),
                  cert.issuer,
                  "certificate-details-issuer"
                )}
                {row(
                  t("details.validNotBefore"),
                  formatIpaDate(cert.validNotBefore, language),
                  "certificate-details-valid-not-before"
                )}
                {row(
                  t("details.validNotAfter"),
                  formatIpaDate(cert.validNotAfter, language),
                  "certificate-details-valid-not-after"
                )}
                {row(
                  t("details.status"),
                  <CertificateStatusLabel
                    status={status}
                    revoked={cert.revoked}
                  />,
                  "certificate-details-status-value"
                )}
                {isRevoked &&
                  row(
                    t("details.revocationReason"),
                    reasonKey
                      ? t(`reasons.${reasonKey}`)
                      : String(cert.revocationReason ?? ""),
                    "certificate-details-revocation-reason"
                  )}
              </DescriptionList>
            )}
          </GridItem>
          <GridItem span={12} xl={5}>
            <Flex direction={{ default: "column" }}>
              <FlexItem>
                {card(
                  t("details.sectionFingerprints"),
                  "certificate-details-section-fingerprints",
                  <DescriptionList>
                    {row(
                      t("details.sha1Fingerprint"),
                      cert.sha1Fingerprint ?? "",
                      "certificate-details-sha1-fingerprint",
                      true
                    )}
                    {row(
                      t("details.sha256Fingerprint"),
                      cert.sha256Fingerprint ?? "",
                      "certificate-details-sha256-fingerprint",
                      true
                    )}
                  </DescriptionList>
                )}
              </FlexItem>
              {sanAttributes.length > 0 && (
                <FlexItem>
                  {card(
                    t("details.sectionSan"),
                    "certificate-details-section-san",
                    <DescriptionList isHorizontal>
                      {sanAttributes.map((attribute) => (
                        <React.Fragment key={attribute}>
                          {row(
                            t(`san.${attribute}`),
                            (cert.san[attribute] ?? []).join(", "),
                            `certificate-details-${attribute.replace(/_/g, "-")}`
                          )}
                        </React.Fragment>
                      ))}
                    </DescriptionList>
                  )}
                </FlexItem>
              )}
              {owners.length > 0 && (
                <FlexItem>
                  {card(
                    t("details.sectionOwners"),
                    "certificate-details-section-owners",
                    <DescriptionList isHorizontal>
                      {owners.map((kind) => (
                        <React.Fragment key={kind}>
                          {row(
                            ownerLabel[kind],
                            <List isPlain>
                              {cert.owners[kind].map((owner) => (
                                <ListItem key={owner}>
                                  <Link to={ownerLinks[kind](owner)}>
                                    {owner}
                                  </Link>
                                </ListItem>
                              ))}
                            </List>,
                            `certificate-details-owner-${kind}`
                          )}
                        </React.Fragment>
                      ))}
                    </DescriptionList>
                  )}
                </FlexItem>
              )}
            </Flex>
          </GridItem>
          {cert.chain.length > 0 && (
            <GridItem span={12}>
              {card(
                t("details.sectionChain"),
                "certificate-details-section-chain",
                <CertificateChain
                  chain={cert.chain}
                  serialNumber={cert.serialNumber}
                />
              )}
            </GridItem>
          )}
          <GridItem span={12}>
            {card(
              t("details.sectionPem"),
              "certificate-details-section-pem",
              <CodeBlock
                actions={
                  <CodeBlockAction>
                    <Tooltip
                      content={copied ? t("details.copied") : t("details.copy")}
                      onTooltipHidden={() => setCopied(false)}
                      aria="none"
                      aria-live="polite"
                    >
                      <Button
                        data-cy="certificate-details-button-copy"
                        variant="plain"
                        aria-label={t("details.copy")}
                        icon={<CopyIcon />}
                        onClick={onCopy}
                      />
                    </Tooltip>
                  </CodeBlockAction>
                }
              >
                <CodeBlockCode
                  id="certificate-details-pem"
                  data-cy="certificate-details-pem"
                  aria-label={t("details.pemLabel")}
                >
                  {pem}
                </CodeBlockCode>
              </CodeBlock>
            )}
          </GridItem>
        </Grid>
      </PageSection>
      {showRevoke && (
        <RevokeCertificateModal
          isOpen
          onClose={() => setShowRevoke(false)}
          serialNumber={cert.serialNumber}
          cacn={issuingCa}
        />
      )}
      {showRemoveHold && (
        <RemoveHoldModal
          isOpen
          onClose={() => setShowRemoveHold(false)}
          serialNumber={cert.serialNumber}
          cacn={issuingCa}
        />
      )}
    </>
  );
};

export default CertificateDetails;
