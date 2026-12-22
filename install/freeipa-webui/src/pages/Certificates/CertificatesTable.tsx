import React from "react";
import CopyButton from "src/components/CopyButton";
// PatternFly
import {
  Bullseye,
  EmptyState,
  EmptyStateBody,
  EmptyStateVariant,
  Skeleton,
} from "@patternfly/react-core";
import {
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  ThProps,
  Tr,
} from "@patternfly/react-table";
import { SearchIcon } from "@patternfly/react-icons";
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { CertificateEntry } from "src/services/rpcCertificates";
// Utils
import {
  certificateUrl,
  formatIpaDate,
  parseIpaDate,
} from "src/utils/certificateUtils";
// Components
import CertificateStatusLabel from "./CertificateStatusLabel";

type CertSortColumn =
  | "serialNumber"
  | "subject"
  | "cacn"
  | "validNotAfter"
  | "status";

export interface CertSort {
  column: CertSortColumn;
  direction: "asc" | "desc";
}

interface CertificatesTableProps {
  certificates: CertificateEntry[];
  isLoading: boolean;
  sort: CertSort;
  onSort: (sort: CertSort) => void;
}

const COLUMNS: CertSortColumn[] = [
  "subject",
  "cacn",
  "validNotAfter",
  "status",
  "serialNumber",
];

/**
 * Certificate search results (legacy cert search facet columns: serial
 * number, subject, issuing CA, status; plus the expiry date). Rows of
 * certificates not issued by the IPA CA (no status) have no link, like the
 * legacy facet.
 */
const CertificatesTable = (props: CertificatesTableProps) => {
  const { t, language } = useTranslation("certificates");

  const header: Record<CertSortColumn, string> = {
    serialNumber: t("columns.serialNumber"),
    subject: t("columns.subject"),
    cacn: "CA",
    validNotAfter: t("columns.validNotAfter"),
    status: t("columns.status"),
  };

  const sortParams = (
    column: CertSortColumn,
    index: number
  ): ThProps["sort"] => ({
    sortBy: {
      index: COLUMNS.indexOf(props.sort.column),
      direction: props.sort.direction,
      defaultDirection: "asc",
    },
    onSort: (_event, _index, direction) => props.onSort({ column, direction }),
    columnIndex: index,
  });

  const expiry = (cert: CertificateEntry) => {
    const date = parseIpaDate(cert.validNotAfter);
    const remaining = date
      ? Math.ceil((date.getTime() - Date.now()) / 86400000)
      : 0;
    return (
      <>
        {formatIpaDate(cert.validNotAfter, language)}
        {date &&
          cert.status === "VALID" &&
          remaining > 0 &&
          remaining <= 30 && (
            <small className="ipa-expiry">
              {new Intl.RelativeTimeFormat(language, {
                numeric: "auto",
              }).format(remaining, "day")}
            </small>
          )}
      </>
    );
  };
  const rows = props.isLoading
    ? Array.from({ length: 5 }, (_, idx) => (
        <Tr key={`skeleton-${idx}`}>
          {COLUMNS.map((column) => (
            <Td key={column} dataLabel={header[column]}>
              <Skeleton screenreaderText={t("common:labels.loading")} />
            </Td>
          ))}
        </Tr>
      ))
    : props.certificates.map((cert) => (
        <Tr
          key={`${cert.cacn ?? ""}-${cert.serialNumber}`}
          id={cert.serialNumber}
          data-cy={`certificates-table-row-${cert.serialNumber}`}
        >
          <Td dataLabel={header.subject} modifier="breakWord">
            {cert.status !== undefined ? (
              <Link to={certificateUrl(cert.serialNumber, cert.cacn)}>
                {cert.subject || cert.serialNumber}
              </Link>
            ) : (
              cert.subject
            )}
          </Td>
          <Td dataLabel={header.cacn}>{cert.cacn ?? ""}</Td>
          <Td dataLabel={header.validNotAfter} modifier="nowrap">
            {expiry(cert)}
          </Td>
          <Td dataLabel={header.status}>
            {cert.status !== undefined ? (
              <CertificateStatusLabel
                compact
                status={cert.status}
                revocationReason={cert.revocationReason}
              />
            ) : (
              t("list.notIssuedByIpa")
            )}
          </Td>
          <Td dataLabel={header.serialNumber}>
            <div className="ipa-serial">
              {cert.status !== undefined ? (
                <Link
                  to={certificateUrl(cert.serialNumber, cert.cacn)}
                  data-cy={`certificates-link-${cert.serialNumber}`}
                >
                  <span
                    className="ipa-mono"
                    title={cert.serialNumber}
                    aria-hidden="true"
                  >
                    {cert.serialNumber.length > 18
                      ? cert.serialNumber.slice(0, 8) +
                        "…" +
                        cert.serialNumber.slice(-7)
                      : cert.serialNumber}
                  </span>
                  <span className="pf-v6-screen-reader">
                    {cert.serialNumber}
                  </span>
                </Link>
              ) : (
                cert.serialNumber
              )}
              <CopyButton
                value={cert.serialNumber}
                label={t("common:actions.copy") + " " + header.serialNumber}
              />
            </div>
          </Td>
        </Tr>
      ));

  return (
    <Table
      aria-label={t("list.tableLabel")}
      variant="compact"
      isStickyHeader
      data-cy="certificates-table"
      id="certificates-table"
    >
      <Thead>
        <Tr>
          {COLUMNS.map((column, index) => (
            <Th
              key={column}
              sort={sortParams(column, index)}
              modifier="wrap"
              width={column === "subject" ? 30 : undefined}
            >
              {header[column]}
            </Th>
          ))}
        </Tr>
      </Thead>
      <Tbody>
        {!props.isLoading && props.certificates.length === 0 ? (
          <Tr>
            <Td colSpan={COLUMNS.length}>
              <Bullseye>
                <EmptyState
                  headingLevel="h2"
                  icon={SearchIcon}
                  titleText={t("list.emptyTitle")}
                  variant={EmptyStateVariant.sm}
                  data-cy="certificates-table-empty"
                >
                  <EmptyStateBody>{t("list.emptyBody")}</EmptyStateBody>
                </EmptyState>
              </Bullseye>
            </Td>
          </Tr>
        ) : (
          rows
        )}
      </Tbody>
    </Table>
  );
};

export default CertificatesTable;
