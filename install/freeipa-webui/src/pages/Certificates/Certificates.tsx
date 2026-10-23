import React from "react";
// PatternFly
import {
  Alert,
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  Flex,
  FlexItem,
  FormSelect,
  FormSelectOption,
  Label,
  LabelGroup,
  MenuToggle,
  MenuToggleElement,
  PageSection,
  PaginationVariant,
  SearchInput,
} from "@patternfly/react-core";
import { EllipsisVIcon, FilterIcon } from "@patternfly/react-icons";
// Router
import { useSearchParams } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
import PaginationLayout from "src/components/layouts/PaginationLayout";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import {
  CertificateEntry,
  useCertFindQuery,
} from "src/services/rpcCertificates";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  activeFilterOptions,
  buildCertFindOptions,
  CERT_STATUSES,
  CertSearchFilters,
  certStatusKey,
  compareDecimal,
  FilterOption,
  filtersFromParams,
  filtersToParams,
  parseIpaDate,
  revocationReasonKey,
  withoutFilter,
} from "src/utils/certificateUtils";
// Components
import CertificatesTable, { CertSort } from "./CertificatesTable";
import CertificateSearchPanel from "./CertificateSearchPanel";
import CertificatesToolbar, { CertToolbarItem } from "./CertificatesToolbar";
import { useCaList } from "./useCertificateOptions";
// Modals
import IssueCertificateModal from "./modals/IssueCertificateModal";
import RequestStatusModal from "./modals/RequestStatusModal";

const PATHNAME = "certificates";

const sortValue = (cert: CertificateEntry, column: CertSort["column"]) => {
  switch (column) {
    case "subject":
      return cert.subject.toLowerCase();
    case "cacn":
      return cert.cacn ?? "";
    case "status":
      return cert.status ?? "";
    case "validNotAfter":
      return String(parseIpaDate(cert.validNotAfter)?.getTime() ?? 0).padStart(
        16,
        "0"
      );
    default:
      return "";
  }
};

const sortCertificates = (list: CertificateEntry[], sort: CertSort) => {
  const factor = sort.direction === "asc" ? 1 : -1;
  return [...list].sort((a, b) => {
    if (sort.column === "serialNumber") {
      return factor * compareDecimal(a.serialNumber, b.serialNumber);
    }
    const x = sortValue(a, sort.column);
    const y = sortValue(b, sort.column);
    if (x === y) return compareDecimal(a.serialNumber, b.serialNumber);
    return factor * (x < y ? -1 : 1);
  });
};

/**
 * Certificates search page (legacy certificate.js cert search facet:
 * columns serial number, subject, issuing CA and status, all cert_find
 * search options, "Issue" for any principal). The search criteria are kept
 * in the URL, so searches can be bookmarked and shared.
 */
const Certificates = () => {
  const { t } = useTranslation("certificates");
  useUpdateRoute({ pathname: PATHNAME });

  const [params, setParams] = useSearchParams();
  const { page, perPage } = useListPageSearchParams();
  const { sizeLimit } = useSearchSizeLimit();
  const { names: caNames } = useCaList();

  const paramsKey = params.toString();
  const filters = React.useMemo(
    () => filtersFromParams(new URLSearchParams(paramsKey)),
    [paramsKey]
  );
  const findOptions = React.useMemo(
    () => buildCertFindOptions(filters, sizeLimit),
    [filters, sizeLimit]
  );
  const query = useCertFindQuery(findOptions);
  const isLoading = query.isFetching;

  const [sort, setSort] = React.useState<CertSort>({
    column: "serialNumber",
    direction: "asc",
  });
  const sorted = React.useMemo(
    () => sortCertificates(query.data?.certificates ?? [], sort),
    [query.data, sort]
  );
  const shown = sorted.slice((page - 1) * perPage, page * perPage);

  const [subjectInput, setSubjectInput] = React.useState(filters.subject);
  const [lastSubject, setLastSubject] = React.useState(filters.subject);
  if (lastSubject !== filters.subject) {
    // the applied subject changed (chip removed, advanced search)
    setLastSubject(filters.subject);
    setSubjectInput(filters.subject);
  }

  const [isAdvancedOpen, setIsAdvancedOpen] = React.useState(false);
  const [isKebabOpen, setIsKebabOpen] = React.useState(false);
  const [showIssueModal, setShowIssueModal] = React.useState(false);
  const [showStatusModal, setShowStatusModal] = React.useState(false);

  const applyFilters = (next: CertSearchFilters) => {
    setParams(filtersToParams(next, params), { replace: true });
  };

  const setFilter = (option: "subject" | "status" | "cacn", value: string) =>
    applyFilters({ ...filters, [option]: value });

  const removeFilter = (option: FilterOption) =>
    applyFilters(withoutFilter(filters, option));

  const clearFilters = () => {
    const next = new URLSearchParams();
    const size = params.get("size");
    if (size) next.set("size", size);
    setParams(next, { replace: true });
  };

  const activeOptions = activeFilterOptions(filters);

  const filterValue = (option: FilterOption): string => {
    if (option === "exactly") return t("common:labels.yes");
    if (option === "status")
      return t(`status.${certStatusKey(filters.status)}`);
    if (option === "revocation_reason") {
      const key = revocationReasonKey(Number(filters.revocation_reason));
      return key ? t(`reasons.${key}`) : filters.revocation_reason;
    }
    const value = filters[option];
    if (Array.isArray(value)) return value.join(", ");
    if (option === "certificate" && value.length > 24) {
      return value.replace(/-----[A-Z ]+-----|\s/g, "").slice(0, 16) + "…";
    }
    return value;
  };

  const kebabItems = [
    <DropdownItem
      key="request-status"
      data-cy="certificates-kebab-check-request-status"
      onClick={() => {
        setIsKebabOpen(false);
        setShowStatusModal(true);
      }}
    >
      {t("list.checkRequestStatus")}
    </DropdownItem>,
  ];

  const toolbarItems: CertToolbarItem[] = [
    {
      id: "certificates-toolbar-search",
      element: (
        <SearchInput
          data-cy="search"
          aria-label={t("list.searchAriaLabel")}
          placeholder={t("list.searchPlaceholder")}
          submitSearchButtonLabel={t("common:actions.search")}
          resetButtonLabel={t("common:actions.reset")}
          value={subjectInput}
          onChange={(_event, value) => setSubjectInput(value)}
          onSearch={(_event, value) => setFilter("subject", value.trim())}
          onClear={() => {
            setSubjectInput("");
            setFilter("subject", "");
          }}
        />
      ),
    },
    {
      id: "certificates-toolbar-status",
      element: (
        <FormSelect
          data-cy="certificates-select-status"
          aria-label={t("list.statusFilterLabel")}
          value={filters.status}
          onChange={(_event, value) => setFilter("status", value)}
        >
          <FormSelectOption value="" label={t("list.anyStatus")} />
          {CERT_STATUSES.map((status) => (
            <FormSelectOption
              key={status}
              value={status}
              label={t(`status.${certStatusKey(status)}`)}
            />
          ))}
        </FormSelect>
      ),
    },
    {
      id: "certificates-toolbar-ca",
      element: (
        <FormSelect
          data-cy="certificates-select-ca"
          aria-label={t("list.caFilterLabel")}
          value={filters.cacn}
          onChange={(_event, value) => setFilter("cacn", value)}
        >
          <FormSelectOption value="" label={t("list.anyCa")} />
          {(filters.cacn && !caNames.includes(filters.cacn)
            ? [...caNames, filters.cacn]
            : caNames
          ).map((name) => (
            <FormSelectOption key={name} value={name} label={name} />
          ))}
        </FormSelect>
      ),
    },
    {
      id: "certificates-toolbar-advanced-search",
      element: (
        <Button
          data-cy="certificates-button-advanced-search"
          variant="link"
          icon={<FilterIcon />}
          aria-expanded={isAdvancedOpen}
          aria-controls="certificates-advanced-search"
          onClick={() => setIsAdvancedOpen(!isAdvancedOpen)}
        >
          {t("list.advancedSearch")}
        </Button>
      ),
    },
    { id: "certificates-toolbar-separator", variant: "separator" },
    {
      id: "certificates-toolbar-refresh",
      element: (
        <Button
          data-cy="certificates-button-refresh"
          variant="secondary"
          size="sm"
          onClick={() => query.refetch()}
          isDisabled={isLoading}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      id: "certificates-toolbar-issue",
      element: (
        <Button
          data-cy="certificates-button-issue"
          variant="secondary"
          size="sm"
          onClick={() => setShowIssueModal(true)}
        >
          {t("list.issue")}
        </Button>
      ),
    },
    {
      id: "certificates-toolbar-kebab",
      element: (
        <Dropdown
          data-cy="certificates-kebab-menu"
          isOpen={isKebabOpen}
          onOpenChange={(isOpen) => setIsKebabOpen(isOpen)}
          popperProps={{ position: "right" }}
          toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
            <MenuToggle
              ref={toggleRef}
              data-cy="certificates-kebab"
              variant="plain"
              aria-label={t("list.moreActions")}
              isExpanded={isKebabOpen}
              onClick={() => setIsKebabOpen(!isKebabOpen)}
              icon={<EllipsisVIcon />}
            />
          )}
        >
          <DropdownList>{kebabItems}</DropdownList>
        </Dropdown>
      ),
    },
    {
      id: "certificates-toolbar-pagination",
      element: (
        <PaginationLayout
          list={sorted}
          totalCount={sorted.length}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      variant: "pagination",
      align: { default: "alignEnd" },
    },
  ];

  return (
    <div>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout
          id="certificates-title"
          headingLevel="h1"
          text={t("nav:items.certificates")}
        />
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled={false}>
        <Flex direction={{ default: "column" }}>
          <FlexItem>
            <CertificatesToolbar items={toolbarItems} />
          </FlexItem>
          {activeOptions.length > 0 && (
            <FlexItem>
              <Flex
                alignItems={{ default: "alignItemsCenter" }}
                spaceItems={{ default: "spaceItemsSm" }}
              >
                <LabelGroup
                  categoryName={t("list.activeFilters")}
                  numLabels={activeOptions.length}
                  data-cy="certificates-active-filters"
                >
                  {activeOptions.map((option) => (
                    <Label
                      key={option}
                      data-cy={`certificates-filter-chip-${option.replace(
                        /_/g,
                        "-"
                      )}`}
                      variant="outline"
                      onClose={() => removeFilter(option)}
                      closeBtnAriaLabel={t("list.removeFilter", {
                        label: t(`options.${option}`),
                      })}
                    >
                      {`${t(`options.${option}`)}: ${filterValue(option)}`}
                    </Label>
                  ))}
                </LabelGroup>
                <Button
                  data-cy="certificates-button-clear-filters"
                  variant="link"
                  isInline
                  onClick={clearFilters}
                >
                  {t("list.clearFilters")}
                </Button>
              </Flex>
            </FlexItem>
          )}
          {isAdvancedOpen && (
            <FlexItem>
              <CertificateSearchPanel
                key={paramsKey}
                id="certificates-advanced-search"
                filters={filters}
                defaultSizeLimit={sizeLimit}
                onApply={applyFilters}
              />
            </FlexItem>
          )}
          <FlexItem>
            {query.error ? (
              <Alert
                isInline
                variant="danger"
                title={t("list.loadError")}
                data-cy="certificates-error"
              >
                {describeError(query.error)}
              </Alert>
            ) : (
              <>
                <CertificatesTable
                  certificates={shown}
                  isLoading={isLoading}
                  sort={sort}
                  onSort={setSort}
                />
                {!isLoading && query.data?.truncated && (
                  <Alert
                    isInline
                    isPlain
                    variant="info"
                    className="pf-v6-u-mt-sm"
                    title={t("list.truncatedHint", { count: sorted.length })}
                    data-cy="certificates-truncated"
                  />
                )}
              </>
            )}
          </FlexItem>
          <FlexItem>
            <PaginationLayout
              list={sorted}
              totalCount={sorted.length}
              variant={PaginationVariant.bottom}
              widgetId="pagination-options-menu-bottom"
            />
          </FlexItem>
        </Flex>
      </PageSection>
      {showIssueModal && (
        <IssueCertificateModal
          isOpen
          onClose={() => setShowIssueModal(false)}
        />
      )}
      {showStatusModal && (
        <RequestStatusModal isOpen onClose={() => setShowStatusModal(false)} />
      )}
    </div>
  );
};

export default Certificates;
