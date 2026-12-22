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
import {
  EllipsisVIcon,
  FilterIcon,
  PlusIcon,
  RedoIcon,
} from "@patternfly/react-icons";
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
  useCertInventoryQuery,
  CertificateView,
} from "src/services/rpcCertificates";
import { useAppSelector } from "src/store/hooks";
import { describeError, getRpcError } from "src/services/rpcErrors";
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

const views: CertificateView[] = [
  "valid",
  "expiring",
  "expired",
  "revoked",
  "all",
];
const statusByView: Record<CertificateView, string> = {
  valid: "VALID",
  expiring: "VALID",
  expired: "EXPIRED",
  revoked: "",
  all: "",
};
const sortKeys = {
  serialNumber: "serial_number",
  validNotAfter: "valid_not_after",
  subject: "subject",
  status: "status",
  cacn: "cacn",
};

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
  const [sort, setSort] = React.useState<CertSort>({
    column: "validNotAfter",
    direction: "asc",
  });
  const apiVersion = useAppSelector((state) =>
    String(state.global.environment.api_version ?? "")
  );
  const [major, minor] = apiVersion.split(".").map(Number);
  const supported = major === 2 && minor >= 260;
  const options = activeFilterOptions(filters);
  const advanced = options.some(
    (k) => k !== "subject" && k !== "cacn" && k !== "status"
  );
  const requested = params.get("view");
  const view =
    views.find((v) => v === requested) ??
    (options.length > 0 ? "all" : "valid");
  const useOverview = !advanced && !filters.status;
  const inventory = useCertInventoryQuery(
    {
      view,
      offset: (page - 1) * perPage,
      limit: perPage,
      sort: sortKeys[sort.column],
      descending: sort.direction === "desc",
      ...(filters.subject ? { subject: filters.subject } : {}),
      ...(filters.cacn ? { cacn: filters.cacn } : {}),
    },
    { skip: !supported || !useOverview, refetchOnMountOrArgChange: true }
  );
  const serverPage =
    supported && useOverview && getRpcError(inventory.error)?.code !== 905;
  const chosenStatus = useOverview ? statusByView[view] : filters.status;
  const findOptions = buildCertFindOptions(
    { ...filters, status: chosenStatus },
    useOverview ? 0 : sizeLimit
  );
  const search = useCertFindQuery(findOptions, {
    skip: serverPage,
    refetchOnMountOrArgChange: true,
  });
  const query = serverPage ? inventory : search;
  const isLoading = query.isFetching;
  const sorted = React.useMemo(() => {
    if (serverPage) return inventory.currentData?.certificates ?? [];
    let entries = search.currentData?.certificates ?? [];
    if (useOverview && view === "revoked")
      entries = entries.filter(
        (c) => c.status === "REVOKED" || c.status === "REVOKED_EXPIRED"
      );
    if (useOverview && view === "expiring") {
      const now = Date.now();
      entries = entries.filter((c) => {
        const end = parseIpaDate(c.validNotAfter)?.getTime();
        return end !== undefined && end >= now && end <= now + 30 * 86400000;
      });
    }
    return sortCertificates(entries, sort);
  }, [
    inventory.currentData,
    search.currentData,
    serverPage,
    useOverview,
    view,
    sort,
  ]);
  const total = serverPage
    ? (inventory.currentData?.count ?? 0)
    : sorted.length;
  const shown = serverPage
    ? sorted
    : sorted.slice((page - 1) * perPage, page * perPage);
  const viewLabels: Record<CertificateView, string> = {
    valid: t("status.valid"),
    expired: t("status.expired"),
    revoked: t("status.revoked"),
    expiring: t("inventory.expiring"),
    all: t("inventory.all"),
  };
  const selectView = (v: CertificateView) => {
    const next = filtersToParams({ ...filters, status: "" }, params);
    next.set("view", v);
    setParams(next, { replace: true });
  };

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
    const updated = filtersToParams(next, params);
    if (next.status || advanced || filters.status) updated.delete("view");
    else updated.set("view", view);
    setParams(updated, { replace: true });
  };

  const setFilter = (option: "subject" | "status" | "cacn", value: string) =>
    option === "status" && !value && !advanced
      ? selectView("all")
      : applyFilters({ ...filters, [option]: value });

  const removeFilter = (option: FilterOption) =>
    applyFilters(withoutFilter(filters, option));

  const clearFilters = () => {
    const next = new URLSearchParams();
    const size = params.get("size");
    if (size) next.set("size", size);
    setParams(next, { replace: true });
  };

  const activeOptions = options;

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
          variant="plain"
          icon={<RedoIcon />}
          aria-label={t("common:actions.refresh")}
          title={t("common:actions.refresh")}
          onClick={() => query.refetch()}
          isDisabled={isLoading}
        ></Button>
      ),
    },
    {
      id: "certificates-toolbar-issue",
      element: (
        <Button
          data-cy="certificates-button-issue"
          variant="primary"
          icon={<PlusIcon />}
          onClick={() => setShowIssueModal(true)}
        >
          {t("common:workspace.issue")}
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
          popperProps={{ preventOverflow: true, position: "right" }}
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
          totalCount={total}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      variant: "pagination",
      align: { default: "alignEnd" },
    },
  ];

  const headerItems = toolbarItems.filter((item) =>
    [
      "certificates-toolbar-refresh",
      "certificates-toolbar-issue",
      "certificates-toolbar-kebab",
    ].includes(item.id)
  );
  const filterItems = toolbarItems.filter(
    (item) =>
      !headerItems.includes(item) &&
      item.variant !== "separator" &&
      (item.id !== "certificates-toolbar-status" ||
        advanced ||
        isAdvancedOpen ||
        !!filters.status)
  );
  return (
    <div className="ipa-inventory">
      <PageSection hasBodyWrapper={false}>
        <div className="ipa-page-heading">
          <TitleLayout
            id="certificates-title"
            headingLevel="h1"
            text={t("nav:items.certificates")}
          />
          <CertificatesToolbar items={headerItems} />
        </div>
        {!advanced && (
          <div
            className="ipa-switch"
            role="group"
            aria-label={t("inventory.tabs")}
          >
            {views.map((v) => {
              const count =
                serverPage && !inventory.currentData?.truncated
                  ? inventory.currentData?.counts[v]
                  : undefined;
              return (
                <button
                  key={v}
                  data-cy={"cert-view-" + v}
                  type="button"
                  aria-pressed={useOverview && view === v}
                  onClick={() => selectView(v)}
                >
                  {viewLabels[v]}
                  {count !== undefined && <span>{count}</span>}
                </button>
              );
            })}
          </div>
        )}
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled={false}>
        <Flex direction={{ default: "column" }}>
          <FlexItem>
            <CertificatesToolbar items={filterItems} />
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
                  onSort={(next) => {
                    setSort(next);
                    const copy = new URLSearchParams(params);
                    copy.delete("p");
                    setParams(copy, { replace: true });
                  }}
                />
                {!isLoading && query.currentData?.truncated && (
                  <Alert
                    isInline
                    isPlain
                    variant="info"
                    className="pf-v6-u-mt-sm"
                    title={
                      serverPage
                        ? t("inventory.partial")
                        : t("list.truncatedHint", { count: sorted.length })
                    }
                    data-cy="certificates-truncated"
                  />
                )}
              </>
            )}
          </FlexItem>
          <FlexItem>
            <PaginationLayout
              list={sorted}
              totalCount={total}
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
