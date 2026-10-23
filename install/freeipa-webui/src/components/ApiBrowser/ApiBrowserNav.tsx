import React from "react";
// PatternFly
import {
  Content,
  HelperText,
  HelperTextItem,
  Nav,
  NavItem,
  NavList,
  SearchInput,
  ToggleGroup,
  ToggleGroupItem,
} from "@patternfly/react-core";
import { AngleLeftIcon } from "@patternfly/react-icons";
// Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  apiBrowserPath,
  ApiItemType,
  makeMatcher,
} from "src/utils/apiBrowserUtils";
// Components
import {
  ApiName,
  ErrorAlert,
  LoadingState,
  RequestError,
} from "./ApiBrowserCommon";

/** An entry of the side panel list. */
export interface ApiBrowserNavEntry {
  key: string;
  name: string;
  /** Label or summary shown below the name (also matched by the filter). */
  secondary?: string;
  to: string;
}

type BrowsableType = "command" | "object" | "topic";

const TOGGLES: { type: BrowsableType; id: string }[] = [
  { type: "command", id: "commands" },
  { type: "object", id: "objects" },
  { type: "topic", id: "topics" },
];

interface ApiBrowserNavProps {
  listType: ApiItemType;
  onListTypeChange: (type: BrowsableType) => void;
  entries: ApiBrowserNavEntry[] | undefined;
  /** Key of the entry of the shown item. */
  selectedKey?: string;
  /** Object whose params are listed (list type "param"). */
  paramObject?: string;
  isLoading: boolean;
  error?: RequestError;
  errorTitle: string;
  onRetry: () => void;
}

/** Scrolls the list (not the page) so that the selected entry is visible. */
const useScrollToSelected = (
  listRef: React.RefObject<HTMLDivElement | null>,
  selectedKey: string | undefined,
  listType: ApiItemType,
  entries: ApiBrowserNavEntry[] | undefined
) => {
  React.useEffect(() => {
    const list = listRef.current;
    const selected = list?.querySelector<HTMLElement>('[aria-current="page"]');
    if (!list || !selected) return;
    const listBox = list.getBoundingClientRect();
    const itemBox = selected.getBoundingClientRect();
    if (itemBox.top < listBox.top || itemBox.bottom > listBox.bottom) {
      list.scrollTop += itemBox.top - listBox.top - list.clientHeight / 3;
    }
  }, [listRef, selectedKey, listType, entries]);
};

/**
 * Side panel of the browser (legacy "Browse" sidebar): what to list,
 * the filter (case-insensitive regular expression, like the legacy filter
 * widget) and the list of links.
 */
const ApiBrowserNav = (props: ApiBrowserNavProps) => {
  const { t } = useTranslation("api-browser");
  const listRef = React.useRef<HTMLDivElement>(null);
  // Kept while the shown item changes (the panel stays mounted), like the
  // legacy filter; typing does not re-render the details
  const [filter, setFilter] = React.useState("");

  const matcher = React.useMemo(() => makeMatcher(filter), [filter]);
  const visible = React.useMemo(
    () =>
      (props.entries ?? []).filter((entry) =>
        matcher(entry.name, entry.secondary)
      ),
    [props.entries, matcher]
  );
  const total = props.entries?.length ?? 0;
  const isFiltered = filter.trim() !== "";

  useScrollToSelected(
    listRef,
    props.selectedKey,
    props.listType,
    props.entries
  );

  const listLabel = t(`browse.listLabel.${props.listType}`, {
    name: props.paramObject ?? "",
  });

  let list: React.ReactNode;
  if (props.isLoading) {
    list = <LoadingState dataCy="api-browser-list-loading" />;
  } else if (props.error) {
    list = (
      <ErrorAlert
        title={props.errorTitle}
        error={props.error}
        dataCy="api-browser-list-error"
        onRetry={props.onRetry}
      />
    );
  } else if (visible.length === 0) {
    list = (
      <Content
        component="p"
        className="pf-v6-u-text-color-subtle pf-v6-u-p-sm"
        data-cy="api-browser-list-empty"
      >
        {t("browse.noMatches")}
      </Content>
    );
  } else {
    list = (
      <Nav aria-label={listLabel} data-cy="api-browser-list">
        <NavList>
          {visible.map((entry) => (
            <NavItem key={entry.key} isActive={entry.key === props.selectedKey}>
              <Link
                to={entry.to}
                data-cy={`api-browser-link-${props.listType}-${entry.key}`}
              >
                <span className="api-browser__entry">
                  <span className="api-browser__code">
                    <ApiName name={entry.name} />
                  </span>{" "}
                  {entry.secondary && (
                    <span className="api-browser__entry-secondary">
                      {entry.secondary}
                    </span>
                  )}
                </span>
              </Link>
            </NavItem>
          ))}
        </NavList>
      </Nav>
    );
  }

  return (
    <div className="api-browser__panel" data-cy="api-browser-panel">
      <ToggleGroup
        isCompact
        aria-label={t("browse.label")}
        className="api-browser__toggles"
      >
        {TOGGLES.map((toggle) => (
          <ToggleGroupItem
            key={toggle.type}
            text={t(`browse.${toggle.id}` as "browse.commands")}
            buttonId={`api-browser-toggle-${toggle.id}`}
            data-cy={`api-browser-toggle-${toggle.id}`}
            isSelected={props.listType === toggle.type}
            onChange={() => props.onListTypeChange(toggle.type)}
          />
        ))}
      </ToggleGroup>
      {props.listType === "param" && props.paramObject && (
        <Link
          to={apiBrowserPath("object", props.paramObject)}
          className="api-browser__back"
          data-cy="api-browser-link-back-to-object"
        >
          <AngleLeftIcon />{" "}
          {t("browse.backToObject", {
            name: props.paramObject,
          })}
        </Link>
      )}
      <SearchInput
        className="pf-v6-u-mt-sm"
        data-cy="search-api-browser"
        aria-label={t(`browse.filterLabel.${props.listType}`)}
        aria-describedby="api-browser-filter-help"
        placeholder={t("browse.filterPlaceholder")}
        value={filter}
        onChange={(_event, value) => setFilter(value)}
        onClear={() => setFilter("")}
        resultsCount={
          isFiltered && props.entries
            ? t("browse.matchCount", { count: visible.length, total })
            : undefined
        }
        resultsCountContext={t("browse.matchCountContext")}
      />
      <HelperText id="api-browser-filter-help" className="pf-v6-u-mt-xs">
        <HelperTextItem>{t("browse.filterHelp")}</HelperTextItem>
      </HelperText>
      <div className="pf-v6-screen-reader" aria-live="polite">
        {isFiltered && props.entries
          ? t("browse.matches", { count: visible.length })
          : ""}
      </div>
      <div className="api-browser__list" ref={listRef}>
        {list}
      </div>
    </div>
  );
};

export default ApiBrowserNav;
