import React from "react";
// PatternFly
import {
  SearchInput,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from "@patternfly/react-core";
// Components
import HbacTestPagination from "./HbacTestPagination";
// i18n
import { useTranslation } from "src/i18n";
import type { HbacTestListView } from "./hbacTestState";

interface PropsToToolbar {
  /** data-cy / id prefix, e.g. "hbac-test-user". */
  dataCy: string;
  searchLabel: string;
  view: HbacTestListView;
  /** Page actually shown (clamped). */
  page: number;
  itemCount: number;
  isLoading: boolean;
  onView: (patch: Partial<HbacTestListView>) => void;
  /** Same criteria searched again. */
  onRefresh: () => void;
  /** Additional toolbar items (between search and pagination). */
  children?: React.ReactNode;
}

/** Search (legacy filter + find button) and pagination of a step's list. */
const HbacTestListToolbar = (props: PropsToToolbar) => {
  const { t } = useTranslation("hbactest");
  const [input, setInput] = React.useState(props.view.filter);

  const commit = (value: string) => {
    if (value === props.view.filter) {
      props.onRefresh();
    } else {
      props.onView({ filter: value, page: 1 });
    }
  };

  return (
    <Toolbar
      inset={{ default: "insetNone" }}
      data-cy={props.dataCy + "-toolbar"}
    >
      <ToolbarContent>
        <ToolbarItem>
          <SearchInput
            data-cy="search"
            name="search"
            aria-label={props.searchLabel}
            placeholder={props.searchLabel}
            value={input}
            onChange={(_event, value) => setInput(value)}
            onSearch={(_event, value) => commit(value)}
            onClear={() => {
              setInput("");
              commit("");
            }}
            submitSearchButtonLabel={t("common:actions.search")}
            resetButtonLabel={t("common:actions.reset")}
          />
        </ToolbarItem>
        {props.children}
        <ToolbarItem variant="pagination" align={{ default: "alignEnd" }}>
          <HbacTestPagination
            itemCount={props.itemCount}
            page={props.page}
            perPage={props.view.perPage}
            onSetPage={(page) => props.onView({ page })}
            onPerPageSelect={(perPage) => props.onView({ perPage, page: 1 })}
            widgetId={props.dataCy + "-pagination"}
            isDisabled={props.isLoading}
          />
        </ToolbarItem>
      </ToolbarContent>
    </Toolbar>
  );
};

export default HbacTestListToolbar;
