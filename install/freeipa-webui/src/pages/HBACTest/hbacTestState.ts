/**
 * State of the HBAC test wizard.
 *
 * Like the legacy facets (which were singletons), the wizard keeps its
 * selections while the user visits other pages (e.g. a rule from the result
 * table) and comes back; "New test" or a page reload starts over. The state
 * is kept in memory only.
 */
import React from "react";
// Utils
import {
  emptySelection,
  HbacTestListStep,
  HbacTestRequest,
  HbacTestResult,
  HbacTestSelectStep,
  HbacTestSelections,
} from "src/utils/hbacTestUtils";
import { getPreferences } from "src/preferences/preferences";

/** Search criteria and page of a list. */
export interface HbacTestListView {
  filter: string;
  page: number;
  perPage: number;
}

type HbacTestView = HbacTestListStep | "results";

interface HbacTestLastRun {
  request: HbacTestRequest;
  result: HbacTestResult;
}

export interface HbacTestState {
  selections: HbacTestSelections;
  /** Explicitly selected rules. */
  rules: string[];
  includeEnabled: boolean;
  includeDisabled: boolean;
  views: Record<HbacTestView, HbacTestListView>;
  /** Result table filters (legacy "Matched" / "Unmatched" checkboxes). */
  showMatched: boolean;
  showUnmatched: boolean;
  /** "Run test" was clicked with missing values: steps show their status. */
  validationFailed: boolean;
  lastRun?: HbacTestLastRun;
}

export type HbacTestAction =
  | { type: "select"; step: HbacTestSelectStep; value: string }
  | { type: "selectExternal"; step: HbacTestSelectStep }
  | { type: "setExternalValue"; step: HbacTestSelectStep; value: string }
  | { type: "selectRules"; names: string[]; isSelected: boolean }
  | { type: "clearRules" }
  | { type: "setInclude"; which: "enabled" | "disabled"; value: boolean }
  | { type: "setView"; view: HbacTestView; patch: Partial<HbacTestListView> }
  | { type: "setResultFilter"; which: "matched" | "unmatched"; value: boolean }
  | { type: "validationFailed" }
  | { type: "ran"; run: HbacTestLastRun }
  | { type: "reset" };

const initialView = (perPage: number): HbacTestListView => ({
  filter: "",
  page: 1,
  perPage,
});

export const initialHbacTestState = (
  perPage: number = getPreferences().tablePageSize
): HbacTestState => ({
  selections: {
    user: emptySelection(),
    targethost: emptySelection(),
    service: emptySelection(),
  },
  rules: [],
  includeEnabled: false,
  includeDisabled: false,
  views: {
    user: initialView(perPage),
    targethost: initialView(perPage),
    service: initialView(perPage),
    rules: initialView(perPage),
    results: initialView(perPage),
  },
  showMatched: true,
  showUnmatched: true,
  validationFailed: false,
});

export const hbacTestReducer = (
  state: HbacTestState,
  action: HbacTestAction
): HbacTestState => {
  switch (action.type) {
    case "select":
      return {
        ...state,
        selections: {
          ...state.selections,
          [action.step]: {
            ...state.selections[action.step],
            value: action.value,
            isExternal: false,
          },
        },
      };
    case "selectExternal":
      return {
        ...state,
        selections: {
          ...state.selections,
          [action.step]: {
            ...state.selections[action.step],
            isExternal: true,
          },
        },
      };
    case "setExternalValue":
      return {
        ...state,
        selections: {
          ...state.selections,
          [action.step]: {
            ...state.selections[action.step],
            isExternal: true,
            externalValue: action.value,
          },
        },
      };
    case "selectRules": {
      const rules = action.isSelected
        ? Array.from(new Set([...state.rules, ...action.names]))
        : state.rules.filter((name) => !action.names.includes(name));
      return { ...state, rules };
    }
    case "clearRules":
      return { ...state, rules: [] };
    case "setInclude":
      return action.which === "enabled"
        ? { ...state, includeEnabled: action.value }
        : { ...state, includeDisabled: action.value };
    case "setView":
      return {
        ...state,
        views: {
          ...state.views,
          [action.view]: { ...state.views[action.view], ...action.patch },
        },
      };
    case "setResultFilter":
      return {
        ...state,
        ...(action.which === "matched"
          ? { showMatched: action.value }
          : { showUnmatched: action.value }),
        views: {
          ...state.views,
          results: { ...state.views.results, page: 1 },
        },
      };
    case "validationFailed":
      return { ...state, validationFailed: true };
    case "ran":
      return {
        ...state,
        lastRun: action.run,
        validationFailed: false,
        views: {
          ...state.views,
          results: { ...state.views.results, page: 1 },
        },
      };
    case "reset":
      return initialHbacTestState();
  }
};

// Wizard state of the current page load (see the module comment)
let savedState: HbacTestState | undefined;

/** Wizard state that survives leaving and re-entering the page. */
export const useHbacTestState = () => {
  const [state, dispatch] = React.useReducer(
    hbacTestReducer,
    undefined,
    () => savedState ?? initialHbacTestState()
  );
  React.useEffect(() => {
    savedState = state;
  }, [state]);
  return [state, dispatch] as const;
};

/** Forget the kept wizard state (unit tests). */
export const resetSavedHbacTestState = () => {
  savedState = undefined;
};
