import { describe, expect, it } from "vitest";
import {
  buildHbacTestRequest,
  detailPathOf,
  emptySelection,
  firstString,
  HbacTestSelections,
  hbacTestOptions,
  hbacTestResultRows,
  isCategoryAll,
  isTrueValue,
  lastPageOf,
  missingSteps,
  pageOf,
  parseHbacTestResult,
  rulesScopeOf,
  selectedValueOf,
  stepOfPath,
  stringList,
} from "src/utils/hbacTestUtils";
import {
  hbacTestReducer,
  initialHbacTestState,
} from "src/pages/HBACTest/hbacTestState";

const selections = (
  overrides: Partial<HbacTestSelections> = {}
): HbacTestSelections => ({
  user: { ...emptySelection(), value: "admin" },
  targethost: { ...emptySelection(), value: "web.ipa.test" },
  service: { ...emptySelection(), value: "sshd" },
  ...overrides,
});

describe("hbacTestUtils", () => {
  it("maps URL segments to steps (legacy facets)", () => {
    expect(stepOfPath(undefined)).toBe("user");
    expect(stepOfPath("")).toBe("user");
    expect(stepOfPath("target-host")).toBe("targethost");
    expect(stepOfPath("run-test")).toBe("run");
    expect(stepOfPath("rules")).toBe("rules");
    expect(stepOfPath("targethost")).toBeUndefined();
  });

  it("links primary keys to the detail pages", () => {
    expect(detailPathOf("user", "admin")).toBe("/active-users/admin");
    expect(detailPathOf("host", "a.ipa.test")).toBe("/hosts/a.ipa.test");
    expect(detailPathOf("hbacsvc", "sshd")).toBe("/hbac-services/sshd");
    expect(detailPathOf("hbacrule", "a b")).toBe("/hbac-rules/a%20b");
  });

  it("uses the external name when it is chosen", () => {
    expect(
      selectedValueOf({ value: "admin", isExternal: false, externalValue: "x" })
    ).toBe("admin");
    expect(
      selectedValueOf({
        value: "admin",
        isExternal: true,
        externalValue: " ad\\bob ",
      })
    ).toBe("ad\\bob");
    // external chosen but empty: no value (legacy validation)
    expect(
      selectedValueOf({ value: "admin", isExternal: true, externalValue: "  " })
    ).toBeUndefined();
    expect(selectedValueOf(emptySelection())).toBeUndefined();
  });

  it("reports the missing values of the run step", () => {
    expect(missingSteps(selections())).toEqual([]);
    expect(
      missingSteps(
        selections({
          user: emptySelection(),
          service: { ...emptySelection(), isExternal: true },
        })
      )
    ).toEqual(["user", "service"]);
    expect(
      buildHbacTestRequest(
        selections({ targethost: emptySelection() }),
        [],
        false,
        false
      )
    ).toBeUndefined();
  });

  it("builds the hbactest options like the legacy UI", () => {
    const request = buildHbacTestRequest(
      selections({
        user: { isExternal: true, externalValue: "bob@ad.test" },
      }),
      [],
      false,
      false
    );
    expect(request?.external).toEqual(["user"]);
    expect(hbacTestOptions(request!)).toEqual({
      user: "bob@ad.test",
      targethost: "web.ipa.test",
      service: "sshd",
      sizelimit: 0,
    });

    const withRules = buildHbacTestRequest(
      selections(),
      ["allow_all", "r2"],
      true,
      true
    );
    expect(hbacTestOptions(withRules!)).toEqual({
      user: "admin",
      targethost: "web.ipa.test",
      service: "sshd",
      sizelimit: 0,
      rules: ["allow_all", "r2"],
      enabled: true,
      disabled: true,
    });
  });

  it("describes which rules the server tests", () => {
    expect(rulesScopeOf([], false, false)).toBe("enabled");
    expect(rulesScopeOf([], true, false)).toBe("enabled");
    expect(rulesScopeOf([], false, true)).toBe("disabled");
    expect(rulesScopeOf([], true, true)).toBe("all");
    expect(rulesScopeOf(["r"], true, true)).toBe("selected");
  });

  it("parses the hbactest output", () => {
    const result = parseHbacTestResult({
      warning: null,
      matched: ["allow_all"],
      notmatched: ["allow_systemd-user", "r3"],
      error: null,
      summary: "Access granted: True",
      value: true,
      messages: [
        { code: 13001, name: "VersionMissing", message: "API Version..." },
        {
          code: 13017,
          name: "SearchResultTruncated",
          message: "Search result has been truncated",
        },
      ],
    });
    expect(result).toEqual({
      value: true,
      summary: "Access granted: True",
      matched: ["allow_all"],
      notmatched: ["allow_systemd-user", "r3"],
      error: [],
      warning: [],
      messages: ["Search result has been truncated"],
    });

    // unresolved rules
    const unresolved = parseHbacTestResult({
      summary: "Unresolved rules in --rules",
      error: ["nonexist"],
      matched: null,
      notmatched: null,
      warning: null,
      value: false,
    });
    expect(unresolved.value).toBe(false);
    expect(unresolved.error).toEqual(["nonexist"]);
    expect(parseHbacTestResult(undefined).matched).toEqual([]);
  });

  it("lists matched rules first and applies the filters", () => {
    const result = parseHbacTestResult({
      matched: ["a"],
      notmatched: ["b", "c"],
      value: true,
    });
    expect(hbacTestResultRows(result, true, true)).toEqual([
      { name: "a", matched: true },
      { name: "b", matched: false },
      { name: "c", matched: false },
    ]);
    expect(hbacTestResultRows(result, false, true)).toHaveLength(2);
    expect(hbacTestResultRows(result, true, false)).toEqual([
      { name: "a", matched: true },
    ]);
    expect(hbacTestResultRows(result, false, false)).toEqual([]);
  });

  it("reads IPA values", () => {
    expect(isTrueValue([true])).toBe(true);
    expect(isTrueValue(["TRUE"])).toBe(true);
    expect(isTrueValue(false)).toBe(false);
    expect(isTrueValue(["FALSE"])).toBe(false);
    expect(isTrueValue(undefined)).toBe(false);
    expect(firstString({ cn: ["x", "y"] }, "cn")).toBe("x");
    expect(firstString({}, "cn")).toBe("");
    expect(stringList({ m: ["a", "b"] }, "m")).toEqual(["a", "b"]);
    expect(stringList({ m: "a" }, "m")).toEqual(["a"]);
    expect(stringList(undefined, "m")).toEqual([]);
    expect(isCategoryAll({ usercategory: ["all"] }, "usercategory")).toBe(true);
    expect(isCategoryAll({}, "usercategory")).toBe(false);
  });

  it("pages lists", () => {
    const items = [1, 2, 3, 4, 5];
    expect(pageOf(items, 2, 2)).toEqual([3, 4]);
    expect(lastPageOf(5, 2)).toBe(3);
    expect(lastPageOf(0, 10)).toBe(1);
  });
});

describe("hbacTestReducer", () => {
  it("selects list values and external names", () => {
    let state = initialHbacTestState(10);
    state = hbacTestReducer(state, {
      type: "select",
      step: "user",
      value: "admin",
    });
    expect(selectedValueOf(state.selections.user)).toBe("admin");
    state = hbacTestReducer(state, {
      type: "setExternalValue",
      step: "user",
      value: "bob@ad.test",
    });
    expect(state.selections.user.isExternal).toBe(true);
    expect(selectedValueOf(state.selections.user)).toBe("bob@ad.test");
    // picking a list entry again leaves the external name in the input
    state = hbacTestReducer(state, {
      type: "select",
      step: "user",
      value: "jdoe",
    });
    expect(selectedValueOf(state.selections.user)).toBe("jdoe");
    expect(state.selections.user.externalValue).toBe("bob@ad.test");
  });

  it("keeps the rule selection across pages and resets", () => {
    let state = initialHbacTestState(10);
    state = hbacTestReducer(state, {
      type: "selectRules",
      names: ["a", "b"],
      isSelected: true,
    });
    state = hbacTestReducer(state, {
      type: "selectRules",
      names: ["b", "c"],
      isSelected: true,
    });
    expect(state.rules).toEqual(["a", "b", "c"]);
    state = hbacTestReducer(state, {
      type: "selectRules",
      names: ["a"],
      isSelected: false,
    });
    expect(state.rules).toEqual(["b", "c"]);
    state = hbacTestReducer(state, {
      type: "setInclude",
      which: "disabled",
      value: true,
    });
    state = hbacTestReducer(state, { type: "validationFailed" });
    expect(state.includeDisabled).toBe(true);
    expect(state.validationFailed).toBe(true);
    state = hbacTestReducer(state, { type: "reset" });
    expect(state.rules).toEqual([]);
    expect(state.includeDisabled).toBe(false);
    expect(state.validationFailed).toBe(false);
    expect(state.showMatched && state.showUnmatched).toBe(true);
  });

  it("starts the result list on page 1 for a new run or filter", () => {
    let state = initialHbacTestState(10);
    state = hbacTestReducer(state, {
      type: "setView",
      view: "results",
      patch: { page: 3 },
    });
    state = hbacTestReducer(state, {
      type: "setResultFilter",
      which: "matched",
      value: false,
    });
    expect(state.showMatched).toBe(false);
    expect(state.views.results.page).toBe(1);
  });
});
