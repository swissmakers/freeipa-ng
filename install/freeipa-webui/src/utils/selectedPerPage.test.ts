import { describe, expect, it } from "vitest";
import {
  updateSelection,
  countSelectedOnPage,
  ipaPrimaryKey,
} from "./selectedPerPage";
describe("table selection", () => {
  it("distinguishes complete IDs and preserves selection across pages", () => {
    const keys = (uid: string | string[]) => uid;
    const rows = ["lea", "leon", ["lou"], ["lea"], ""];
    const selected = updateSelection<string | string[]>([], rows, true, keys);
    expect(selected.map(ipaPrimaryKey)).toEqual(["lea", "leon", "lou"]);
    expect(
      countSelectedOnPage(
        ["leon", "liz"],
        selected.map(ipaPrimaryKey),
        ipaPrimaryKey
      )
    ).toBe(1);
    expect(
      updateSelection(selected, [["leon"]], false, keys).map(ipaPrimaryKey)
    ).toEqual(["lea", "lou"]);
  });
});
