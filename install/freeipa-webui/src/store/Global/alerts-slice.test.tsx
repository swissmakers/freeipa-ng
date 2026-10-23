import React from "react";
import { describe, expect, it } from "vitest";
import { act, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { setupStore } from "src/store/store";
import { renderWithProviders } from "src/test/render";
import { addAlert, removeAlert } from "./alerts-slice";

describe("alerts slice", () => {
  it("replaces a shown alert of the same name instead of duplicating it", () => {
    const store = setupStore();
    store.dispatch(
      addAlert({ name: "save", title: "first", variant: "success" })
    );
    store.dispatch(
      addAlert({ name: "other", title: "other", variant: "info" })
    );
    const [first] = store.getState().alerts;
    store.dispatch(
      addAlert({ name: "save", title: "second", variant: "danger" })
    );

    const alerts = store.getState().alerts;
    expect(alerts.map((a) => [a.name, a.title, a.variant])).toEqual([
      ["other", "other", "info"],
      ["save", "second", "danger"],
    ]);
    // a new id: the alert area renders a new element with a full timeout
    expect(alerts[1].id).not.toBe(first.id);

    store.dispatch(removeAlert({ name: "save" }));
    expect(store.getState().alerts.map((a) => a.name)).toEqual(["other"]);
  });

  it("renders one toast per name with a translated close button", async () => {
    const { store } = renderWithProviders(<div />);
    act(() => {
      store.dispatch(
        addAlert({ name: "save", title: "Saved once", variant: "success" })
      );
      store.dispatch(
        addAlert({ name: "save", title: "Saved twice", variant: "success" })
      );
    });

    expect(await screen.findByText("Saved twice")).toBeInTheDocument();
    expect(screen.queryByText("Saved once")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Close alert" }));
    expect(store.getState().alerts).toEqual([]);
  });
});
