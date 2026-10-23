import React, { PropsWithChildren } from "react";
import { render } from "@testing-library/react";
import type { RenderOptions } from "@testing-library/react";
import { Provider } from "react-redux";
import ManagedAlerts from "src/components/ManagedAlerts";
import { setupStore } from "src/store/store";
import { MemoryRouter } from "react-router";

export function renderWithAlerts(
  ui: React.ReactElement,
  renderOptions: RenderOptions = {}
) {
  const store = setupStore();

  const Wrapper = ({ children }: PropsWithChildren) => (
    <Provider store={store}>
      <MemoryRouter>
        <ManagedAlerts />
        {children}
      </MemoryRouter>
    </Provider>
  );

  // Return an object with the store and all of RTL's query functions
  return {
    store,
    ...render(ui, { wrapper: Wrapper, ...renderOptions }),
  };
}
