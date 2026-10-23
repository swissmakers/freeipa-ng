/**
 * Renders the automount pages with the routes of
 * src/navigation/routes/automount-selinux.tsx (components imported directly,
 * not lazily, to keep the tests fast).
 *
 * Imported by every test of the area: it also raises the timeout of
 * `waitFor`/`findBy*`. Navigation is a React transition that urgent updates
 * (RTK Query refetches after a mutation) postpone, which takes more than the
 * default 1 s when the whole suite runs in parallel.
 */
import React from "react";
import { configure } from "@testing-library/react";
import { Route, Routes, useLocation } from "react-router";
import { adminMetadata, renderWithProviders } from "src/test/render";

configure({ asyncUtilTimeout: 5000 });
import AutomountLocations from "src/pages/AutomountLocations/AutomountLocations";
import AutomountLocationTabs from "src/pages/AutomountLocations/AutomountLocationTabs";
import AutomountMapTabs from "src/pages/AutomountLocations/AutomountMapTabs";
import AutomountKeyDetails from "src/pages/AutomountLocations/AutomountKeyDetails";

/** Shows the current URL (assert navigation). */
const CurrentUrl = () => {
  const location = useLocation();
  return (
    <div data-testid="current-url">{location.pathname + location.search}</div>
  );
};

export const renderAutomount = (route: string) =>
  renderWithProviders(
    <>
      <CurrentUrl />
      <Routes>
        <Route path="/automount-locations" element={<AutomountLocations />} />
        <Route
          path="/automount-locations/:cn"
          element={<AutomountLocationTabs section="maps" />}
        />
        <Route
          path="/automount-locations/:cn/settings"
          element={<AutomountLocationTabs section="settings" />}
        />
        <Route
          path="/automount-locations/:cn/export"
          element={<AutomountLocationTabs section="export" />}
        />
        <Route
          path="/automount-locations/:cn/maps/:mapname"
          element={<AutomountMapTabs section="keys" />}
        />
        <Route
          path="/automount-locations/:cn/maps/:mapname/settings"
          element={<AutomountMapTabs section="settings" />}
        />
        <Route
          path="/automount-locations/:cn/maps/:mapname/key"
          element={<AutomountKeyDetails />}
        />
      </Routes>
    </>,
    { route, metadata: adminMetadata() }
  );

export const byCy = (dataCy: string) =>
  document.querySelector(`[data-cy='${dataCy}']`) as HTMLElement;

export const alertNames = (store: {
  getState: () => { alerts: { name: string }[] };
}) => store.getState().alerts.map((a) => a.name);
