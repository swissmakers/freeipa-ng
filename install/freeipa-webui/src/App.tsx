import React from "react";
// PatternFly
import "@patternfly/react-core/dist/styles/base.css";
// Layouts
import DataSpinner from "./components/layouts/DataSpinner";
// Navigation
import { AppRoutes } from "./navigation/AppRoutes";
// RPC client
import { useUserMetadataQuery } from "./services/rpcAuth";
// Alerts
import ManagedAlerts from "./components/ManagedAlerts";
// Session
import ReauthModal from "./components/session/ReauthModal";

const App: React.FunctionComponent = () => {
  const { isLoading } = useUserMetadataQuery();

  if (isLoading) {
    return <DataSpinner />;
  }

  return (
    <>
      <ManagedAlerts />
      <ReauthModal />
      <React.Suspense fallback={<DataSpinner />}>
        <AppRoutes />
      </React.Suspense>
    </>
  );
};

export default App;
