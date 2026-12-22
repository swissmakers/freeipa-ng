import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./main.css";
import "./theme/workspace.css";
// react router dom
import { BrowserRouter } from "react-router";
// Redux
import store from "./store/store";
import { Provider } from "react-redux";
// PatternFly utilities
import "@patternfly/patternfly/utilities/Spacing/spacing.css";
import "@patternfly/patternfly/utilities/Text/text.css";
import "@patternfly/patternfly/utilities/Sizing/sizing.css";
import "@patternfly/patternfly/utilities/Display/display.css";
import "@patternfly/patternfly/utilities/Accessibility/accessibility.css";
// Navigation
import { URL_PREFIX } from "./navigation/NavRoutes";
// Theme and translations (before the first render: no flash of the wrong
// theme, no untranslated text)
import { initTheme } from "./theme/theme";
import { i18n } from "./i18n";

initTheme();

const root = ReactDOM.createRoot(
  document.getElementById("root") as HTMLElement
);

i18n.init().finally(() => {
  root.render(
    <React.StrictMode>
      <Provider store={store}>
        <BrowserRouter basename={URL_PREFIX}>
          <App />
        </BrowserRouter>
      </Provider>
    </React.StrictMode>
  );
});
