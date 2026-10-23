import React from "react";
import { Button } from "@patternfly/react-core";
import { MoonIcon, SunIcon } from "@patternfly/react-icons";
import { useTheme } from "src/theme/theme";
import { useTranslation } from "src/i18n";

/** Masthead button switching between the light and the dark theme. */
const ThemeToggle = () => {
  const { t } = useTranslation("app");
  const { resolved, toggle } = useTheme();
  const label =
    resolved === "dark" ? t("theme.toggleToLight") : t("theme.toggleToDark");

  return (
    <Button
      data-cy="toolbar-button-theme"
      variant="plain"
      aria-label={label}
      title={label}
      onClick={toggle}
      icon={resolved === "dark" ? <SunIcon /> : <MoonIcon />}
    />
  );
};

export default ThemeToggle;
