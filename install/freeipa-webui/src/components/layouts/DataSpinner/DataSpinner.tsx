import React from "react";

import { Spinner } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";

function DataSpinner() {
  const { t } = useTranslation("common");
  return (
    <Spinner
      style={{ alignSelf: "center", marginTop: "15%", marginLeft: "50%" }}
      aria-label={t("labels.loadingData")}
    />
  );
}

export default DataSpinner;
