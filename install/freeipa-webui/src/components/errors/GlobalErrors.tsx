import React from "react";
// PatternFly
import { Content } from "@patternfly/react-core";
// Hooks
import { ApiError } from "src/hooks/useApiError";
// Utils
import { apiErrorToJsXError } from "src/utils/utils";
// i18n
import { useTranslation } from "src/i18n";

interface GlobalErrorProps {
  errors: ApiError[];
}

const GlobalErrors = ({ errors }: GlobalErrorProps) => {
  const { t } = useTranslation("common");
  return (
    <div style={{ alignSelf: "center", marginTop: "16px" }}>
      <Content component="h3">{t("messages.errorOccurred")}</Content>
      <>
        {errors.map((error: ApiError, idx: number) => {
          return apiErrorToJsXError(error.error, error.context, idx.toString());
        })}
      </>
    </div>
  );
};

export default GlobalErrors;
