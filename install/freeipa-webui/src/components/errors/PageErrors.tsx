import React from "react";
import { Icon, Title } from "@patternfly/react-core";
import { ExclamationTriangleIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

const ErrorPage = ({ text }: { text: string }) => {
  return (
    <>
      <div style={{ alignSelf: "center" }}>
        <Icon status="warning" size="xl" className="pf-v6-u-mt-4xl">
          <ExclamationTriangleIcon />
        </Icon>
      </div>
      <div style={{ alignSelf: "center" }}>
        <Title headingLevel="h1" className="pf-v6-u-mt-lg">
          {text}
        </Title>
      </div>
    </>
  );
};

/** @public */
export const EmptyPage = () => {
  const { t } = useTranslation("common");
  return <ErrorPage text={t("pages.underConstruction")} />;
};

export const NotFound = () => {
  const { t } = useTranslation("common");
  return <ErrorPage text={t("pages.notFound")} />;
};
