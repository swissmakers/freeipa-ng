import React from "react";
import { EmptyState, EmptyStateBody } from "@patternfly/react-core";
import { CubesIcon } from "@patternfly/react-icons";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
// i18n
import { KeyOf, useTranslation } from "src/i18n";
// Navigation
import type { AreaId } from "src/navigation/types";

/** @public */
export interface PlaceholderPageProps {
  /** Route path of the page (as in the menu), e.g. "certificates". */
  pathname: string;
  /** Nav label key of the page title, e.g. "items.certificates". */
  titleKey: KeyOf<"nav">;
  /** Area that will implement the page. */
  area: AreaId;
}

const PlaceholderPage = (props: PlaceholderPageProps) => {
  const { t } = useTranslation("app");
  const title = t(`nav:${props.titleKey}`);

  return (
    <PageLayout title={title} pathname={props.pathname} hasAlerts={false}>
      <EmptyState
        titleText={title}
        headingLevel="h2"
        icon={CubesIcon}
        data-cy="placeholder-page"
        data-area={props.area}
      >
        <EmptyStateBody>{t("placeholder.body")}</EmptyStateBody>
      </EmptyState>
    </PageLayout>
  );
};

export default PlaceholderPage;
