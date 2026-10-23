import React from "react";
// PatternFly
import {
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
} from "@patternfly/react-core";
import { CubesIcon, ExternalLinkAltIcon } from "@patternfly/react-icons";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
// i18n / branding
import { KeyOf, useTranslation } from "src/i18n";
import { useBranding } from "src/branding/branding";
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
  /** Fragment of the equivalent legacy UI page, e.g. "#/e/cert/search". */
  legacyHash?: string;
}

/**
 * Placeholder for a legacy page that is not implemented yet. Shown by the
 * pre-declared route of the owning area until the real page replaces it.
 */
const PlaceholderPage = (props: PlaceholderPageProps) => {
  const { t } = useTranslation("app");
  const branding = useBranding();
  const title = t(`nav:${props.titleKey}`);
  const legacyUrl = branding.legacyUiUrl + (props.legacyHash ?? "");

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
        <EmptyStateFooter>
          <EmptyStateActions>
            <Button
              data-cy="placeholder-page-button-legacy-ui"
              variant="link"
              component="a"
              href={legacyUrl}
              icon={<ExternalLinkAltIcon />}
              iconPosition="end"
            >
              {t("placeholder.legacyLink")}
            </Button>
          </EmptyStateActions>
        </EmptyStateFooter>
      </EmptyState>
    </PageLayout>
  );
};

export default PlaceholderPage;
