import {
  Masthead,
  MastheadLogo,
  MastheadContent,
  MastheadMain,
  MastheadToggle,
  MastheadBrand,
  Page,
  PageSidebar,
  PageToggleButton,
  SkipToContent,
  Toolbar,
  PageSidebarBody,
  ToolbarItem,
  ToolbarGroup,
  ToolbarContent,
  Button,
} from "@patternfly/react-core";
import React from "react";
// Navigation
import Navigation from "./navigation/Nav";
import { Outlet } from "react-router";
// Components
import ContextualHelpPanel from "./components/ContextualHelpPanel/ContextualHelpPanel";
import DataSpinner from "./components/layouts/DataSpinner";
import UserMenu from "./components/UserMenu/UserMenu";
import ThemeToggle from "./components/UserMenu/ThemeToggle";
// i18n / branding
import { useTranslation } from "./i18n";
import ProductBrand from "./branding/ProductBrand";

import { QuestionCircleIcon } from "@patternfly/react-icons";
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { toggleHelpPanel } from "src/store/Global/contextual-help-slice";

const AppLayout = () => {
  const domain = useAppSelector(({ global }) =>
    String(global.environment?.domain || global.environment?.realm || "")
  );
  const dispatch = useAppDispatch();
  const { t } = useTranslation("app");

  // Header toolbar
  const headerToolbar = (
    <Toolbar id="toolbar" isStatic>
      <ToolbarContent>
        <ToolbarGroup
          variant="action-group-plain"
          align={{ default: "alignEnd" }}
          gap={{ default: "gapNone", md: "gapMd" }}
        >
          <ToolbarItem>
            <Button
              data-cy="toolbar-help"
              icon={<QuestionCircleIcon />}
              aria-label={t("common:help.title")}
              variant="plain"
              onClick={() => dispatch(toggleHelpPanel())}
            >
              <span className="ipa-help-label">{t("common:help.title")}</span>
            </Button>
          </ToolbarItem>
          <ToolbarItem>
            <ThemeToggle />
          </ToolbarItem>
          <ToolbarItem>
            <UserMenu />
          </ToolbarItem>
        </ToolbarGroup>
      </ToolbarContent>
    </Toolbar>
  );

  const Header = (
    <Masthead display={{ default: "inline" }}>
      <MastheadMain>
        <MastheadToggle>
          <PageToggleButton
            isHamburgerButton
            data-cy="toolbar-button-toggle"
            variant="plain"
            aria-label={t("masthead.toggleNavigation")}
          />
        </MastheadToggle>
        <MastheadBrand>
          <MastheadLogo className="pf-v6-u-display-flex">
            <ProductBrand />
            {domain && (
              <span className="ipa-realm" title={domain}>
                {domain}
              </span>
            )}
          </MastheadLogo>
        </MastheadBrand>
      </MastheadMain>
      <MastheadContent>{headerToolbar}</MastheadContent>
    </Masthead>
  );

  const Sidebar = (
    <PageSidebar>
      <PageSidebarBody>
        <Navigation />
      </PageSidebarBody>
    </PageSidebar>
  );

  const pageId = "primary-app-container";

  const skipToContent = (event) => {
    event.preventDefault();
    const primaryContentContainer = document.getElementById(pageId);
    if (primaryContentContainer) {
      return primaryContentContainer.focus();
    }
  };

  const PageSkipToContent = (
    <SkipToContent onClick={skipToContent} href={`#${pageId}`}>
      {t("masthead.skipToContent")}
    </SkipToContent>
  );

  return (
    <Page
      mainContainerId={pageId}
      masthead={Header}
      sidebar={Sidebar}
      isManagedSidebar={true}
      skipToContent={PageSkipToContent}
      className="ipa-app"
      isContentFilled
    >
      <ContextualHelpPanel>
        {/* Pages are loaded lazily (one chunk per route) */}
        <React.Suspense fallback={<DataSpinner />}>
          <Outlet />
        </React.Suspense>
      </ContextualHelpPanel>
    </Page>
  );
};

export { AppLayout };
