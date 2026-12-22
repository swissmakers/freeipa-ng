import { Nav, NavExpandable, NavItem, NavList } from "@patternfly/react-core";
import React from "react";
import { NavLink } from "react-router";
import {
  UsersIcon,
  ShieldAltIcon,
  KeyIcon,
  NetworkWiredIcon,
  ServerIcon,
  UserIcon,
  MobileAltIcon,
  LockIcon,
} from "@patternfly/react-icons";
// Navigation
import { getNavigationRoutes, getTitleByPath } from "./NavRoutes";
import type { MenuNode } from "./types";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import {
  updateBreadCrumbPath,
  updateActivePageName,
  updateActiveFirstLevel,
  updateActiveSecondLevel,
  updateBrowserTitle,
} from "src/store/Global/routes-slice";
import { useConfigurationSettings } from "src/utils/configurationSettings";
// i18n
import { useTranslation } from "src/i18n";

/** Ids of the nodes on the way to `activeId` (to expand its groups). */
const pathToId = (nodes: MenuNode[], activeId: string): string[] => {
  for (const node of nodes) {
    if (node.id === activeId && node.path !== undefined) return [node.id];
    if (node.children) {
      const below = pathToId(node.children, activeId);
      if (below.length > 0) return [node.id, ...below];
    }
  }
  return [];
};

// Renders 'Navigation' from the menu registry of the current profile
const icons: Record<string, React.ReactNode> = {
  identity: <UsersIcon />,
  policy: <ShieldAltIcon />,
  authentication: <KeyIcon />,
  "network-services": <NetworkWiredIcon />,
  "ipa-server": <ServerIcon />,
  profile: <UserIcon />,
  "otp-tokens": <MobileAltIcon />,
  "vaults-group": <LockIcon />,
};
const Navigation = () => {
  const dispatch = useAppDispatch();
  const { t } = useTranslation("nav");
  const activePageName = useAppSelector((state) => state.routes.activePageName);
  const configurationSettings = useConfigurationSettings();

  const navigationRoutes = React.useMemo(
    () => getNavigationRoutes(configurationSettings),
    [configurationSettings]
  );

  const activeChain = React.useMemo(
    () => pathToId(navigationRoutes, activePageName),
    [navigationRoutes, activePageName]
  );

  const onSelectLink = (node: MenuNode, parents: MenuNode[]) => {
    const parent = parents[parents.length - 1];
    dispatch(updateActiveSecondLevel(node.id));
    dispatch(updateActivePageName(node.id));
    dispatch(
      updateBrowserTitle(getTitleByPath(node.path ?? "", configurationSettings))
    );
    dispatch(updateActiveFirstLevel(parent ? parent.id : node.id));
    dispatch(
      updateBreadCrumbPath([{ name: t(node.labelKey), url: node.path ?? "" }])
    );
  };

  const renderNode = (node: MenuNode, parents: MenuNode[]): React.ReactNode => {
    const label =
      parents.length === 0 ? (
        <span className="ipa-nav-title">
          {icons[node.id]}
          {t(node.labelKey)}
        </span>
      ) : (
        t(node.labelKey)
      );
    if (node.children && node.children.length > 0) {
      const isActive = activeChain.includes(node.id);
      return (
        <NavExpandable
          key={node.id}
          title={label}
          isActive={isActive}
          isExpanded={isActive}
          data-cy={`nav-${node.id}`}
        >
          {node.children.map((child) => renderNode(child, [...parents, node]))}
        </NavExpandable>
      );
    }
    if (node.path === undefined) return null;
    return (
      <NavItem
        key={node.id}
        isActive={activePageName === node.id}
        onClick={() => onSelectLink(node, parents)}
      >
        <NavLink to={node.path} data-cy={`nav-link-${node.id}`}>
          {label}
        </NavLink>
      </NavItem>
    );
  };

  return (
    <Nav aria-label={t("app:masthead.toggleNavigation")}>
      <div className="ipa-nav-label">
        {t(
          configurationSettings.profile === "admin"
            ? "common:workspace.admin"
            : "common:workspace.own"
        )}
      </div>
      <NavList>{navigationRoutes.map((node) => renderNode(node, []))}</NavList>
    </Nav>
  );
};

export default Navigation;
