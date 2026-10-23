/**
 * Menu registry: the pre-declared menu of each profile (menuSpec.ts) plus the
 * contributions of the area route modules, filtered by server features.
 * Also answers "where is this path in the menu" for highlighting,
 * breadcrumbs and browser titles.
 */
import type { UiProfile } from "src/utils/identityUtils";
import type { FeatureFlags, MenuContribution, MenuNode } from "../types";
import { MENU_BY_PROFILE } from "./menuSpec";

const clone = (nodes: MenuNode[]): MenuNode[] =>
  nodes.map((node) => ({
    ...node,
    children: node.children ? clone(node.children) : undefined,
  }));

const findNode = (nodes: MenuNode[], id: string): MenuNode | undefined => {
  for (const node of nodes) {
    if (node.id === id) return node;
    const found = node.children ? findNode(node.children, id) : undefined;
    if (found) return found;
  }
  return undefined;
};

const insert = (siblings: MenuNode[], contribution: MenuContribution) => {
  if (findNode(siblings, contribution.node.id)) return; // already declared
  const idx = contribution.after
    ? siblings.findIndex((n) => n.id === contribution.after)
    : -1;
  if (idx >= 0) {
    siblings.splice(idx + 1, 0, contribution.node);
  } else {
    siblings.push(contribution.node);
  }
};

const applyContributions = (
  tree: MenuNode[],
  profile: UiProfile,
  contributions: MenuContribution[]
) => {
  for (const contribution of contributions) {
    const profiles = contribution.profiles ?? ["admin"];
    if (!profiles.includes(profile)) continue;
    if (contribution.parentId) {
      const parent = findNode(tree, contribution.parentId);
      if (!parent) {
        console.warn(
          `[menu] unknown parent "${contribution.parentId}" for "${contribution.node.id}"`
        );
        continue;
      }
      parent.children = parent.children ?? [];
      insert(parent.children, contribution);
    } else {
      insert(tree, contribution);
    }
  }
};

const filterByFeatures = (
  nodes: MenuNode[],
  features: FeatureFlags
): MenuNode[] =>
  nodes
    .filter((node) => !node.feature || features[node.feature])
    .map((node) => ({
      ...node,
      children: node.children
        ? filterByFeatures(node.children, features)
        : undefined,
    }))
    // drop groups that lost all their entries
    .filter(
      (node) => node.path !== undefined || (node.children ?? []).length > 0
    );

/** Menu tree of a profile with all contributions and feature filtering. */
export const buildMenu = (
  profile: UiProfile,
  features: FeatureFlags,
  contributions: MenuContribution[] = []
): MenuNode[] => {
  const tree = clone(MENU_BY_PROFILE[profile] ?? MENU_BY_PROFILE.admin);
  applyContributions(tree, profile, contributions);
  return filterByFeatures(tree, features);
};

/**
 * Chain of menu nodes from the top level down to the entry whose path is
 * `path` (without leading slash), or [] if the path is not in the menu.
 */
export const findMenuChain = (tree: MenuNode[], path: string): MenuNode[] => {
  const normalized = path.replace(/^\/+/, "").replace(/\/+$/, "");
  const walk = (nodes: MenuNode[], chain: MenuNode[]): MenuNode[] => {
    for (const node of nodes) {
      const next = [...chain, node];
      if (node.path !== undefined && node.path === normalized) return next;
      if (node.children) {
        const found = walk(node.children, next);
        if (found.length > 0) return found;
      }
    }
    return [];
  };
  return walk(tree, []);
};

/** All link entries (with path) of a tree, depth first. */
export const flattenLinks = (tree: MenuNode[]): MenuNode[] =>
  tree.flatMap((node) => [
    ...(node.path !== undefined ? [node] : []),
    ...(node.children ? flattenLinks(node.children) : []),
  ]);
