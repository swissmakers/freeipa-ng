/**
 * Route registry: the explicit list of all area route modules.
 *
 * Every area has exactly one module `src/navigation/routes/<area>.tsx`
 * (default export: AreaRouteModule). All areas are pre-registered here, so
 * page agents only edit their own module and never this file.
 */
import type { AreaRouteModule, MenuContribution } from "../types";
import core from "./core";
import certificates from "./certificates";
import casProfiles from "./cas-profiles";
import caacl from "./caacl";
import vaults from "./vaults";
import topologyServers from "./topology-servers";
import topologyReplication from "./topology-replication";
import hbactest from "./hbactest";
import automountSelinux from "./automount-selinux";
import idoverridesRadiusIdranges from "./idoverrides-radius-idranges";
import miscConfig from "./misc-config";
import apiBrowser from "./api-browser";
import selfService from "./self-service";
import loginPages from "./login-pages";

export const AREA_ROUTE_MODULES: AreaRouteModule[] = [
  core,
  certificates,
  casProfiles,
  caacl,
  vaults,
  topologyServers,
  topologyReplication,
  hbactest,
  automountSelinux,
  idoverridesRadiusIdranges,
  miscConfig,
  apiBrowser,
  selfService,
  loginPages,
];

/** Menu entries contributed by the areas (in registry order). */
export const AREA_MENU_CONTRIBUTIONS: MenuContribution[] =
  AREA_ROUTE_MODULES.flatMap((module) => module.menu ?? []);
