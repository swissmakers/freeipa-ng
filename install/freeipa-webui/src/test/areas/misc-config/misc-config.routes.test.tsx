/**
 * Unit tests of the "misc-config" area live in this folder.
 * Route smoke test: every menu entry of the area has a route; the pages
 * replaced their placeholders (page tests next to this file).
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("misc-config", {
  implemented: ["realm-domains", "passkey-configuration"],
});
