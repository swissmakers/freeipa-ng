/**
 * Unit tests of the "idoverrides-radius-idranges" area live in this folder.
 * Route/placeholder smoke test; extend `implemented` as pages replace
 * their placeholders and add page tests next to this file.
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("idoverrides-radius-idranges", {
  implemented: ["id-views", "radius-servers", "id-ranges"],
});
