/**
 * Unit tests of the "api-browser" area live in this folder.
 * Route smoke test: the API browser replaced its placeholder (page tests:
 * ApiBrowser.test.tsx, helpers: apiBrowserUtils.test.ts).
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("api-browser", { implemented: ["api-browser"] });
