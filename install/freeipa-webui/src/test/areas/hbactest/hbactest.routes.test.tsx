/**
 * Unit tests of the "hbactest" area live in this folder.
 * Route smoke test: the HBAC test page replaced its placeholder (page tests:
 * HBACTest.test.tsx, helpers: hbacTestUtils.test.ts).
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("hbactest", { implemented: ["hbac-test"] });
