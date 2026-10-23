/**
 * Unit tests of the "caacl" area live in this folder.
 * Route smoke test: /ca-acls is implemented (CaAcls.test.tsx,
 * CaAclsTabs.test.tsx cover the pages).
 */
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("caacl", { implemented: ["ca-acls"] });
