import "@testing-library/jest-dom/vitest";
import { configure } from "@testing-library/react";

// The whole suite runs in parallel on shared machines: queries that wait for
// lazily loaded pages and mocked requests get more than the default second.
configure({ asyncUtilTimeout: 10000 });
