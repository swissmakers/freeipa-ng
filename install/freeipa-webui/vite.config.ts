import { defineConfig } from "vitest/config";
import license from "rollup-plugin-license";
import path from "path";
import { readFileSync } from "fs";

const getReactPlugin = async (isDev: boolean) => {
  if (isDev) {
    return (await import("@vitejs/plugin-react-swc")).default();
  }
  return (await import("@vitejs/plugin-react")).default();
};

const packageVersion: string = JSON.parse(
  readFileSync(path.join(__dirname, "package.json"), "utf-8")
).version;

const basePath = "/ipa/ui";

// https://vite.dev/config/
export default defineConfig(async ({ mode }) => {
  const isDev = mode === "development";
  // `vite build --outDir X` (developer/ng-e2e.sh) also passes VITE_OUT_DIR so
  // the license file lands next to the build
  const outDir = process.env.VITE_OUT_DIR || path.join(__dirname, "dist");

  return {
    base: basePath,
    define: {
      "import.meta.env.VITE_UI_VERSION": JSON.stringify(
        process.env.VITE_UI_VERSION || packageVersion
      ),
    },
    build: {
      // No source maps in production builds (they were 11.5 MB and ended up
      // in the RPM); `VITE_SOURCEMAP=true npm run build` for debugging.
      sourcemap: isDev || process.env.VITE_SOURCEMAP === "true",
      // No manualChunks: splitting React/PatternFly into vendor chunks
      // creates circular chunk imports (React undefined at start-up). The
      // lazy routes already give one chunk per page plus shared chunks.
    },
    plugins: [
      // Use SWC for development, Babel for production (due to s390x and ppc64)
      await getReactPlugin(isDev),
      license({
        thirdParty: {
          output: path.join(outDir, "COPYING"),
          includePrivate: true, // Default is false.
        },
      }),
    ],
    resolve: {
      alias: {
        src: "/src",
      },
    },
    server: {
      host: "0.0.0.0",
      origin: "http://localhost:5173",
      cors: {
        origin: "https://webui.ipa.test",
      },
    },
    test: {
      environment: "jsdom",
      // Vitest serves from "/" and ignores `base`: test with the real prefix
      env: { BASE_URL: basePath },
      alias: [
        // The CommonJS build of react-topology (package "main", which
        // vitest would load) requires ESM-only icon paths: use its ESM build
        {
          find: /^@patternfly\/react-topology$/,
          replacement: path.join(
            __dirname,
            "node_modules/@patternfly/react-topology/dist/esm/index.js"
          ),
        },
      ],
      server: {
        deps: {
          inline: [/@patternfly\/.*/],
        },
      },
      setupFiles: ["./src/setupTests.ts"],
      // Page tests take a few seconds; under load (parallel workers on a
      // shared machine) the default 5 s per test is too short
      testTimeout: 30000,
    },
  };
});
