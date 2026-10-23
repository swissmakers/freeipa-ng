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

/** Vendor libraries in their own long-lived chunks. */
const manualChunks = (id: string): string | undefined => {
  if (!id.includes("node_modules")) return undefined;
  if (
    /node_modules\/(@patternfly\/react-topology|d3|d3-[^/]+|dagre|mobx|mobx-react|webcola)\//.test(
      id
    )
  ) {
    return "vendor-topology";
  }
  if (/node_modules\/@patternfly\//.test(id)) return "vendor-patternfly";
  if (
    /node_modules\/(react|react-dom|react-router|scheduler|@reduxjs|redux|react-redux|immer|reselect)\//.test(
      id
    )
  ) {
    return "vendor-react";
  }
  return undefined;
};

// https://vite.dev/config/
export default defineConfig(async ({ mode }) => {
  const isDev = mode === "development";
  // `vite build --outDir X` (developer/ng-e2e.sh) also passes VITE_OUT_DIR so
  // the license file lands next to the build
  const outDir = process.env.VITE_OUT_DIR || path.join(__dirname, "dist");

  return {
    base: "/ipa/modern-ui",
    define: {
      "import.meta.env.VITE_UI_VERSION": JSON.stringify(
        process.env.VITE_UI_VERSION || packageVersion
      ),
    },
    build: {
      // No source maps in production builds (they were 11.5 MB and ended up
      // in the RPM); `VITE_SOURCEMAP=true npm run build` for debugging.
      sourcemap: isDev || process.env.VITE_SOURCEMAP === "true",
      rollupOptions: {
        output: { manualChunks },
      },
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
      server: {
        deps: {
          inline: [/@patternfly\/.*/],
        },
      },
      setupFiles: ["./src/setupTests.ts"],
    },
  };
});
