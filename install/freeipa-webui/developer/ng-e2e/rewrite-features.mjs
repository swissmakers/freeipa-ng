// Adapt the upstream feature files (written for the upstream dev
// environment: server "webui.ipa.test", admin password "Secret123") to the
// server under test. Runs inside the e2e runner on a writable copy of
// cypress/e2e; the repository itself is never modified.
//
// id_ranges/id_ranges.feature uses the primary RID base 30000, which lies
// inside the RID range of an ipa-server-install'ed test server's own local
// range (RID 1000 - 201000, e.g. webui1): it is moved to 300000. The
// relations between the feature's own ranges stay the same.
//
// usage: node rewrite-features.mjs <dir> <server-host> <admin-password>
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [dir, serverHost, adminPassword] = process.argv.slice(2);
if (!dir || !serverHost || adminPassword === undefined) {
  console.error(
    "usage: rewrite-features.mjs <dir> <server-host> <admin-password>"
  );
  process.exit(2);
}

const UPSTREAM_HOST = "webui.ipa.test";
const UPSTREAM_ADMIN_PASSWORD = "Secret123";

const rewrite = (text) =>
  text
    .split(UPSTREAM_HOST)
    .join(serverHost)
    // Examples tables: | admin | Secret123 |  and  | root | Secret123 |
    .replace(
      /^(\s*\|\s*(?:admin|root)\s*\|\s*)Secret123(\s*\|)/gm,
      (_m, pre, post) => pre + adminPassword + post
    )
    // Steps: ... "admin" with password "Secret123"
    .replace(
      /("(?:admin|root)" with password ")Secret123(")/g,
      (_m, pre, post) => pre + adminPassword + post
    );

const UPSTREAM_RID_BASE = '"30000"';
const TEST_RID_BASE = '"300000"';

const rewriteFile = (path, text) => {
  let result = rewrite(text);
  if (path.replace(/\\/g, "/").endsWith("id_ranges/id_ranges.feature")) {
    result = result.split(UPSTREAM_RID_BASE).join(TEST_RID_BASE);
  }
  return result;
};

let changed = 0;
const walk = (path) => {
  for (const name of readdirSync(path)) {
    const full = join(path, name);
    if (statSync(full).isDirectory()) {
      walk(full);
    } else if (name.endsWith(".feature")) {
      const before = readFileSync(full, "utf8");
      const after = rewriteFile(full, before);
      if (after !== before) {
        writeFileSync(full, after);
        changed++;
      }
    }
  }
};

if (serverHost !== UPSTREAM_HOST || adminPassword !== UPSTREAM_ADMIN_PASSWORD) {
  walk(dir);
}
console.log(`[ng-e2e] adapted ${changed} feature file(s) to ${serverHost}`);
