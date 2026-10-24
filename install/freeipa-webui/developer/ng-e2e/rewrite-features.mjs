// Adapt the e2e sources to the server under test. The suite is written for
// the upstream dev environment (server "webui.ipa.test", admin password
// "Secret123") and, in places, for the freeipa-ng dev server "webui1.ipa.test"
// (developer/ng-e2e.sh default). Both live in domain "ipa.test", realm
// "IPA.TEST", base DN "dc=ipa,dc=test". Runs inside the e2e runner on a
// writable copy of cypress/e2e (.feature and step .ts files); the repository
// itself is never modified.
//
// Mappings (target values are derived from the arguments, never literals):
//   webui.ipa.test / webui1.ipa.test   -> <server-host>
//   webui1 (short name, e.g. item ids) -> <short host>
//   "webui" (server search, .feature)  -> "<short host>"
//   IPA.TEST (also @IPA.TEST, %2540IPA.TEST in URLs) -> <realm>
//   dc=ipa,dc=test                     -> base DN of <domain>
//   ipa.test as a whole word (realm domain, domain fields) -> <domain>
//   admin/root password Secret123      -> <admin-password>
// Host names the suite creates below ipa.test (myfirstserver.ipa.test, ...)
// are left alone: they are test data, not the environment.
//
// id_ranges/id_ranges.feature uses the primary RID base 30000, which lies
// inside the RID range of an ipa-server-install'ed test server's own local
// range (RID 1000 - 201000, e.g. webui1): it is moved to 300000. The
// relations between the feature's own ranges stay the same.
//
// usage: node rewrite-features.mjs <dir> <server-host> <admin-password>
//                                   [<realm> [<domain>]]
//   <realm> defaults to $NG_E2E_SERVER_REALM, <domain> to
//   $NG_E2E_SERVER_DOMAIN. Without a domain it is the lower-cased realm (the
//   ipa-server-install default), without either it is <server-host> without
//   its first label, and the realm the upper-cased domain. Pass the realm when
//   the server's host name is not in the IPA domain (e.g. ng1.ipa.test in
//   realm NG.TEST, domain ng.test).
import {
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const UPSTREAM_HOSTS = ["webui.ipa.test", "webui1.ipa.test"];
const UPSTREAM_ADMIN_PASSWORD = "Secret123";

const UPSTREAM_RID_BASE = '"30000"';
const TEST_RID_BASE = '"300000"';

/** Target environment from the server host name (+ optional overrides). */
export const targetOf = (serverHost, adminPassword, realm, domain) => {
  const dot = serverHost.indexOf(".");
  if (dot <= 0 || dot === serverHost.length - 1) {
    throw new Error(`server host '${serverHost}' is not a FQDN`);
  }
  const targetDomain = (
    domain || (realm ? realm.toLowerCase() : serverHost.slice(dot + 1))
  ).toLowerCase();
  return {
    host: serverHost,
    shortHost: serverHost.slice(0, dot),
    domain: targetDomain,
    realm: realm || targetDomain.toUpperCase(),
    baseDN: targetDomain
      .split(".")
      .map((label) => `dc=${label}`)
      .join(","),
    adminPassword,
  };
};

// Not part of a longer name: no letter, digit, "-" or "." around the match
// (the "0" of "%2540IPA.TEST" may precede a realm, see realmRe).
const domainRe = /(?<![\w.-])ipa\.test(?![\w.-])/g;
const realmRe = /(?<![A-Za-z.-])IPA\.TEST(?![\w.-])/g;
const shortRe = /\bwebui1\b/g;

/** Rewrite one file's text (`path` decides the file-specific rules). */
export const rewriteText = (text, path, target) => {
  const p = path.replace(/\\/g, "/");
  let result = text;
  for (const upstream of UPSTREAM_HOSTS) {
    result = result.split(upstream).join(target.host);
  }
  result = result
    .replace(shortRe, target.shortHost)
    .replace(realmRe, target.realm)
    .split("dc=ipa,dc=test")
    .join(target.baseDN)
    .replace(domainRe, target.domain);

  if (p.endsWith(".feature")) {
    result = result
      // the upstream server's short name, used as search text for it
      // (topology_servers/servers.feature, hostgroups/hostgroup_members)
      .replace(/"webui"/g, `"${target.shortHost}"`)
      // Examples tables: | admin | Secret123 |  and  | root | Secret123 |
      .replace(
        /^(\s*\|\s*(?:admin|root)\s*\|\s*)Secret123(\s*\|)/gm,
        (_m, pre, post) => pre + target.adminPassword + post
      )
      // Steps: ... "admin" with password "Secret123"
      .replace(
        /("(?:admin|root)" with password ")Secret123(")/g,
        (_m, pre, post) => pre + target.adminPassword + post
      );
  }
  if (p.endsWith("id_ranges/id_ranges.feature")) {
    result = result.split(UPSTREAM_RID_BASE).join(TEST_RID_BASE);
  }
  return result;
};

const isUpstream = (target) =>
  UPSTREAM_HOSTS.includes(target.host) &&
  target.realm === "IPA.TEST" &&
  target.domain === "ipa.test" &&
  target.adminPassword === UPSTREAM_ADMIN_PASSWORD;

/** Rewrite all .feature and .ts files below `dir`; returns the count. */
export const rewriteTree = (dir, target) => {
  let changed = 0;
  const walk = (path) => {
    for (const name of readdirSync(path)) {
      const full = join(path, name);
      if (statSync(full).isDirectory()) {
        walk(full);
      } else if (name.endsWith(".feature") || name.endsWith(".ts")) {
        const before = readFileSync(full, "utf8");
        const after = rewriteText(before, full, target);
        if (after !== before) {
          writeFileSync(full, after);
          changed++;
        }
      }
    }
  };
  if (!isUpstream(target)) walk(dir);
  return changed;
};

const main = () => {
  const [dir, serverHost, adminPassword, realmArg, domainArg] =
    process.argv.slice(2);
  if (!dir || !serverHost || adminPassword === undefined) {
    console.error(
      "usage: rewrite-features.mjs <dir> <server-host> <admin-password> [<realm> [<domain>]]"
    );
    process.exit(2);
  }
  const target = targetOf(
    serverHost,
    adminPassword,
    realmArg || process.env.NG_E2E_SERVER_REALM,
    domainArg || process.env.NG_E2E_SERVER_DOMAIN
  );
  const changed = rewriteTree(dir, target);
  console.log(
    `[ng-e2e] adapted ${changed} file(s) to ${target.host} ` +
      `(domain ${target.domain}, realm ${target.realm}, ${target.baseDN})`
  );
};

const invokedDirectly = () => {
  try {
    return (
      !!process.argv[1] &&
      realpathSync(process.argv[1]) ===
        realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return false;
  }
};

if (invokedDirectly()) {
  main();
}
