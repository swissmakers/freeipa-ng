/**
 * IPA responses of the topology-servers tests, shaped like the answers of
 * the test server webui1 (FreeIPA 4.13.4).
 */
import { findOutput, showOutput } from "src/test/rpcMock";
import { adminMetadata } from "src/test/render";

export const LOCAL_HOST = "ipa1.ipa.test";

export const serverEntry = (
  cn: string,
  extra: Record<string, unknown> = {}
): Record<string, unknown> => ({
  cn: [cn],
  ipamindomainlevel: ["1"],
  ipamaxdomainlevel: ["1"],
  iparepltopomanagedsuffix_topologysuffix: ["domain", "ca"],
  dn: `cn=${cn},cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test`,
  ...extra,
});

export const SERVERS = [
  serverEntry(LOCAL_HOST, {
    enabled_role_servrole: [
      "CA server",
      "DNS server",
      "IPA master",
      "KRA server",
    ],
    ipalocation_location: [{ __dns_name__: "prague" }],
    ipaserviceweight: ["50"],
  }),
  serverEntry("ipa2.ipa.test", {
    enabled_role_servrole: ["DNS server", "IPA master"],
  }),
];

export const roleEntries = (server: string, hidden = false) =>
  [
    ["AD trust agent", "absent"],
    ["AD trust controller", "absent"],
    ["CA server", hidden ? "hidden" : "enabled"],
    ["DNS server", hidden ? "hidden" : "enabled"],
    ["IPA master", hidden ? "hidden" : "enabled"],
    ["KRA server", "absent"],
  ].map(([role, status]) => ({
    role_servrole: role,
    server_server: server,
    status,
  }));

export const configShow = (extra: Record<string, unknown> = {}) =>
  showOutput({
    ipasearchrecordslimit: ["100"],
    ca_renewal_master_server: LOCAL_HOST,
    ca_server_server: [LOCAL_HOST],
    dns_server_server: [LOCAL_HOST, "ipa2.ipa.test"],
    ipa_master_server: [LOCAL_HOST, "ipa2.ipa.test"],
    kra_server_server: [LOCAL_HOST],
    pkinit_server_server: [LOCAL_HOST],
    ...extra,
  });

export const locationFind = (names: [string, string?][]) =>
  findOutput(
    names.map(([name, description]) => ({
      idnsname: [{ __dns_name__: name }],
      ...(description ? { description: [description] } : {}),
      dn: `idnsname=${name},cn=locations,cn=etc,dc=ipa,dc=test`,
    }))
  );

/** Logged-in admin; env.host is the server the UI talks to. */
export const metadata = () => {
  const base = adminMetadata();
  return {
    ...base,
    environment: { ...base.environment, host: LOCAL_HOST },
  };
};

export const versionMessage = {
  type: "warning",
  name: "VersionMissing",
  message: "API Version number was not sent",
  code: 13001,
  data: { server_version: "2.257" },
};
