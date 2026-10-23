/**
 * IPA responses of the topology-replication tests, shaped like the answers
 * of the test server webui1 (FreeIPA 4.13.4), with a three-server topology.
 */
import {
  findOutput,
  MockIpaServerOptions,
  rpcError,
  RpcHandler,
  showOutput,
} from "src/test/rpcMock";

export const SERVERS = ["ipa1.ipa.test", "ipa2.ipa.test", "ipa3.ipa.test"];

export const serverEntry = (cn: string, suffixes = ["domain", "ca"]) => ({
  cn: [cn],
  dn: `cn=${cn},cn=masters,cn=ipa,cn=etc,dc=ipa,dc=test`,
  ipamindomainlevel: ["1"],
  ipamaxdomainlevel: ["1"],
  iparepltopomanagedsuffix_topologysuffix: suffixes,
});

export const suffixEntry = (cn: string, root: string) => ({
  cn: [cn],
  dn: `cn=${cn},cn=topology,cn=ipa,cn=etc,dc=ipa,dc=test`,
  iparepltopoconfroot: [root],
});

export const SUFFIXES = [
  suffixEntry("ca", "o=ipaca"),
  suffixEntry("domain", "dc=ipa,dc=test"),
];

export const segmentEntry = (
  left: string,
  right: string,
  extra: Record<string, unknown> = {}
) => ({
  cn: [`${left}-to-${right}`],
  dn: `cn=${left}-to-${right},cn=domain,cn=topology,cn=ipa,cn=etc,dc=ipa,dc=test`,
  iparepltoposegmentleftnode: [left],
  iparepltoposegmentrightnode: [right],
  iparepltoposegmentdirection: ["both"],
  ...extra,
});

export const SEGMENT_RIGHTS = {
  cn: "rscwo",
  iparepltoposegmentdirection: "rscwo",
  iparepltoposegmentleftnode: "rscwo",
  iparepltoposegmentrightnode: "rscwo",
  nsds5replicaenabled: "rscwo",
  nsds5replicastripattrs: "rscwo",
  nsds5replicatedattributelist: "rscwo",
  nsds5replicatedattributelisttotal: "rscwo",
  nsds5replicatimeout: "rscwo",
  objectclass: "rscwo",
};

/**
 * Stateful topology: segments per suffix, add/del/mod change them. Returns
 * handlers for mockIpaServer.
 */
export const topologyHandlers = (
  initial: Record<string, Record<string, unknown>[]> = {
    domain: [
      segmentEntry("ipa1.ipa.test", "ipa2.ipa.test"),
      segmentEntry("ipa2.ipa.test", "ipa3.ipa.test"),
    ],
    ca: [segmentEntry("ipa1.ipa.test", "ipa2.ipa.test")],
  }
): NonNullable<MockIpaServerOptions["handlers"]> => {
  const segments: Record<string, Record<string, unknown>[]> = {
    domain: [...(initial.domain ?? [])],
    ca: [...(initial.ca ?? [])],
  };
  const find = (suffix: string, cn: string) =>
    (segments[suffix] ?? []).find((s) => (s.cn as string[])[0] === cn);

  const handlers: Record<string, RpcHandler> = {
    server_find: () => findOutput(SERVERS.map((s) => serverEntry(s))),
    topologysuffix_find: ([criteria]) =>
      findOutput(
        SUFFIXES.filter(
          (s) => !criteria || (s.cn[0] as string).includes(criteria as string)
        )
      ),
    topologysuffix_show: ([cn]) => {
      const entry = SUFFIXES.find((s) => s.cn[0] === cn);
      if (!entry) {
        return rpcError(4001, "NotFound", `${cn}: suffix not found`);
      }
      return showOutput(
        {
          ...entry,
          attributelevelrights: {
            cn: "rscwo",
            iparepltopoconfroot: "rscwo",
            objectclass: "rscwo",
          },
        },
        cn as string
      );
    },
    topologysuffix_mod: ([cn], options) =>
      showOutput(
        suffixEntry(cn as string, options.iparepltopoconfroot as string),
        cn as string
      ),
    topologysuffix_verify: ([cn]) => ({
      result:
        cn === "domain"
          ? {
              in_order: true,
              connect_errors: [],
              max_agmts: 4,
              max_agmts_errors: [],
            }
          : {
              in_order: false,
              connect_errors: [
                ["ipa3.ipa.test", ["ipa3.ipa.test"], ["ipa1.ipa.test"]],
              ],
              max_agmts: 4,
              max_agmts_errors: [],
            },
    }),
    topologysegment_find: ([suffix, criteria]) =>
      findOutput(
        (segments[suffix as string] ?? []).filter(
          (s) =>
            !criteria ||
            ((s.cn as string[])[0] as string).includes(criteria as string)
        )
      ),
    topologysegment_show: ([suffix, cn]) => {
      const entry = find(suffix as string, cn as string);
      if (!entry) return rpcError(4001, "NotFound", `${cn}: segment not found`);
      return showOutput(
        { ...entry, attributelevelrights: SEGMENT_RIGHTS },
        cn as string
      );
    },
    topologysegment_add: ([suffix, cn], options) => {
      const left = options.iparepltoposegmentleftnode as string;
      const right = options.iparepltoposegmentrightnode as string;
      if (left === right) {
        return rpcError(
          3009,
          "ValidationError",
          "invalid 'leftnode': left node and right node must not be the same"
        );
      }
      const entry = {
        ...segmentEntry(left, right),
        cn: [(cn as string) ?? `${left}-to-${right}`],
      };
      segments[suffix as string].push(entry);
      return showOutput(entry, entry.cn[0]);
    },
    topologysegment_mod: ([suffix, cn], options) => {
      const entry = find(suffix as string, cn as string);
      if (!entry) return rpcError(4001, "NotFound", `${cn}: segment not found`);
      Object.entries(options).forEach(([key, value]) => {
        if (key === "version") return;
        entry[key] = value === "" ? undefined : [String(value)];
      });
      return showOutput(entry, cn as string);
    },
    topologysegment_del: ([suffix, cn]) => {
      if (cn === "ipa2.ipa.test-to-ipa3.ipa.test") {
        return rpcError(
          4203,
          "DatabaseError",
          "Server is unwilling to perform: Removal of Segment disconnects topology.Deletion not allowed."
        );
      }
      segments[suffix as string] = segments[suffix as string].filter(
        (s) => (s.cn as string[])[0] !== cn
      );
      return {
        result: { failed: [] },
        value: [cn],
        summary: `Deleted segment "${cn}"`,
      };
    },
    topologysegment_reinitialize: ([, cn], options) => ({
      result: true,
      value: options.stop
        ? `Stopping of replication refresh for segment: "${cn}" requested.`
        : `Replication refresh for segment: "${cn}" requested.`,
      summary: `Replication refresh for segment: "${cn}" requested.`,
    }),
  };
  return handlers;
};
