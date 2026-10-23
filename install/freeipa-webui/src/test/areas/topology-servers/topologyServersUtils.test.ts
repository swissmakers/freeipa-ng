import { describe, expect, it } from "vitest";
import {
  aggregateRoles,
  apiToLocation,
  apiToLocationServers,
  apiToServerAttributes,
  apiToServerRoleEntry,
  apiToTopologyServer,
  dnsNameToString,
  isValidServiceWeight,
  messagesOf,
  serverStateOf,
  singleInstanceServices,
  TopologyServer,
} from "src/utils/topologyServersUtils";

const server = (cn: string, roles: string[]): TopologyServer => ({
  ...apiToTopologyServer({ cn: [cn] }),
  enabled_role_servrole: roles,
});

describe("topologyServersUtils", () => {
  it("converts DNS name objects and plain values", () => {
    expect(dnsNameToString({ __dns_name__: "prague" })).toBe("prague");
    expect(dnsNameToString("x")).toBe("x");
    expect(dnsNameToString(undefined)).toBe("");
  });

  it("converts a server_show entry (as returned by IPA 4.13)", () => {
    const converted = apiToTopologyServer({
      cn: ["ipa1.ipa.test"],
      ipamindomainlevel: ["1"],
      ipamaxdomainlevel: ["1"],
      iparepltopomanagedsuffix_topologysuffix: ["domain", "ca"],
      ipalocation_location: [{ __dns_name__: "prague" }],
      ipaserviceweight: ["50"],
      enabled_role_servrole: ["CA server", "IPA master"],
    });
    expect(converted).toEqual({
      cn: "ipa1.ipa.test",
      ipamindomainlevel: "1",
      ipamaxdomainlevel: "1",
      iparepltopomanagedsuffix_topologysuffix: ["domain", "ca"],
      ipalocation_location: "prague",
      ipaserviceweight: "50",
      enabled_role_servrole: ["CA server", "IPA master"],
    });
    // no location / weight: empty strings
    const bare = apiToTopologyServer({ cn: ["ipa2.ipa.test"] });
    expect(bare.ipalocation_location).toBe("");
    expect(bare.ipaserviceweight).toBe("");
    expect(bare.enabled_role_servrole).toEqual([]);
  });

  it("aggregates roles with the best status (enabled > hidden > configured > absent)", () => {
    const entries = [
      { role_servrole: "CA server", server_server: "a", status: "absent" },
      { role_servrole: "CA server", server_server: "b", status: "enabled" },
      { role_servrole: "DNS server", server_server: "a", status: "configured" },
      { role_servrole: "DNS server", server_server: "b", status: "hidden" },
      { role_servrole: "AD trust agent", server_server: "a", status: "absent" },
      { role_servrole: "KRA server", server_server: "a", status: "bogus" },
    ].map(apiToServerRoleEntry);
    expect(aggregateRoles(entries)).toEqual([
      { role_servrole: "CA server", status: "enabled", servers: ["b"] },
      { role_servrole: "DNS server", status: "hidden", servers: ["a", "b"] },
      { role_servrole: "AD trust agent", status: "absent", servers: [] },
      { role_servrole: "KRA server", status: "absent", servers: [] },
    ]);
  });

  it("derives the hide/unhide state of a server from its roles", () => {
    const roles = (statuses: string[]) =>
      statuses.map((status, i) =>
        apiToServerRoleEntry({
          role_servrole: "r" + i,
          server_server: "s",
          status,
        })
      );
    expect(serverStateOf(roles(["enabled", "absent"]))).toEqual({
      canHide: true,
      canUnhide: false,
      isHidden: false,
    });
    expect(serverStateOf(roles(["hidden", "absent"]))).toEqual({
      canHide: false,
      canUnhide: true,
      isHidden: true,
    });
  });

  it("warns about services installed on one server only (legacy svc_warning)", () => {
    // one server: no warning
    expect(singleInstanceServices([server("a", ["CA server"])])).toEqual([]);
    expect(
      singleInstanceServices([
        server("a", ["CA server", "KRA server"]),
        server("b", ["DNS server"]),
      ])
    ).toEqual(["CA", "KRA"]);
    expect(
      singleInstanceServices([
        server("a", ["CA server"]),
        server("b", ["CA server", "KRA server"]),
      ])
    ).toEqual(["KRA"]);
  });

  it("converts location_show output with servers in entry order", () => {
    const location = apiToLocation({
      idnsname: [{ __dns_name__: "prague" }],
      description: ["Office"],
      servers_server: ["b.ipa.test", "a.ipa.test"],
      dns_server: ["b.ipa.test"],
    });
    expect(location).toEqual({
      idnsname: "prague",
      description: "Office",
      servers_server: ["b.ipa.test", "a.ipa.test"],
      dns_server: ["b.ipa.test"],
    });
    const servers = apiToLocationServers(
      {
        "a.ipa.test": {
          cn: ["a.ipa.test"],
          ipaserviceweight: ["100"],
          service_relative_weight: ["66.7%"],
        },
        "b.ipa.test": {
          cn: ["b.ipa.test"],
          ipaserviceweight: ["50"],
          service_relative_weight: ["33.3%"],
          enabled_role_servrole: ["DNS server"],
        },
      },
      location.servers_server
    );
    expect(servers.map((s) => s.cn)).toEqual(["b.ipa.test", "a.ipa.test"]);
    expect(servers[0]).toEqual({
      cn: "b.ipa.test",
      ipaserviceweight: "50",
      service_relative_weight: "33.3%",
      enabled_role_servrole: ["DNS server"],
    });
    expect(apiToLocationServers(undefined, [])).toEqual([]);
  });

  it("reads the role attributes of config_show", () => {
    const attributes = apiToServerAttributes({
      ca_renewal_master_server: "a.ipa.test",
      dnssec_key_master_server: "b.ipa.test",
      pkinit_server_server: ["a.ipa.test", "b.ipa.test"],
      ca_server_server: ["a.ipa.test"],
      ca_server_hidden_server: ["c.ipa.test"],
      dns_server_hidden_server: ["c.ipa.test", "d.ipa.test"],
    });
    expect(attributes.caRenewalMaster).toBe("a.ipa.test");
    expect(attributes.dnssecKeyMaster).toBe("b.ipa.test");
    expect(attributes.pkinitServers).toEqual(["a.ipa.test", "b.ipa.test"]);
    expect(attributes.hiddenServers.sort()).toEqual([
      "c.ipa.test",
      "d.ipa.test",
    ]);
    expect(apiToServerAttributes({}).dnssecKeyMaster).toBe("");
  });

  it("returns the result messages without VersionMissing", () => {
    expect(
      messagesOf({
        messages: [
          { type: "warning", name: "VersionMissing", message: "no version" },
          {
            type: "warning",
            name: "ServiceRestartRequired",
            message: "Service named.service requires restart",
            code: 13025,
          },
        ],
      })
    ).toEqual([
      {
        type: "warning",
        name: "ServiceRestartRequired",
        message: "Service named.service requires restart",
        code: 13025,
      },
    ]);
    expect(messagesOf(undefined)).toEqual([]);
  });

  it("validates service weights (empty = default, 0 to 65535)", () => {
    expect(isValidServiceWeight("")).toBe(true);
    expect(isValidServiceWeight("0")).toBe(true);
    expect(isValidServiceWeight("65535")).toBe(true);
    expect(isValidServiceWeight("65536")).toBe(false);
    expect(isValidServiceWeight("-1")).toBe(false);
    expect(isValidServiceWeight("1.5")).toBe(false);
  });
});
