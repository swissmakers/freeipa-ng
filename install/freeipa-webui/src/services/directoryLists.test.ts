import { afterEach, expect, it } from "vitest";
import { setupStore } from "src/store/store";
import {
  mockIpaServer,
  findOutput,
  showOutput,
  MockIpaServer,
} from "src/test/rpcMock";
import { api } from "./rpc";
import { dnsZonesApi } from "./rpcDnsZones";
import { summarizeDnsRecord } from "src/utils/dnsRecordUtils";

let server: MockIpaServer;
afterEach(() => server?.restore());

const list = (objName: string, objAttr: string, active = false) =>
  setupStore()
    .dispatch(
      api.endpoints.gettingGeneric.initiate({
        objName,
        objAttr,
        searchValue: "",
        listSummary: true,
        sizeLimit: 0,
        startIdx: 0,
        stopIdx: 2,
        ...(active ? { userFilters: { nsaccountlock: false } } : {}),
      })
    )
    .unwrap();

it("uses a single find for small user lists and filters locked accounts before paging", async () => {
  const users = [
    { uid: ["a"] },
    { uid: ["b"], nsaccountlock: true },
    { uid: ["c"], nsaccountlock: false },
    { uid: ["d"] },
  ];
  server = mockIpaServer({ handlers: { user_find: () => findOutput(users) } });
  const { result } = await list("user", "uid", true);
  expect(result).toMatchObject({
    count: 2,
    totalCount: 3,
    results: [{ result: users[0] }, { result: users[2] }],
  });
  expect(server.callsOf("user_find")[0].options).toMatchObject({
    no_members: true,
    pkey_only: false,
    sizelimit: 100,
  });
  expect(server.callsOf("batch")).toHaveLength(0);
});
it("uses group descriptions from the search without a second request", async () => {
  const group = {
    cn: ["ops"],
    description: ["Operations"],
    gidnumber: ["1200"],
  };
  server = mockIpaServer({
    handlers: { group_find: () => findOutput([group]) },
  });
  const { result } = await list("group", "cn");
  expect(result).toMatchObject({ totalCount: 1, results: [{ result: group }] });
  expect(server.callsOf("batch")).toHaveLength(0);
});
it("preserves all pages when the summary search is truncated", async () => {
  const groups = ["one", "two", "three"].map((id) => ({ cn: [id] }));
  server = mockIpaServer({
    handlers: {
      group_find: (_args, options) =>
        options.pkey_only
          ? findOutput(groups)
          : findOutput([groups[0]], { truncated: true }),
      group_show: ([id]) => showOutput({ cn: [id] }),
    },
  });
  const { result } = await list("group", "cn");
  expect(result).toMatchObject({ count: 2, totalCount: 3, truncated: false });
  expect(server.callsOf("group_show")).toHaveLength(2);
});
it("keeps distinct targets under their own DNS type", () => {
  const record = summarizeDnsRecord({
    idnsname: [{ __dns_name__: "@" }],
    nsrecord: ["one.test.", "two.test.", "one.test."],
    txtrecord: ["one.test."],
    certrecord: ["test cert"],
  });
  expect(record.dnsrecord_types).toBe("NS, TXT, CERT");
  expect(record.dnsrecord_data).toBe(
    "NS: one.test., two.test.\nTXT: one.test.\nCERT: test cert"
  );
});
it("does not overwrite the structured record data with the summary", () => {
  const dnsrecords = ["1 2 3 a.", "1 2 3 b."].map((dnsdata) => ({
    dnsdata,
    dnstype: "SRV",
  }));
  const record = summarizeDnsRecord({ dnsrecords });
  expect(record.dnsrecord_types).toBe("SRV");
  expect(record.dnsrecords).toEqual(dnsrecords);
});

it("shows all DNS pages but only fetches details of the requested page in large zones", async () => {
  const records = Array.from({ length: 105 }, (_, i) => ({
    idnsname: [{ __dns_name__: "node" + i }],
  }));
  server = mockIpaServer({
    handlers: {
      dnsrecord_find: (_args, options) =>
        options.pkey_only
          ? findOutput(records)
          : findOutput(records.slice(0, 100), { truncated: true }),
      dnsrecord_show: ([, id]) =>
        showOutput({
          idnsname: [{ __dns_name__: id }],
          arecord: ["192.0.2.1"],
        }),
    },
  });
  const result = await setupStore()
    .dispatch(
      dnsZonesApi.endpoints.dnsRecordFind.initiate({
        dnsZoneId: "example.test.",
        recordName: "",
        startIdx: 50,
        stopIdx: 100,
      })
    )
    .unwrap();
  expect(result.count).toBe(105);
  expect(result.result).toHaveLength(50);
  expect(result.result[0]).toMatchObject({
    idnsname: "node50",
    dnsrecord_types: "A",
    dnsrecord_data: "192.0.2.1",
  });
  expect(server.callsOf("dnsrecord_show")).toHaveLength(50);
});
