import {
  api,
  Command,
  getBatchCommand,
  BatchRPCResponse,
  FindRPCResponse,
  getCommand,
  BatchResult,
  findSummaries,
  SUMMARY_LIMIT,
} from "./rpc";
// utils
import { API_VERSION_BACKUP } from "../utils/utils";
import { summarizeDnsRecord } from "src/utils/dnsRecordUtils";
// Data types
import {
  DNSRecord,
  DnsRecordType,
  dnsZoneType,
  RecordTypeData,
} from "src/utils/datatypes/globalDataTypes";

/**
 * DNS zones-related endpoints: useDnsZonesFindQuery, useGetDnsZonesFullDataQuery,
                            useSearchDnsZonesEntriesMutation, useAddDnsZoneMutation,
                            useDnsZoneDeleteMutation
 *
 * API commands:
 * - dnszone_find: https://freeipa.readthedocs.io/en/latest/api/dnszone_find.html
 * - dnszone_show: https://freeipa.readthedocs.io/en/latest/api/dnszone_show.html
 * - dnszone_add: https://freeipa.readthedocs.io/en/latest/api/dnszone_add.html
 * - dnszone_del: https://freeipa.readthedocs.io/en/latest/api/dnszone_del.html
 */

interface DnsZonesFullDataPayload {
  searchValue: string;
  apiVersion: string;
  sizelimit: number;
  startIdx: number;
  stopIdx: number;
}

export interface AddDnsZonePayload {
  idnsname?: string;
  nameFromIp?: string;
  skipOverlapCheck?: boolean;
  version?: string;
}

export interface DnsZoneModPayload {
  idnsname: string;
  idnssoamname?: string;
  idnssoarname?: string;
  idnssoarefresh?: string;
  idnssoaretry?: string;
  idnssoaexpire?: string;
  idnssoaminimum?: string;
  dnsdefaultttl?: string;
  dnsttl?: string;
  idnsallowdynupdate?: boolean;
  idnsupdatepolicy?: string;
  idnsallowquery?: string[];
  idnsallowtransfer?: string[];
  idnsforwarders?: string[];
  idnsforwardpolicy?: string;
  idnsallowsyncptr?: boolean;
  idnssecinlinesigning?: boolean;
  nsec3paramrecord?: string;
}

interface FindDnsRecordPayload {
  dnsZoneId: string;
  recordName: string;
  startIdx?: number;
  stopIdx?: number;
}

interface ShowDnsRecordPayload {
  dnsZoneId: string;
  recordName: string;
  version?: string;
}

interface DnsRecordBatchResponse {
  error: FindRPCResponse["error"];
  id: string;
  principal: string;
  version: string;
  result: DNSRecord[];
  count: number;
}

// Base interface with required fields
interface AddDnsRecordPayload {
  dnsZoneId: string;
  recordName: string;
  recordType: DnsRecordType;
  structured?: boolean;
  version?: string;
}

// Extended interface with dynamic field support and all DNS record fields
export type DynamicAddDnsRecordPayload = AddDnsRecordPayload & RecordTypeData;

export interface DeleteDnsRecordPayload {
  dnsZoneId: string;
  recordNames: string[];
  version?: string;
}

export interface DynamicDeleteDnsRecordPayload {
  dnsZoneId: string;
  recordName: string;
  recordTypeName: string; // E.g. 'arecord', 'cnamerecord', etc.
  dataToDelete: string[];
  version?: string;
}

export interface ModDnsRecordPayload {
  dnsZoneId: string;
  recordName: string;
  dnsttl?: number;
  all?: boolean;
  rights?: boolean;
  version?: string;
}

export interface DynamicModDnsRecordPayload extends ModDnsRecordPayload {
  [key: string]: string | number | boolean | undefined;
}

interface ModDnsRecordParams {
  dnsttl?: number;
  all?: boolean;
  rights?: boolean;
  version?: string;
  [key: string]: string | number | boolean | undefined;
}

const recordTypeNames = [
  {
    name: "A",
    type: "arecord",
  },
  {
    name: "AAAA",
    type: "aaaarecord",
  },
  {
    name: "A6",
    type: "a6record",
  },
  {
    name: "AFSDB",
    type: "afsdbrecord",
  },
  {
    name: "CERT",
    type: "certrecord",
  },
  {
    name: "CNAME",
    type: "cnamerecord",
  },
  {
    name: "DNAME",
    type: "dnamerecord",
  },
  {
    name: "DS",
    type: "dsrecord",
  },
  {
    name: "DLV",
    type: "dlvrecord",
  },
  {
    name: "KX",
    type: "kxrecord",
  },
  {
    name: "LOC",
    type: "locrecord",
  },
  {
    name: "MX",
    type: "mxrecord",
  },
  {
    name: "NAPTR",
    type: "naptrrecord",
  },
  {
    name: "NS",
    type: "nsrecord",
  },
  {
    name: "PTR",
    type: "ptrrecord",
  },
  {
    name: "SRV",
    type: "srvrecord",
  },
  {
    name: "SSHFP",
    type: "sshfprecord",
  },
  {
    name: "TLSA",
    type: "tlsarecord",
  },
  {
    name: "TXT",
    type: "txtrecord",
  },
  {
    name: "URI",
    type: "urirecord",
  },
];

export const dnsZonesApi = api.injectEndpoints({
  endpoints: (build) => ({
    /**
     * Find DNS zones full data
     * @param {DnsZonesFullDataPayload} payload - The payload containing search parameters
     * @returns {BatchRPCResponse} - List of DNS zones full data
     *
     */
    getDnsZonesFullData: build.query<BatchRPCResponse, DnsZonesFullDataPayload>(
      {
        async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
          const { searchValue, apiVersion, sizelimit, startIdx, stopIdx } =
            payloadData;

          if (apiVersion === undefined) {
            return {
              error: {
                status: "CUSTOM_ERROR",
                data: "",
                error: "API version not available",
              },
            };
          }

          // FETCH DNS ZONES DATA VIA "dnszone_find" COMMAND
          // Prepare search parameters
          const dnsZonesIdsParams = {
            pkey_only: true,
            sizelimit: sizelimit,
            version: apiVersion,
          };

          // Prepare payload
          const payloadDataDnsZones: Command = {
            method: "dnszone_find",
            params: [[searchValue], dnsZonesIdsParams],
          };

          // Make call using 'fetchWithBQ'
          const getResultDnsZones = await fetchWithBQ(
            getCommand(payloadDataDnsZones)
          );
          // Return possible errors
          if (getResultDnsZones.error) {
            return { error: getResultDnsZones.error };
          }
          // If no error: cast and assign 'ids'
          const responseDataDnsZones =
            getResultDnsZones.data as FindRPCResponse;

          const dnsZonesIds: string[] = [];
          const dnsZonesItemsCount = responseDataDnsZones.result.result
            .length as number;

          for (let i = startIdx; i < dnsZonesItemsCount && i < stopIdx; i++) {
            const dnsZoneId = responseDataDnsZones.result.result[
              i
            ] as dnsZoneType;
            const dnsName = dnsZoneId.idnsname[0]["__dns_name__"];
            if (dnsName) {
              dnsZonesIds.push(dnsName as string);
            }
          }

          // FETCH DNS ZONE DATA VIA "dnszone_show" COMMAND
          const commands: Command[] = [];
          dnsZonesIds.forEach((dnsZoneId) => {
            commands.push({
              method: "dnszone_show",
              params: [[dnsZoneId], {}],
            });
          });

          const dnsZonesShowResult = await fetchWithBQ(
            getBatchCommand(commands, apiVersion)
          );

          const response = dnsZonesShowResult.data as BatchRPCResponse;
          if (response) {
            response.result.totalCount = dnsZonesItemsCount;
          }

          // Return results
          return { data: response };
        },
      }
    ),
    /**
     * Add DNS zone
     * @param {AddDnsZonePayload} payload - The payload containing new DNS zone data
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    addDnsZone: build.mutation<FindRPCResponse, AddDnsZonePayload>({
      query: (payload) => {
        const params = {
          version: payload.version || API_VERSION_BACKUP,
        };

        // Check which parameters are provided
        if (payload.nameFromIp !== undefined && payload.nameFromIp !== "") {
          params["name_from_ip"] = payload.nameFromIp;
        }

        if (
          payload.skipOverlapCheck !== undefined &&
          payload.skipOverlapCheck !== false
        ) {
          params["skip_overlap_check"] = payload.skipOverlapCheck;
        }

        const idnsname = payload.idnsname !== "" ? [payload.idnsname] : [];

        return getCommand({
          method: "dnszone_add",
          params: [idnsname, params],
        });
      },
    }),
    /**
     * Delete DNS zones
     * @param {string[]} dnsZoneIds - The IDs of the DNS zones to delete
     * @returns {Promise<BatchRPCResponse>} - Promise with the response data
     */
    dnsZoneDelete: build.mutation<BatchRPCResponse, string[]>({
      query: (dnsZoneIds) => {
        const commands: Command[] = [];
        dnsZoneIds.forEach((dnsZoneId) => {
          commands.push({
            method: "dnszone_del",
            params: [[dnsZoneId], {}],
          });
        });

        return getBatchCommand(commands, API_VERSION_BACKUP);
      },
    }),
    /**
     * Disable DNS zones
     * @param {string[]} dnsZoneIds - The IDs of the DNS zones to disable
     * @returns {Promise<BatchRPCResponse>} - Promise with the response data
     */
    dnsZoneDisable: build.mutation<BatchRPCResponse, string[]>({
      query: (dnsZoneIds) => {
        const commands: Command[] = [];
        dnsZoneIds.forEach((dnsZoneId) => {
          commands.push({
            method: "dnszone_disable",
            params: [[dnsZoneId], {}],
          });
        });

        return getBatchCommand(commands, API_VERSION_BACKUP);
      },
    }),
    /**
     * Enable DNS zones
     * @param {string[]} dnsZoneIds - The IDs of the DNS zones to enable
     * @returns {Promise<BatchRPCResponse>} - Promise with the response data
     */
    dnsZoneEnable: build.mutation<BatchRPCResponse, string[]>({
      query: (dnsZoneIds) => {
        const commands: Command[] = [];
        dnsZoneIds.forEach((dnsZoneId) => {
          commands.push({
            method: "dnszone_enable",
            params: [[dnsZoneId], {}],
          });
        });

        return getBatchCommand(commands, API_VERSION_BACKUP);
      },
    }),
    /**
     * Get DNS zone details
     * @param {string} dnsZoneId - DNS zone ID to fetch details for
     * @returns {Promise<BatchResponse>} - Promise with the response data
     */
    dnsZoneDetails: build.query<BatchRPCResponse, string>({
      query: (dnsZoneId) => {
        const commands: Command[] = [];

        commands.push({
          method: "dnszone_show",
          params: [[dnsZoneId], { all: true, rights: true }],
        });

        commands.push({
          method: "permission_show",
          params: [["Manage DNS zone " + dnsZoneId], {}],
        });

        return getBatchCommand(commands, API_VERSION_BACKUP);
      },
    }),
    /**
     * Update existing DNS zone
     * @param {DnsZoneModPayload} payload - The payload containing DNS zone data to update
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    dnsZoneMod: build.mutation<FindRPCResponse, DnsZoneModPayload>({
      query: (payload) => {
        const params: Record<string, unknown> = {
          all: true,
          rights: true,
          version: API_VERSION_BACKUP,
        };

        const optionalKeys: Array<keyof Omit<DnsZoneModPayload, "idnsname">> = [
          "idnssoamname",
          "idnssoarname",
          "idnssoarefresh",
          "idnssoaretry",
          "idnssoaexpire",
          "idnssoaminimum",
          "dnsdefaultttl",
          "dnsttl",
          "idnsallowdynupdate",
          "idnsupdatepolicy",
          "idnsallowquery",
          "idnsallowtransfer",
          "idnsforwarders",
          "idnsforwardpolicy",
          "idnsallowsyncptr",
          "idnssecinlinesigning",
          "nsec3paramrecord",
        ];

        optionalKeys.forEach((key) => {
          const value = payload[key];
          if (value !== undefined) {
            params[key] = value.toString();
          }
        });

        return getCommand({
          method: "dnszone_mod",
          params: [[payload.idnsname], params],
        });
      },
    }),
    /**
     * Add permission to DNS zone
     * @param {string} dnsZoneId - The ID of the DNS zone to add
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    addDnsZonePermission: build.mutation<FindRPCResponse, string>({
      query: (dnsZoneId) => {
        return getCommand({
          method: "dnszone_add_permission",
          params: [
            [dnsZoneId],
            {
              version: API_VERSION_BACKUP,
            },
          ],
        });
      },
    }),
    /**
     * Remove permission from DNS zone
     * @param {string} dnsZoneId - The ID of the DNS zone to remove
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    removeDnsZonePermission: build.mutation<FindRPCResponse, string>({
      query: (dnsZoneId) => {
        return getCommand({
          method: "dnszone_remove_permission",
          params: [
            [dnsZoneId],
            {
              version: API_VERSION_BACKUP,
            },
          ],
        });
      },
    }),
    dnsRecordFind: build.query<DnsRecordBatchResponse, FindDnsRecordPayload>({
      extraOptions: { rejectRpcErrors: true },
      async queryFn(
        { dnsZoneId, recordName, startIdx = 0, stopIdx },
        queryApi,
        _extra,
        fetchWithBQ
      ) {
        const command = {
          method: "dnsrecord_find",
          params: [[dnsZoneId, recordName], { pkey_only: true, sizelimit: 0 }],
        };
        const summaries =
          startIdx < SUMMARY_LIMIT
            ? await findSummaries(command, queryApi)
            : undefined;
        const search = summaries ?? (await fetchWithBQ(getCommand(command)));
        if (search.error) return { error: search.error };
        const response = search.data as FindRPCResponse;
        const { count, result } = response.result;
        const page = (result as unknown as Record<string, unknown>[]).slice(
          startIdx,
          stopIdx
        );
        if (summaries || !page.length) {
          return {
            data: { ...response, count, result: page.map(summarizeDnsRecord) },
          };
        }

        const commands = page.map((entry) => ({
          method: "dnsrecord_show",
          params: [
            [
              dnsZoneId,
              (entry.idnsname as dnsZoneType["idnsname"])[0]["__dns_name__"],
            ],
            {},
          ],
        }));
        const details = await fetchWithBQ(getBatchCommand(commands));
        if (details.error) return { error: details.error };
        const records = (details.data as BatchRPCResponse).result
          .results as unknown as BatchResult[];
        if (records.some((record) => !record.result)) {
          return {
            error: {
              status: "CUSTOM_ERROR",
              error: "Cannot load DNS record details",
            },
          };
        }
        return {
          data: {
            ...response,
            count,
            result: records.map((entry) => summarizeDnsRecord(entry.result)),
          },
        };
      },
    }),
    /**
     * Add DNS record
     * @param {DynamicAddDnsRecordPayload} payload - The payload containing DNS zone ID and record data
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    addDnsRecord: build.mutation<FindRPCResponse, DynamicAddDnsRecordPayload>({
      query: (payload) => {
        const apiVersion = payload.version || API_VERSION_BACKUP;

        const params: Record<string, unknown> = {
          version: apiVersion,
        };

        // Dynamically add all fields from payload except core ones
        const coreFields = new Set([
          "dnsZoneId",
          "recordName",
          "recordType",
          "version",
        ]);

        Object.entries(payload).forEach(([key, value]) => {
          if (!coreFields.has(key) && value !== undefined && value !== null) {
            params[key] = value;
          }
        });

        params.structured = payload?.structured;

        return getCommand({
          method: "dnsrecord_add",
          params: [[payload.dnsZoneId, payload.recordName], params],
        });
      },
    }),
    /**
     * Delete DNS records
     * @param {DeleteDnsRecordPayload} payload - The payload containing DNS zone ID and record data
     * @returns {Promise<BatchRPCResponse>} - Promise with the response data
     */
    dnsRecordDelete: build.mutation<BatchRPCResponse, DeleteDnsRecordPayload>({
      query: (payload) => {
        const commands: Command[] = [];
        payload.recordNames.forEach((recordName) => {
          commands.push({
            method: "dnsrecord_del",
            params: [[payload.dnsZoneId, recordName], { del_all: true }],
          });
        });

        return getBatchCommand(commands, API_VERSION_BACKUP);
      },
    }),
    /**
     * Show details of a DNS record
     * @param {ShowDnsRecordPayload} payload - The payload containing DNS zone ID and record name
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    showDnsRecord: build.query<FindRPCResponse, ShowDnsRecordPayload>({
      query: (payload) => {
        const apiVersion = payload.version || API_VERSION_BACKUP;

        return getCommand({
          method: "dnsrecord_show",
          params: [
            [payload.dnsZoneId, payload.recordName],
            { all: true, rights: true, structured: true, version: apiVersion },
          ],
        });
      },
    }),
    /**
     * Modify DNS record
     * @param {ModDnsRecordPayload | DynamicModDnsRecordPayload} payload - The payload containing DNS zone ID and record data
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    modDnsRecord: build.mutation<
      FindRPCResponse,
      ModDnsRecordPayload | DynamicModDnsRecordPayload
    >({
      query: (payload) => {
        const apiVersion = payload.version || API_VERSION_BACKUP;
        const params: ModDnsRecordParams = {
          ...payload,
          structured: true,
          version: apiVersion,
        };

        if (payload.all) {
          params.all = true;
        }
        if (payload.rights) {
          params.rights = true;
        }

        // Add the record type to the params based on the record type name
        const recordType = recordTypeNames.find(
          (recordType) =>
            recordType.name ===
            (payload as DynamicModDnsRecordPayload).recordType
        );

        const recordTypeForApi = recordType?.type;
        if (recordTypeForApi !== undefined) {
          params[recordTypeForApi] = (
            payload as DynamicModDnsRecordPayload
          ).originalValue;
        }

        // Remove unnecessary params to dump the rest of them to the API
        if ("recordName" in params) delete params.recordName;
        if ("dnsZoneId" in params) delete params.dnsZoneId;
        if ("recordType" in params) delete params.recordType;
        if ("originalValue" in params) delete params.originalValue;

        return getCommand({
          method: "dnsrecord_mod",
          params: [[payload.dnsZoneId, payload.recordName], params],
        });
      },
    }),
    /**
     * Delete DNS record (from the Settings page)
     * @param {DynamicDeleteDnsRecordPayload} payload - The payload containing DNS zone ID and record data
     * @returns {Promise<FindRPCResponse>} - Promise with the response data
     */
    deleteDnsRecordFromSettings: build.mutation<
      FindRPCResponse,
      DynamicDeleteDnsRecordPayload
    >({
      query: (payload) => {
        const arecord = payload.recordTypeName;
        return getCommand({
          method: "dnsrecord_del",
          params: [
            [payload.dnsZoneId, payload.recordName],
            {
              [arecord]: payload.dataToDelete,
              structured: true,
              version: payload.version || API_VERSION_BACKUP,
            },
          ],
        });
      },
    }),
  }),
  overrideExisting: false,
});

export const {
  useGetDnsZonesFullDataQuery,
  useAddDnsZoneMutation,
  useDnsZoneDeleteMutation,
  useDnsZoneDisableMutation,
  useDnsZoneEnableMutation,
  useDnsZoneDetailsQuery,
  useDnsZoneModMutation,
  useAddDnsZonePermissionMutation,
  useRemoveDnsZonePermissionMutation,
  useDnsRecordFindQuery,
  useAddDnsRecordMutation,
  useDnsRecordDeleteMutation,
  useShowDnsRecordQuery,
  useModDnsRecordMutation,
  useDeleteDnsRecordFromSettingsMutation,
} = dnsZonesApi;
