import React from "react";
import { Link } from "react-router";
import { api, getCommand, FindRPCResponse } from "src/services/rpc";
import { dnsRecordPath } from "src/utils/dnsNavigation";

const dnsNavigationApi = api.injectEndpoints({
  endpoints: (build) => ({
    navigationDnsZones: build.query<string[], void>({
      query: () =>
        getCommand({
          method: "dnszone_find",
          params: [[], { pkey_only: true, sizelimit: 0 }],
        }),
      transformResponse: (response: FindRPCResponse) => {
        const entries = response.result.result as unknown as Record<
          string,
          unknown
        >[];
        return Array.isArray(entries)
          ? entries.flatMap((entry) =>
              Array.isArray(entry.idnsname)
                ? entry.idnsname.filter(
                    (v): v is string => typeof v === "string"
                  )
                : []
            )
          : [];
      },
      providesTags: ["DNSZones"],
    }),
  }),
});

const DnsRecordLink = ({
  name,
  children,
}: {
  name: string;
  children: React.ReactNode;
}) => {
  const { data = [] } = dnsNavigationApi.useNavigationDnsZonesQuery();
  const path = dnsRecordPath(name, data);
  return path ? <Link to={path}>{children}</Link> : <>{children}</>;
};
export default DnsRecordLink;
