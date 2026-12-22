import { useRecordDraft } from "./useRecordDraft";
import React from "react";
// Routing
import { useNavigate } from "react-router";
// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useShowDnsRecordQuery } from "src/services/rpcDnsZones";
// Data types
import { DNSRecord, Metadata } from "src/utils/datatypes/globalDataTypes";
// Utils
import { apiToDnsRecord } from "src/utils/dnsRecordUtils";

type DnsRecordsSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  metadata: Metadata;
  dnsRecord: Partial<DNSRecord>;
  originalDnsRecord: Partial<DNSRecord>;
  setDnsRecord: (dnsRecord: Partial<DNSRecord>) => void;
  refetch: () => void;
};

const useDnsRecordsData = (
  dnsZoneId: string,
  recordName: string
): DnsRecordsSettingsData => {
  const navigate = useNavigate();

  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] DNS Record
  const dnsRecordDetails = useShowDnsRecordQuery({
    dnsZoneId,
    recordName,
  });
  const dnsRecordData = dnsRecordDetails.currentData;

  const originalDnsRecord = React.useMemo<Partial<DNSRecord>>(() => {
    const record = dnsRecordData?.result?.result;
    return record ? apiToDnsRecord(record) : {};
  }, [dnsRecordData]);
  const [dnsRecord, setDnsRecord, isDnsRecordDataLoading] = useRecordDraft(
    dnsRecordDetails,
    originalDnsRecord
  );
  const redirect =
    !dnsRecordDetails.isFetching && dnsRecordData?.result === null;
  React.useEffect(() => {
    if (redirect)
      navigate("/dns-zones/" + dnsZoneId + "/dns-records", { replace: true });
  }, [redirect, navigate, dnsZoneId]);

  return {
    isLoading: redirect || metadataLoading || isDnsRecordDataLoading,
    isFetching: dnsRecordDetails.isFetching,
    modified: dnsRecord.dnsttl !== originalDnsRecord.dnsttl,
    metadata,
    originalDnsRecord,
    dnsRecord,
    setDnsRecord,
    refetch: dnsRecordDetails.refetch,
  };
};

export { useDnsRecordsData };
