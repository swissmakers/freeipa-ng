import { useRecordDraft } from "./useRecordDraft";
import React from "react";
// Routing
import { useNavigate } from "react-router";
// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useShowDnsRecordQuery } from "src/services/rpcDnsZones";
import { useGetHostByIdQuery } from "src/services/rpcHosts";
// Data types
import { DNSRecord, Host, Metadata } from "src/utils/datatypes/globalDataTypes";
// Utils
import { apiToDnsRecord } from "src/utils/dnsRecordUtils";

type DnsRecordsSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  dnsRecord: Partial<DNSRecord>;
  originalDnsRecord: Partial<DNSRecord>;
  setDnsRecord: (dnsRecord: Partial<DNSRecord>) => void;
  host: Partial<Host>;
  setHost: (host: Partial<Host>) => void;
  originalHost: Partial<Host>;
  refetch: () => void;
  modifiedValues: () => Partial<DNSRecord>;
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

  // [API call] Host
  const hostDetails = useGetHostByIdQuery(recordName + dnsZoneId);
  const originalHost: Partial<Host> = hostDetails.currentData ?? {};
  const [host, setHost, isHostDataLoading] = useRecordDraft(
    hostDetails,
    originalHost
  );
  const [modified, setModified] = React.useState(false);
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

  const settings: DnsRecordsSettingsData = {
    isLoading:
      redirect ||
      metadataLoading ||
      isDnsRecordDataLoading ||
      isHostDataLoading,
    isFetching: dnsRecordDetails.isFetching,
    modified,
    setModified,
    metadata,
    resetValues: () => {},
    originalDnsRecord,
    dnsRecord,
    setDnsRecord,
    host,
    setHost,
    originalHost,
    refetch: dnsRecordDetails.refetch,
    modifiedValues: () => dnsRecord,
  };

  const getModifiedValues = (): Partial<DNSRecord> => {
    if (dnsRecordData && dnsRecordData.result !== null) {
      const transformedDnsRecord = originalDnsRecord;
      if (!dnsRecordData || !transformedDnsRecord) {
        return {};
      }

      const modifiedValues = {};
      for (const [key, value] of Object.entries(dnsRecord)) {
        if (Array.isArray(value)) {
          if (
            JSON.stringify(transformedDnsRecord[key]) !== JSON.stringify(value)
          ) {
            modifiedValues[key] = value;
          }
        } else if (transformedDnsRecord[key] !== value) {
          modifiedValues[key] = value;
        }
      }
      return modifiedValues;
    }
    return {};
  };
  settings.modifiedValues = getModifiedValues;

  // Detect any change in 'originalDnsRecord' and 'dnsRecord' objects
  React.useEffect(() => {
    if (dnsRecordData && dnsRecordData.result !== null) {
      const transformedDnsRecord = originalDnsRecord;
      if (!dnsRecordData || !transformedDnsRecord) {
        return;
      }
      let modified = false;
      for (const [key, value] of Object.entries(dnsRecord)) {
        if (Array.isArray(value)) {
          if (
            JSON.stringify(transformedDnsRecord[key]) !== JSON.stringify(value)
          ) {
            modified = true;
            break;
          }
        } else if (transformedDnsRecord[key] !== value) {
          modified = true;
          break;
        }
      }
      setModified(modified);
    }
  }, [dnsRecord, dnsRecordData, originalDnsRecord]);

  const onResetValues = () => {
    setModified(false);
  };
  settings.resetValues = onResetValues;

  return settings;
};

export { useDnsRecordsData };
