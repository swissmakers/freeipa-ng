import { useTranslation } from "src/i18n";
import React from "react";
// Navigation
import { NotFound } from "src/components/errors/PageErrors";
// Hooks
import { useDnsRecordsData } from "src/hooks/useDnsRecordsData";
// Components
import DataSpinner from "src/components/layouts/DataSpinner";
import { BreadCrumbItem } from "src/components/layouts/BreadCrumb/BreadCrumb";
import DnsResourceRecordsSettings from "./DnsResourceRecordsSettings";
import { useSafeParams } from "src/utils/paramsUtils";

type DnsParams = {
  idnsname: string;
  recordName: string;
};

const DnsResourceRecordsPreSettings = () => {
  const pathname = "dns-zones";

  // Params
  const { idnsname, recordName } = useSafeParams<DnsParams>([
    "idnsname",
    "recordName",
  ]);

  // Data loaded from the API
  const dnsrecordsSettingsData = useDnsRecordsData(idnsname, recordName);

  const { t } = useTranslation();
  const recordsPath =
    "/" + pathname + "/" + encodeURIComponent(idnsname) + "/dns-records";
  const breadcrumbItems: BreadCrumbItem[] = [
    { name: t("nav:items.dns-zones"), url: "/" + pathname },
    { name: idnsname, url: recordsPath },
    {
      name: recordName,
      url: recordsPath + "/" + encodeURIComponent(recordName),
      isActive: true,
    },
  ];

  // Handling of the API data
  if (dnsrecordsSettingsData.isLoading || !dnsrecordsSettingsData.dnsRecord) {
    return <DataSpinner />;
  }

  if (
    !dnsrecordsSettingsData.isLoading &&
    Object.keys(dnsrecordsSettingsData.dnsRecord).length === 0
  ) {
    return <NotFound />;
  }

  // Return component
  return (
    <DnsResourceRecordsSettings
      idnsname={idnsname}
      recordName={recordName}
      dnsRecord={dnsrecordsSettingsData.dnsRecord}
      originalDnsRecord={dnsrecordsSettingsData.originalDnsRecord}
      metadata={dnsrecordsSettingsData.metadata}
      onDnsRecordChange={dnsrecordsSettingsData.setDnsRecord}
      isModified={dnsrecordsSettingsData.modified}
      isDataLoading={dnsrecordsSettingsData.isLoading}
      pathname={pathname}
      onRefresh={dnsrecordsSettingsData.refetch}
      breadcrumbItems={breadcrumbItems}
    />
  );
};

export default DnsResourceRecordsPreSettings;
