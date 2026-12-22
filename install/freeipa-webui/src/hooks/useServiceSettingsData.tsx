import { useRecordDraft } from "./useRecordDraft";
import { useState, useEffect } from "react";

// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useGetServicesFullDataQuery } from "src/services/rpcServices";
// Data types
import {
  Service,
  Metadata,
  Certificate,
} from "src/utils/datatypes/globalDataTypes";

type ServiceSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  originalService: Partial<Service>;
  service: Partial<Service>;
  setService: (fqdn: Partial<Service>) => void;
  refetch: () => void;
  modifiedValues: () => Partial<Service>;
  certData?: Certificate[];
};

const useServiceSettings = (serviceId: string): ServiceSettingsData => {
  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] Service
  const serviceFullDataQuery = useGetServicesFullDataQuery(serviceId);
  const serviceFullData = serviceFullDataQuery.currentData;

  const [modified, setModified] = useState(false);

  const [service, setService, isFullDataLoading] = useRecordDraft<
    Partial<Service>
  >(serviceFullDataQuery, serviceFullData?.service ?? {});

  const settings = {
    isLoading: metadataLoading || isFullDataLoading,
    isFetching: serviceFullDataQuery.isFetching,
    modified,
    setModified,
    metadata,
    resetValues: () => {},
    originalService: service,
    setService,
    refetch: serviceFullDataQuery.refetch,
    service,
    modifiedValues: () => service,
  } as ServiceSettingsData;

  if (serviceFullData) {
    settings.originalService = serviceFullData.service || {};
    settings.certData = serviceFullData.cert;
  } else {
    settings.originalService = {};
  }

  const getModifiedValues = (): Partial<Service> => {
    if (!serviceFullData || !serviceFullData.service) {
      return {};
    }

    const modifiedValues = {};
    for (const [key, value] of Object.entries(service)) {
      if (Array.isArray(value)) {
        // Using 'JSON.stringify' when comparing arrays (to prevent data type false positives)
        if (
          JSON.stringify(serviceFullData.service[key]) !== JSON.stringify(value)
        ) {
          modifiedValues[key] = value;
        }
      } else if (serviceFullData.service[key] !== value) {
        modifiedValues[key] = value;
      }
    }
    return modifiedValues;
  };
  settings.modifiedValues = getModifiedValues;

  // Detect any change in 'originalService' and 'service' objects
  useEffect(() => {
    if (!serviceFullData || !serviceFullData.service) {
      return;
    }
    let modified = false;
    for (const [key, value] of Object.entries(service)) {
      if (Array.isArray(value)) {
        // Using 'JSON.stringify' when comparing arrays (to prevent data type false positives)
        if (
          JSON.stringify(serviceFullData.service[key]) !== JSON.stringify(value)
        ) {
          modified = true;
          break;
        }
      } else {
        if (serviceFullData.service[key] !== value) {
          modified = true;
          break;
        }
      }
    }
    setModified(modified);
  }, [service, serviceFullData]);

  const onResetValues = () => {
    setModified(false);
  };
  settings.resetValues = onResetValues;

  return settings;
};

export { useServiceSettings };
