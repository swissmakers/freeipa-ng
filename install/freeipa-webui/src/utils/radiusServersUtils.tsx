// Data types
import { RadiusServer } from "src/utils/datatypes/globalDataTypes";
// Utils
import { convertApiObj } from "./ipaObjectUtils";
import {
  AttributeRights,
  firstValue,
  FormValues,
  rightsOf,
} from "./entryFormUtils";

export const asRecord = (
  element: Partial<RadiusServer>,
  onElementChange: (element: Partial<RadiusServer>) => void
) => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const ipaObject = element as Record<string, any>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  function recordOnChange(ipaObject: Record<string, any>) {
    onElementChange(ipaObject as RadiusServer);
  }

  return { ipaObject, recordOnChange };
};

const simpleValues = new Set([
  "cn",
  "description",
  "ipatokenradiusserver",
  "ipatokenradiussecret",
  "ipatokenradiustimeout",
  "ipatokenusermapattribute",
  "dn",
]);
const dateValues = new Set<string>([]);

export function apiToRadiusServer(
  apiRecord: Record<string, unknown>
): RadiusServer {
  const converted = convertApiObj(
    apiRecord,
    simpleValues,
    dateValues
  ) as Partial<RadiusServer>;

  return {
    ...createEmptyRadiusServer(),
    ...converted,
  };
}

export function partialRadiusServerToRadiusServer(
  partial: Partial<RadiusServer>
): RadiusServer {
  return {
    ...createEmptyRadiusServer(),
    ...partial,
  };
}

export function createEmptyRadiusServer(): RadiusServer {
  return {
    cn: "",
    description: "",
    ipatokenradiusserver: "",
    ipatokenradiussecret: "",
    ipatokenradiustimeout: 0,
    ipatokenusermapattribute: "",
    dn: "",
  };
}

//
// RADIUS server details (legacy radiusproxy details facet)
//

/** Editable attributes of a RADIUS proxy server (legacy order). */
export const RADIUS_SERVER_FIELDS = [
  "description",
  "ipatokenradiusserver",
  "ipatokenusermapattribute",
  "ipatokenradiustimeout",
  "ipatokenradiusretries",
];

/** Integer attributes (validated before saving). */
export const RADIUS_SERVER_NUMBER_FIELDS = [
  "ipatokenradiustimeout",
  "ipatokenradiusretries",
];

export interface RadiusServerDetails {
  cn: string;
  values: FormValues;
  rights: AttributeRights;
}

/**
 * `radiusproxy_show` result to form data. The secret (which the server
 * returns to administrators) is deliberately not kept: it is only ever
 * replaced through the "Change secret" action.
 */
export const apiToRadiusServerDetails = (
  entry: Record<string, unknown>
): RadiusServerDetails => {
  const values: FormValues = {};
  RADIUS_SERVER_FIELDS.forEach((field) => {
    values[field] = firstValue(entry, field);
  });
  return { cn: firstValue(entry, "cn"), values, rights: rightsOf(entry) };
};
