import { IdRange } from "./datatypes/globalDataTypes";
import { convertApiObj } from "./ipaObjectUtils";
import {
  AttributeRights,
  firstValue,
  FormValues,
  rightsOf,
} from "./entryFormUtils";

const simpleValues = new Set([
  "cn",
  "dn",
  "ipaautoprivategroups",
  "ipabaseid",
  "ipabaserid",
  "ipaidrangesize",
  "ipanttrusteddomainname",
  "ipanttrusteddomainsid",
  "iparangetype",
  "iparangetyperaw",
  "ipasecondarybaserid",
]);
const dateValues = new Set([]);

export function apiToIdRange(apiRecord: Record<string, unknown>): IdRange {
  const converted = convertApiObj(
    apiRecord,
    simpleValues,
    dateValues
  ) as Partial<IdRange>;
  return partialIdRangeToIdRange(converted);
}

export function partialIdRangeToIdRange(
  partialIdRange: Partial<IdRange>
): IdRange {
  return {
    ...createEmptyIdRange(),
    ...partialIdRange,
  };
}

export function createEmptyIdRange(): IdRange {
  return {
    cn: "",
    dn: "",
    ipaautoprivategroups: "",
    ipabaseid: 1,
    ipabaserid: 1,
    ipaidrangesize: 1,
    ipanttrusteddomainname: "",
    ipanttrusteddomainsid: "",
    iparangetype: "",
    iparangetyperaw: "",
    ipasecondarybaserid: 1,
  };
}

//
// ID range details (legacy idrange details facet and idrange_policy)
//

/** Attributes `idrange_mod` can change (legacy details facet). */
export const ID_RANGE_FIELDS = [
  "ipabaseid",
  "ipaidrangesize",
  "ipabaserid",
  "ipasecondarybaserid",
  "ipaautoprivategroups",
];

/** Integer attributes (validated before saving). */
export const ID_RANGE_NUMBER_FIELDS = [
  "ipabaseid",
  "ipaidrangesize",
  "ipabaserid",
  "ipasecondarybaserid",
];

/** Values of `ipaautoprivategroups` ("" = not set). */
export const AUTO_PRIVATE_GROUPS_VALUES = ["", "true", "false", "hybrid"];

export interface IdRangeDetails {
  cn: string;
  /** Translated range type as the server shows it. */
  rangeType: string;
  /** ipa-local, ipa-ad-trust, ipa-ad-trust-posix, ... */
  rangeTypeRaw: string;
  domainSid: string;
  values: FormValues;
  rights: AttributeRights;
}

export const apiToIdRangeDetails = (
  entry: Record<string, unknown>
): IdRangeDetails => {
  const values: FormValues = {};
  ID_RANGE_FIELDS.forEach((field) => {
    values[field] = firstValue(entry, field);
  });
  return {
    cn: firstValue(entry, "cn"),
    rangeType: firstValue(entry, "iparangetype"),
    rangeTypeRaw: firstValue(entry, "iparangetyperaw"),
    domainSid: firstValue(entry, "ipanttrusteddomainsid"),
    values,
    rights: rightsOf(entry),
  };
};

/** Fields shown for a range type (legacy `idrange_policy.post_load`). */
export const idRangeVisibleFields = (rangeTypeRaw: string) => ({
  ipabaserid: rangeTypeRaw !== "ipa-ad-trust-posix",
  ipasecondarybaserid:
    rangeTypeRaw !== "ipa-ad-trust-posix" && rangeTypeRaw !== "ipa-ad-trust",
  ipanttrusteddomainsid: rangeTypeRaw !== "ipa-local",
});

/**
 * Whether `idrange_mod` accepts changes of this range: the server refuses
 * every change of the local IPA domain's ranges (`ipa-local`,
 * `ipa-local-subid` and the `<REALM>_subid_range`) and asks to use the
 * DNA range tools instead (ipaserver/plugins/idrange.py).
 */
export const isIdRangeModifiable = (range: IdRangeDetails, realm: string) =>
  range.rangeTypeRaw !== "ipa-local" &&
  range.rangeTypeRaw !== "ipa-local-subid" &&
  !(realm !== "" && range.cn === `${realm}_subid_range`);

/** First and last ID of a range ("" when base or size is not a number). */
export const effectiveIdRange = (baseId: string, size: string) => {
  if (!/^\d+$/.test(baseId.trim()) || !/^\d+$/.test(size.trim())) return "";
  const first = Number(baseId);
  const count = Number(size);
  if (count < 1) return "";
  return `${first} - ${first + count - 1}`;
};
