// Data types
import {
  IDViewOverrideUser,
  IDViewOverrideGroup,
} from "src/utils/datatypes/globalDataTypes";
// Utils
import { convertApiObj } from "./ipaObjectUtils";
import {
  AttributeRights,
  firstValue,
  FormValues,
  listValue,
  rightsOf,
} from "./entryFormUtils";

const simpleUserValues = new Set([
  "dn",
  "cn",
  "description",
  "homedirectory",
  "gecos",
  "gidnumber",
  "ipaanchoruuid",
  "ipaoriginaluid",
  "loginshell",
  "uid",
  "uidnumber",
]);

const simpleGroupValues = new Set([
  "cn",
  "description",
  "dn",
  "gidnumber",
  "ipaanchoruuid",
]);
const dateValues = new Set([]);

//
// ID Override Users
//
export function apiToOverrideUser(
  apiRecord: Record<string, unknown>
): IDViewOverrideUser {
  const converted = convertApiObj(
    apiRecord,
    simpleUserValues,
    dateValues
  ) as Partial<IDViewOverrideUser>;
  return partialOverrideUserToOverrideUser(converted) as IDViewOverrideUser;
}

export function partialOverrideUserToOverrideUser(
  partialOverride: Partial<IDViewOverrideUser>
): IDViewOverrideUser {
  return {
    ...createEmptyOverrideUser(),
    ...partialOverride,
  };
}

// Get empty User object initialized with default values
export function createEmptyOverrideUser(): IDViewOverrideUser {
  const override: IDViewOverrideUser = {
    dn: "",
    cn: "",
    description: "",
    homedirectory: "",
    gecos: "",
    gidnumber: "",
    ipaanchoruuid: "",
    ipaoriginaluid: "",
    ipasshpubkey: [],
    loginshell: "",
    uid: "",
    uidnumber: "",
    usercertificate: [],
    memberof_group: [],
    memberof_role: [],
    memberofindirect_group: [],
    memberofindirect_role: [],
  };

  return override;
}

//
// ID Override Groups
//
export function apiToOverrideGroup(
  apiRecord: Record<string, unknown>
): IDViewOverrideGroup {
  const converted = convertApiObj(
    apiRecord,
    simpleGroupValues,
    dateValues
  ) as Partial<IDViewOverrideGroup>;
  return partialOverrideGroupToOverrideGroup(converted) as IDViewOverrideGroup;
}

export function partialOverrideGroupToOverrideGroup(
  partialOverride: Partial<IDViewOverrideGroup>
): IDViewOverrideGroup {
  return {
    ...createEmptyOverrideGroup(),
    ...partialOverride,
  };
}

// Get empty User object initialized with default values
export function createEmptyOverrideGroup(): IDViewOverrideGroup {
  const override: IDViewOverrideGroup = {
    dn: "",
    cn: "",
    description: "",
    gidnumber: "",
    ipaanchoruuid: "",
    appliedtohosts: [],
  };

  return override;
}

//
// ID override details (idoverrideuser / idoverridegroup details facets)
//

/** Name of the ID view that holds the overrides of AD users and groups. */
export const DEFAULT_TRUST_VIEW = "Default Trust View";

export const isDefaultTrustView = (view: string) =>
  view.trim().toLowerCase() === DEFAULT_TRUST_VIEW.toLowerCase();

/** Editable single-valued attributes of a user ID override (legacy order). */
export const ID_OVERRIDE_USER_FIELDS = [
  "description",
  "uid",
  "gecos",
  "uidnumber",
  "gidnumber",
  "loginshell",
  "homedirectory",
] as const;

/** Editable attributes of a group ID override (legacy order). */
export const ID_OVERRIDE_GROUP_FIELDS = ["description", "cn", "gidnumber"];

/** Integer attributes of the overrides (validated before saving). */
export const ID_OVERRIDE_NUMBER_FIELDS = ["uidnumber", "gidnumber"];

export interface IdOverrideDetails {
  /** Overridden object as the server shows it (user/group name or anchor). */
  anchor: string;
  /** Editable values; users also carry `ipasshpubkey` (list). */
  values: FormValues;
  /** `sshpubkeyfp` of the saved keys (same order as `ipasshpubkey`). */
  sshKeyFingerprints: string[];
  /** Certificates (base64 DER) of a user override. */
  certificates: string[];
  rights: AttributeRights;
}

/** `idoverrideuser_show` / `idoverridegroup_show` result to form data. */
export const apiToIdOverrideDetails = (
  entry: Record<string, unknown>,
  kind: "user" | "group"
): IdOverrideDetails => {
  const fields: readonly string[] =
    kind === "user" ? ID_OVERRIDE_USER_FIELDS : ID_OVERRIDE_GROUP_FIELDS;
  const values: FormValues = {};
  fields.forEach((field) => {
    values[field] = firstValue(entry, field);
  });
  if (kind === "user") {
    values.ipasshpubkey = listValue(entry, "ipasshpubkey");
  }
  return {
    anchor: firstValue(entry, "ipaanchoruuid"),
    values,
    sshKeyFingerprints: listValue(entry, "sshpubkeyfp"),
    certificates: kind === "user" ? listValue(entry, "usercertificate") : [],
    rights: rightsOf(entry),
  };
};

const overridesPath = (view: string, kind: "user" | "group") =>
  "/id-views/" +
  encodeURIComponent(view) +
  (kind === "user" ? "/override-users" : "/override-groups");

/** List of the user or group overrides of an ID view. */
export const idViewOverridesPath = overridesPath;

/** Details page of a user or group ID override. */
export const idOverridePath = (
  view: string,
  anchor: string,
  kind: "user" | "group"
) => overridesPath(view, kind) + "/" + encodeURIComponent(anchor);
