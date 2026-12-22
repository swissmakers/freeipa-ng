/**
 * Test data of the self-service area. Entries and rights are those webui1
 * (FreeIPA 4.13.4) returns to a non-admin user "jdoe" (recorded with a
 * self-service login, only the uid changed).
 */
import type { Metadata } from "src/utils/datatypes/globalDataTypes";
import { findOutput, rpcError, RpcHandler, showOutput } from "src/test/rpcMock";

/** user_show --rights of the own entry (non-admin, default ACIs). */
export const OWN_RIGHTS: Record<string, string> = {
  aci: "",
  businesscategory: "rscwo",
  carlicense: "rscwo",
  cn: "rscwo",
  departmentnumber: "rsc",
  description: "rscwo",
  displayname: "rscwo",
  employeenumber: "rsc",
  employeetype: "rscwo",
  facsimiletelephonenumber: "rscwo",
  gecos: "rscwo",
  gidnumber: "rsc",
  givenname: "rscwo",
  homedirectory: "rsc",
  homephone: "rscwo",
  initials: "rscwo",
  ipanthomedirectory: "wo",
  ipanthomedirectorydrive: "wo",
  ipantlogonscript: "wo",
  ipantprofilepath: "wo",
  ipasshpubkey: "rscwo",
  krbcanonicalname: "rsc",
  krbpasswordexpiration: "rsc",
  krbprincipalexpiration: "rsc",
  krbprincipalkey: "swo",
  krbprincipalname: "rsc",
  l: "rscwo",
  loginshell: "rscwo",
  mail: "rsc",
  manager: "rscwo",
  mobile: "rscwo",
  nsaccountlock: "rsc",
  objectclass: "rsc",
  ou: "rscwo",
  pager: "rscwo",
  postalcode: "rscwo",
  preferredlanguage: "rsc",
  roomnumber: "rscwo",
  secretary: "rscwo",
  sn: "rscwo",
  st: "rscwo",
  street: "rscwo",
  telephonenumber: "rscwo",
  title: "rscwo",
  uid: "rsc",
  uidnumber: "rsc",
  usercertificate: "rscwo",
  userpassword: "swo",
};

/** user_show --rights of another user, seen by a non-admin user. */
export const OTHER_RIGHTS: Record<string, string> = Object.fromEntries(
  Object.keys(OWN_RIGHTS).map((attr) => [
    attr,
    OWN_RIGHTS[attr].replace(/[wo]/g, ""),
  ])
);

export const userEntry = (
  uid: string,
  rights: Record<string, string>,
  extra: Record<string, unknown> = {}
): Record<string, unknown> => ({
  uid: [uid],
  cn: ["John Doe"],
  displayname: ["John Doe"],
  initials: ["JD"],
  gecos: ["John Doe"],
  givenname: ["John"],
  sn: ["Doe"],
  mail: [uid + "@ipa.test"],
  krbprincipalname: [uid + "@IPA.TEST"],
  krbcanonicalname: [uid + "@IPA.TEST"],
  homedirectory: ["/home/" + uid],
  loginshell: ["/bin/sh"],
  uidnumber: ["19800268"],
  gidnumber: ["19800268"],
  krbpasswordexpiration: ["20270121075353Z"],
  nsaccountlock: false,
  has_password: true,
  has_keytab: true,
  preserved: false,
  memberof_group: ["ipausers"],
  dn: `uid=${uid},cn=users,cn=accounts,dc=ipa,dc=test`,
  attributelevelrights: rights,
  ...extra,
});

const param = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  label: name,
  flags: [],
  multivalue: false,
  type: "str",
  ...extra,
});

const USER_PARAMS = [
  "uid",
  "givenname",
  "sn",
  "cn",
  "displayname",
  "initials",
  "title",
  "gecos",
  "userclass",
  "homedirectory",
  "loginshell",
  "krbprincipalname",
  "krbprincipalexpiration",
  "krbpasswordexpiration",
  "mail",
  "telephonenumber",
  "pager",
  "mobile",
  "facsimiletelephonenumber",
  "street",
  "l",
  "st",
  "postalcode",
  "ou",
  "manager",
  "departmentnumber",
  "employeenumber",
  "employeetype",
  "preferredlanguage",
  "carlicense",
  "ipasshpubkey",
  "usercertificate",
  "ipacertmapdata",
  "ipauserauthtype",
  "ipatokenradiusconfiglink",
  "ipatokenradiususername",
  "ipaidpconfiglink",
  "ipaidpsub",
  "ipapasskey",
  "uidnumber",
  "gidnumber",
  "has_password",
  "ipantlogonscript",
  "ipantprofilepath",
  "ipanthomedirectory",
  "ipanthomedirectorydrive",
];

const MULTIVALUE = new Set([
  "mail",
  "telephonenumber",
  "pager",
  "mobile",
  "facsimiletelephonenumber",
  "carlicense",
  "ipasshpubkey",
  "usercertificate",
  "ipacertmapdata",
  "ipauserauthtype",
  "krbprincipalname",
  "departmentnumber",
  "ou",
]);

/** Minimal json_metadata with the params of the user settings sections. */
export const userMetadata = (): Metadata =>
  ({
    objects: {
      user: {
        name: "user",
        primary_key: "uid",
        takes_params: USER_PARAMS.map((name) =>
          param(name, {
            multivalue: MULTIVALUE.has(name),
            primary_key: name === "uid",
          })
        ),
      },
      // the principal alias widget reads the realm from here
      krbtpolicy: {
        name: "krbtpolicy",
        container_dn: "cn=IPA.TEST,cn=kerberos",
        takes_params: [],
      },
    },
  }) as unknown as Metadata;

/**
 * Handlers for the user details page (useUserSettings): the user entries,
 * and the policies a non-admin may not read (as webui1 answers them).
 */
export const userPageHandlers = (
  users: Record<string, Record<string, unknown>>
): Record<string, RpcHandler> => ({
  json_metadata: () => userMetadata(),
  user_show: (args) => {
    const uid = String((args as string[])[0]);
    const entry = users[uid];
    return entry
      ? showOutput(entry, uid)
      : rpcError(4001, "NotFound", `${uid}: user not found`);
  },
  user_find: () =>
    findOutput(
      Object.keys(users).map((uid) => ({ uid: [uid] })),
      { summary: `${Object.keys(users).length} users matched` }
    ),
  pwpolicy_show: () =>
    rpcError(4001, "NotFound", "None: password policy not found"),
  krbtpolicy_show: (args) =>
    rpcError(
      2100,
      "ACIError",
      `Insufficient access: Ticket policy for ${String((args as string[])[0])} could not be read`
    ),
  cert_find: () => findOutput([]),
  ca_find: () => findOutput([]),
  certprofile_find: () => findOutput([]),
  radiusproxy_find: () => findOutput([]),
  idp_find: () => findOutput([]),
});
