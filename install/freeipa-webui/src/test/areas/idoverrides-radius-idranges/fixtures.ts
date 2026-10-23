/**
 * Server data of the area's tests, shaped like the real JSON-RPC results of
 * FreeIPA 4.13 (checked on the test server webui1).
 */
import { Certificate } from "src/utils/datatypes/globalDataTypes";

// Not a real certificate: long enough for the PEM line wrapping
export const CERT_BASE64 =
  "MIIEUzCCArugAwIBAgIQchV4KvxIUZ3tvQgiZFFRczANBgkqhkiG9w0BAQsFADAzMREwDwYDVQQKDAhJUEEuVEVTVDEeMBwGA1UEAwwVQ2VydGlmaWNhdGUgQXV0aG9yaXR5";

export const CERT_INFO: Certificate = {
  cacn: "ipa",
  serial_number: "151643467048322555249732198028150919539",
  serial_number_hex: "0x7215782AFC48519DEDBD082264515173",
  certificate: CERT_BASE64,
  subject: "CN=jdoe,O=IPA.TEST",
  issuer: "CN=Certificate Authority,O=IPA.TEST",
  valid_not_before: "Fri Oct 23 00:49:44 2026 UTC",
  valid_not_after: "Tue Oct 23 00:49:44 2046 UTC",
  sha1_fingerprint: "aa:bb",
  sha256_fingerprint: "cc:dd",
  owner_user: [],
  revoked: false,
  status: "VALID",
};

const RIGHTS = {
  ipaanchoruuid: "rscwo",
  objectclass: "rscwo",
  description: "rscwo",
  uid: "rscwo",
  uidnumber: "rscwo",
  gidnumber: "rscwo",
  homedirectory: "rscwo",
  loginshell: "rscwo",
  gecos: "rscwo",
  ipaoriginaluid: "rscwo",
  usercertificate: "rscwo",
  ipasshpubkey: "rscwo",
  cn: "rscwo",
};

export const SSH_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl jdoe@example";

export const USER_OVERRIDE = {
  objectclass: ["ipaOverrideAnchor", "top", "ipaUserOverride"],
  ipaanchoruuid: ["jdoe"],
  ipaoriginaluid: ["jdoe"],
  uid: ["jdoe_login"],
  gecos: ["John"],
  uidnumber: ["7000"],
  loginshell: ["/bin/zsh"],
  homedirectory: ["/home/jdoe"],
  ipasshpubkey: [SSH_KEY],
  sshpubkeyfp: [
    "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU jdoe@example (ssh-ed25519)",
  ],
  usercertificate: [{ __base64__: CERT_BASE64 }],
  attributelevelrights: RIGHTS,
  dn: "ipaanchoruuid=:IPA:ipa.test:0b41988e,cn=view1,cn=views,cn=accounts,dc=ipa,dc=test",
};

export const GROUP_OVERRIDE = {
  objectclass: ["ipaOverrideAnchor", "top", "ipaGroupOverride"],
  ipaanchoruuid: ["admins"],
  cn: ["admins_view"],
  gidnumber: ["777777"],
  attributelevelrights: RIGHTS,
  dn: "ipaanchoruuid=:IPA:ipa.test:0b6ce5f2,cn=view1,cn=views,cn=accounts,dc=ipa,dc=test",
};

export const RADIUS_SERVER = {
  cn: ["radius1"],
  description: ["Main"],
  ipatokenradiusserver: ["radius.example.test"],
  ipatokenradiussecret: [{ __base64__: "U2VjcmV0MTIz" }],
  ipatokenradiustimeout: ["5"],
  objectclass: ["ipatokenradiusconfiguration", "top"],
  attributelevelrights: {
    cn: "rscwo",
    ipatokenradiusserver: "rscwo",
    ipatokenradiussecret: "rscwo",
    objectclass: "rscwo",
    description: "rscwo",
    ipatokenradiustimeout: "rscwo",
    ipatokenradiusretries: "rscwo",
    ipatokenusermapattribute: "rscwo",
  },
  dn: "cn=radius1,cn=radiusproxy,dc=ipa,dc=test",
};

const RANGE_TYPE_LABELS: Record<string, string> = {
  "ipa-local": "local domain range",
  "ipa-ad-trust": "Active Directory domain range",
  "ipa-ad-trust-posix": "Active Directory trust range with POSIX attributes",
};

/** idrange_show result of a range of the given type. */
export const idRange = (type: string, cn = "AD.TEST_id_range") => {
  const entry: Record<string, unknown> = {
    cn: [cn],
    ipabaseid: ["900000000"],
    ipaidrangesize: ["200000"],
    iparangetype: [RANGE_TYPE_LABELS[type] ?? type],
    iparangetyperaw: [type],
    attributelevelrights: {
      objectclass: "rscwo",
      cn: "rscwo",
      ipabaseid: "rscwo",
      ipaidrangesize: "rscwo",
      iparangetype: "rscwo",
      ipabaserid: "rscwo",
      ipasecondarybaserid: "rscwo",
      ipanttrusteddomainsid: "rscwo",
      ipaautoprivategroups: "rscwo",
    },
    dn: `cn=${cn},cn=ranges,cn=etc,dc=ipa,dc=test`,
  };
  if (type === "ipa-local") {
    entry.ipabaserid = ["1000"];
    entry.ipasecondarybaserid = ["100000000"];
  } else {
    entry.ipanttrusteddomainsid = ["S-1-5-21-1-2-3"];
    if (type === "ipa-ad-trust") entry.ipabaserid = ["0"];
    entry.ipaautoprivategroups = ["hybrid"];
  }
  return entry;
};
