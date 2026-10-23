/** Test data of the misc-config area (shapes as returned by webui1, IPA 4.13). */
import type { Metadata } from "src/utils/datatypes/globalDataTypes";

/** Valid mapping (EC P-256 key generated for the tests). */
export const PASSKEY_KEY =
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnLwsif7E1x1oFSdVr/BEKBya81ybjGOUVzCyLcgCK5mqdrLAxHo+blvc3BzIN65bu2mDL109VYlI8Gx+iaOnZw==";
export const PASSKEY_SERVER_SIDE =
  "passkey:ETK9zhIQE3urwRxDNmPQR6kSzSRbrv3Qs4tQAjVigNk=," + PASSKEY_KEY;
export const PASSKEY_DISCOVERABLE =
  "passkey:AAECAwQ=," + PASSKEY_KEY + ",dXNlcmlk";

const param = (name: string, extra: Record<string, unknown> = {}) => ({
  name,
  label: name,
  flags: [],
  multivalue: false,
  type: "str",
  ...extra,
});

/** Minimal json_metadata with the params the tested forms use. */
export const testMetadata = (): Metadata =>
  ({
    objects: {
      user: {
        name: "user",
        takes_params: [
          "givenname",
          "sn",
          "cn",
          "displayname",
          "initials",
          "title",
          "gecos",
          "userclass",
          "mail",
          "telephonenumber",
          "pager",
          "mobile",
          "facsimiletelephonenumber",
          "carlicense",
        ].map((name) => param(name)),
      },
      config: {
        name: "config",
        takes_params: [
          param("ipamaxhostnamelength", { type: "int" }),
          param("ipaservicekeytypesize"),
          param("ipakrbauthzdata", { multivalue: true }),
        ],
      },
    },
  }) as unknown as Metadata;
