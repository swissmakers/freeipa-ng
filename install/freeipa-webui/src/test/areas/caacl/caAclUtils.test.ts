import { describe, expect, it } from "vitest";
import {
  apiToCaAcl,
  canWrite,
  changedFields,
  draftOf,
  ipaBoolean,
  isProtectedCaAcl,
  memberCountOfCategory,
  memberFailures,
  memberLink,
  membersToClear,
  mergeDraft,
  pkeyOfEntry,
} from "src/utils/caAclUtils";
import { removeMembersCommands } from "src/services/rpcCaAcls";
import {
  batchCompletedCount,
  batchMemberFailures,
  batchSuccessCount,
  formatMemberFailures,
} from "src/utils/caAclFeedback";

// caacl_show --all --rights of the default ACL on FreeIPA 4.13.4
const DEFAULT_ACL = {
  cn: ["hosts_services_caIPAserviceCert"],
  hostcategory: ["all"],
  servicecategory: ["all"],
  ipaenabledflag: [true],
  ipamembercertprofile_certprofile: ["caIPAserviceCert"],
  attributelevelrights: { cn: "rscwo", memberuser: "rsc" },
};

describe("caAclUtils", () => {
  it("converts caacl_show entries", () => {
    const acl = apiToCaAcl(DEFAULT_ACL);
    expect(acl).toMatchObject({
      cn: "hosts_services_caIPAserviceCert",
      description: "",
      ipaenabledflag: true,
      hostcategory: "all",
      servicecategory: "all",
      usercategory: "",
      ipacacategory: "",
      ipamembercertprofile_certprofile: ["caIPAserviceCert"],
      memberuser_user: [],
    });
  });

  it("reads IPA booleans in all formats", () => {
    expect(ipaBoolean([true])).toBe(true);
    expect(ipaBoolean([false])).toBe(false);
    expect(ipaBoolean(["TRUE"])).toBe(true);
    expect(ipaBoolean(["FALSE"])).toBe(false);
    expect(ipaBoolean(undefined)).toBe(false);
  });

  it("detects changed fields and keeps unsaved edits on reload", () => {
    const original = draftOf(apiToCaAcl(DEFAULT_ACL));
    const draft = { ...original, description: "new", usercategory: "all" };
    expect(changedFields(original, draft)).toEqual({
      description: "new",
      usercategory: "all",
    });
    // server data changed (category unset by a member add) -> merged
    const reloaded = { ...original, hostcategory: "" };
    expect(mergeDraft(original, draft, reloaded)).toEqual({
      ...reloaded,
      description: "new",
      usercategory: "all",
    });
  });

  it("lists the members to remove before setting a category to all", () => {
    const acl = apiToCaAcl({
      cn: ["x"],
      memberuser_user: ["alice"],
      memberuser_group: ["admins"],
      memberhost_host: ["h.ipa.test"],
    });
    expect(membersToClear(acl, { usercategory: "all" })).toEqual({
      user: ["alice"],
      group: ["admins"],
    });
    expect(membersToClear(acl, { hostcategory: "" })).toEqual({});
    expect(memberCountOfCategory(acl, "usercategory")).toBe(2);
    expect(
      removeMembersCommands("x", { user: ["alice"], group: ["admins"] })
    ).toEqual([
      {
        method: "caacl_remove_user",
        params: [["x"], { user: ["alice"], group: ["admins"] }],
      },
    ]);
  });

  it("parses failed members of add/remove results", () => {
    const result = {
      completed: 1,
      failed: {
        memberuser: { group: [], user: [["nosuchuser", "no such entry"]] },
      },
    };
    expect(memberFailures(result)).toEqual([
      { name: "nosuchuser", reason: "no such entry" },
    ]);
    const batch = {
      result: { count: 1, results: [{ ...result, error: null }] },
    };
    expect(batchCompletedCount(batch)).toBe(1);
    expect(batchSuccessCount(batch)).toBe(1);
    expect(formatMemberFailures(batchMemberFailures(batch))).toBe(
      "nosuchuser (no such entry)"
    );
  });

  it("evaluates attribute level rights like the legacy UI", () => {
    const rights = { description: "rscwo", memberuser: "rsc" };
    expect(canWrite(rights, "description")).toBe(true);
    expect(canWrite(rights, "memberuser")).toBe(false);
    expect(canWrite(undefined, "memberuser")).toBe(true);
    expect(canWrite({ objectclass: "rsc" }, "memberhost")).toBe(false);
  });

  it("links members and reads primary keys of find results", () => {
    expect(memberLink("host", "h.ipa.test")).toBe("/hosts/h.ipa.test");
    expect(memberLink("service", "HTTP/h.ipa.test@IPA.TEST")).toBe(
      "/services/HTTP%252Fh.ipa.test%2540IPA.TEST"
    );
    expect(memberLink("certprofile", "caIPAserviceCert")).toBe(
      "/certificate-profiles/caIPAserviceCert"
    );
    expect(
      pkeyOfEntry("service", {
        krbcanonicalname: ["ldap/h.ipa.test@IPA.TEST"],
        krbprincipalname: ["ldap/h.ipa.test@IPA.TEST", "alias@IPA.TEST"],
      })
    ).toBe("ldap/h.ipa.test@IPA.TEST");
    expect(pkeyOfEntry("user", { uid: ["admin"] })).toBe("admin");
  });

  it("knows the protected default CA ACL", () => {
    expect(isProtectedCaAcl("HOSTS_SERVICES_caIPAserviceCert")).toBe(true);
    expect(isProtectedCaAcl("other")).toBe(false);
  });
});
