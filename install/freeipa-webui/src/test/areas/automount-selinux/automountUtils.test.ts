import { describe, expect, it } from "vitest";
import {
  apiToAutomountKey,
  automountFilesText,
  canWrite,
  firstString,
  keyUrl,
  mapUrl,
  toAutomountFiles,
} from "src/utils/automountUtils";
import {
  apiToSelinuxUserMapDetails,
  selinuxFormChanges,
  selinuxFormOf,
  selinuxMemberFailures,
} from "src/utils/selinuxUserMapUtils";
import { automountHandlers, defaultAutomount } from "./fakeAutomount";

// Output of automountlocation_tofiles as returned by FreeIPA 4.13 (webui1)
const tofiles = automountHandlers(defaultAutomount()).automountlocation_tofiles(
  ["default"],
  {}
) as { result: Record<string, unknown> };

describe("automount utils", () => {
  it("lays out the tofiles output like the ipa CLI", () => {
    const files = toAutomountFiles(tofiles.result);
    expect(files.files).toEqual([
      {
        path: "/etc/auto.master",
        lines: ["/-\t/etc/auto.direct", "/home\t/etc/auto.home"],
      },
      { path: "/etc/auto.direct", lines: ["/share\tnfs:/a"] },
      { path: "/etc/auto.home", lines: ["*\t-rw nfs:/export/home/&"] },
    ]);
    expect(files.orphans).toEqual([
      {
        path: "/etc/auto.misc",
        lines: ["cd\t-fstype=iso9660 :/dev/cdrom"],
      },
    ]);
    expect(automountFilesText(files, "orphans:")).toBe(
      [
        "/etc/auto.master:",
        "/-\t/etc/auto.direct",
        "/home\t/etc/auto.home",
        "---------------------------",
        "/etc/auto.direct:",
        "/share\tnfs:/a",
        "---------------------------",
        "/etc/auto.home:",
        "*\t-rw nfs:/export/home/&",
        "",
        "orphans:",
        "---------------------------",
        "/etc/auto.misc:",
        "cd\t-fstype=iso9660 :/dev/cdrom",
        "",
      ].join("\n")
    );
  });

  it("keeps auto.master entries with mount options unchanged", () => {
    const files = toAutomountFiles({
      maps: [
        {
          automountkey: ["/net"],
          automountinformation: ["-hosts"],
        },
      ],
      keys: {},
      orphanmaps: [],
      orphankeys: [],
    });
    expect(files.files).toEqual([
      { path: "/etc/auto.master", lines: ["/net\t-hosts"] },
    ]);
  });

  it("handles an empty or missing result", () => {
    expect(toAutomountFiles(undefined)).toEqual({
      files: [{ path: "/etc/auto.master", lines: [] }],
      orphans: [],
    });
  });

  it("builds key URLs with query parameters (keys contain slashes)", () => {
    expect(mapUrl("default", "auto.master")).toBe(
      "/automount-locations/default/maps/auto.master"
    );
    expect(mapUrl("my loc", "auto.x", "settings")).toBe(
      "/automount-locations/my%20loc/maps/auto.x/settings"
    );
    const url = keyUrl("default", "auto.master", "/-", "auto.direct");
    expect(url).toBe(
      "/automount-locations/default/maps/auto.master/key?key=%2F-&info=auto.direct"
    );
    const params = new URLSearchParams(url.split("?")[1]);
    expect(params.get("key")).toBe("/-");
    expect(params.get("info")).toBe("auto.direct");
  });

  it("converts keys and rights", () => {
    expect(
      apiToAutomountKey({
        automountkey: ["/-"],
        automountinformation: ["auto.direct"],
        description: ["/- auto.direct"],
      })
    ).toEqual({
      automountkey: "/-",
      automountinformation: "auto.direct",
      description: "/- auto.direct",
      rights: {},
    });
    expect(firstString(undefined)).toBe("");
    expect(firstString("x")).toBe("x");
    expect(canWrite({}, "description")).toBe(true);
    expect(canWrite({ description: "rsc" }, "description")).toBe(false);
    expect(canWrite({ objectclass: "rscwo" }, "description")).toBe(true);
  });
});

describe("SELinux user map utils", () => {
  const record = {
    cn: ["map1"],
    ipaselinuxuser: ["xguest_u:s0"],
    seealso: "allow_all",
    ipaenabledflag: [false],
    usercategory: ["all"],
    memberhost_host: ["web.ipa.test"],
    attributelevelrights: { description: "rscwo" },
  };

  it("converts the show output (seealso is a plain string)", () => {
    const details = apiToSelinuxUserMapDetails(record);
    expect(details).toMatchObject({
      cn: "map1",
      ipaselinuxuser: "xguest_u:s0",
      seealso: "allow_all",
      ipaenabledflag: false,
      usercategory: "all",
      hostcategory: "",
      memberuser_user: [],
      memberhost_host: ["web.ipa.test"],
    });
    expect(
      apiToSelinuxUserMapDetails({ ...record, ipaenabledflag: ["TRUE"] })
        .ipaenabledflag
    ).toBe(true);
  });

  it("computes the modified attributes", () => {
    const original = selinuxFormOf(apiToSelinuxUserMapDetails(record));
    expect(
      selinuxFormChanges(original, {
        ...original,
        description: "new",
        seealso: "",
      })
    ).toEqual({ description: "new", seealso: "" });
  });

  it("reads failed members of add/remove commands", () => {
    expect(
      selinuxMemberFailures(
        {
          completed: 0,
          failed: {
            memberuser: { user: [["nosuch", "no such entry"]], group: [] },
          },
        },
        "user"
      )
    ).toEqual([{ name: "nosuch", reason: "no such entry" }]);
    expect(selinuxMemberFailures({ completed: 1 }, "host")).toEqual([]);
  });
});
