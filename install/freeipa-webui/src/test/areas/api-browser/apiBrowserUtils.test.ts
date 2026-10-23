import { describe, expect, it } from "vitest";
import {
  apiBrowserPath,
  ApiObjectsMap,
  browsableObjects,
  cleanDoc,
  cliOptionName,
  cliSynopsis,
  commandOfMethod,
  commandsOfTopic,
  commandsUsingParam,
  firstLine,
  formatValue,
  isCliCommand,
  jsonRpcExample,
  makeMatcher,
  mergeSchemaParams,
  normalizeParam,
  objectParams,
  outputOnlyParams,
  paramFlags,
  parseApiBrowserRoute,
  partitionOptions,
  toClassSchema,
  toCommandMetadata,
  toCommandSummary,
  toOutput,
  toSchemaParam,
  toTopicSummary,
  usableLabel,
} from "src/utils/apiBrowserUtils";
import {
  CLASSES,
  COMMAND_METADATA,
  COMMANDS,
  OBJECTS,
  PARAM_SCHEMA,
  TOPICS,
} from "./fixtures";

const commands = COMMANDS.map(toCommandSummary);

describe("parseApiBrowserRoute (legacy facet state type/name)", () => {
  it("shows the overview without type", () => {
    expect(parseApiBrowserRoute({})).toEqual({ kind: "overview" });
  });

  it("shows the default item of a type (legacy show_default_*)", () => {
    expect(parseApiBrowserRoute({ type: "command" })).toEqual({
      kind: "redirect",
      to: "/api-browser/command/user_show",
    });
    expect(parseApiBrowserRoute({ type: "object" })).toEqual({
      kind: "redirect",
      to: "/api-browser/object/user",
    });
    expect(parseApiBrowserRoute({ type: "topic" })).toEqual({
      kind: "redirect",
      to: "/api-browser/topic/user",
    });
  });

  it("resolves items and params of objects", () => {
    expect(parseApiBrowserRoute({ type: "command", name: "ping" })).toEqual({
      kind: "item",
      type: "command",
      name: "ping",
    });
    expect(
      parseApiBrowserRoute({ type: "param", name: "user", param: "uid" })
    ).toEqual({ kind: "item", type: "param", name: "uid", object: "user" });
  });

  it("redirects incomplete or invalid URLs", () => {
    expect(parseApiBrowserRoute({ type: "foo", name: "bar" })).toEqual({
      kind: "redirect",
      to: "/api-browser",
    });
    expect(parseApiBrowserRoute({ type: "param", name: "group" })).toEqual({
      kind: "redirect",
      to: "/api-browser/object/group",
    });
    expect(parseApiBrowserRoute({ type: "param" })).toEqual({
      kind: "redirect",
      to: "/api-browser/object/user",
    });
    expect(
      parseApiBrowserRoute({ type: "command", name: "ping", param: "x" })
    ).toEqual({ kind: "redirect", to: "/api-browser/command/ping" });
  });

  it("builds the links", () => {
    expect(apiBrowserPath()).toBe("/api-browser");
    expect(apiBrowserPath("command", "user_show")).toBe(
      "/api-browser/command/user_show"
    );
    expect(apiBrowserPath("param", "user", "uid")).toBe(
      "/api-browser/param/user/uid"
    );
  });
});

describe("metadata conversion", () => {
  it("converts command_find entries", () => {
    const summary = commands.find((c) => c.name === "user_status");
    expect(summary).toMatchObject({
      name: "user_status",
      topic: "user",
      object: "userstatus",
      method: "find",
      exclude: [],
    });
    const aci = commands.find((c) => c.name === "aci_add");
    expect(aci?.exclude).toEqual(["cli"]);
    const ping = commands.find((c) => c.name === "ping");
    expect(ping).toMatchObject({ object: undefined, params: [] });
  });

  it("converts topics with their parent", () => {
    const topics = TOPICS.map(toTopicSummary);
    expect(topics.find((t) => t.name === "hbacrule")?.parent).toBe("hbac");
    expect(topics.find((t) => t.name === "hbac")?.parent).toBeUndefined();
  });

  it("normalizes old-style string params (env takes 'variables*')", () => {
    expect(normalizeParam("variables*")).toMatchObject({
      name: "variables",
      required: false,
      multivalue: true,
    });
    expect(normalizeParam("name+")).toMatchObject({
      required: true,
      multivalue: true,
    });
    expect(normalizeParam("name?")).toMatchObject({
      required: false,
      multivalue: false,
    });
    expect(normalizeParam("name")).toMatchObject({ required: true });
    const env = toCommandMetadata(COMMAND_METADATA.env);
    expect(env.takes_args[0].name).toBe("variables");
  });

  it("adds default_from_param and sensitive from param_find", () => {
    const userAdd = toCommandMetadata(COMMAND_METADATA.user_add);
    const options = mergeSchemaParams(
      userAdd.takes_options,
      PARAM_SCHEMA.user_add
    );
    expect(options.find((p) => p.name === "cn")?.default_from_param).toEqual([
      "givenname",
      "sn",
    ]);
    expect(options.find((p) => p.name === "userpassword")?.sensitive).toBe(
      true
    );
    expect(options.find((p) => p.name === "sn")?.sensitive).toBeFalsy();
  });

  it("converts class_show and param_find entries of an object", () => {
    expect(toClassSchema(CLASSES.user, PARAM_SCHEMA.user)).toMatchObject({
      found: true,
      fullName: "user/1",
      params: expect.arrayContaining(["uid", "memberof_group"]),
    });
    expect(toClassSchema(undefined, [])).toEqual({
      found: false,
      fullName: undefined,
      params: [],
      schema: [],
    });
    // the schema leaves out required: true and multivalue: false
    expect(
      toSchemaParam({ name: "has_keytab", type: "bool", label: "Keys" })
    ).toEqual({
      name: "has_keytab",
      type: "bool",
      label: "Keys",
      required: true,
      multivalue: false,
    });
    expect(
      toSchemaParam({
        name: "userpassword",
        required: false,
        sensitive: true,
        exclude: ["webui"],
        default_from_param: [],
      })
    ).toEqual({
      name: "userpassword",
      required: false,
      multivalue: false,
      sensitive: true,
      exclude: ["webui"],
    });
  });

  it("finds the attributes only the schema of an object knows", () => {
    const params = objectParams(OBJECTS.user as never);
    const schema = toClassSchema(CLASSES.user, PARAM_SCHEMA.user);
    const outputOnly = outputOnlyParams(params, schema);
    expect(outputOnly.map((p) => p.name)).toEqual([
      "memberof_group",
      "has_keytab",
    ]);
    expect(outputOnly[0]).toMatchObject({
      label: "Member of groups",
      required: false,
      outputOnly: true,
    });
    // names the schema lists without param_find entry
    expect(
      outputOnlyParams(params, {
        ...schema,
        params: [...schema.params, "extra"],
      }).pop()
    ).toEqual({
      name: "extra",
      required: true,
      multivalue: false,
      outputOnly: true,
    });
    expect(outputOnlyParams(params, undefined)).toEqual([]);
    expect(outputOnlyParams(params, toClassSchema(undefined, []))).toEqual([]);
  });

  it("converts outputs", () => {
    expect(toOutput({ name: "summary", type: "str", required: false })).toEqual(
      {
        name: "summary",
        type: "str",
        doc: undefined,
        required: false,
        multivalue: false,
      }
    );
    expect(toOutput({ name: "result", multivalue: true })).toMatchObject({
      required: true,
      multivalue: true,
    });
  });

  it("lists the browsable objects sorted, without web UI-only ones", () => {
    const objects = {
      ...OBJECTS,
      webonly: { name: "webonly", only_webui: true, takes_params: [] },
    } as unknown as ApiObjectsMap;
    expect(browsableObjects(objects).map((o) => o.name)).toEqual([
      "automountlocation",
      "automountmap",
      "group",
      "user",
      "userstatus",
    ]);
  });
});

describe("filter (legacy: case-insensitive regular expression)", () => {
  it("matches names and labels", () => {
    const match = makeMatcher("USER_s");
    expect(match("user_show")).toBe(true);
    expect(match("group_show")).toBe(false);
    expect(match("x", "User_status")).toBe(true);
  });

  it("accepts regular expressions", () => {
    const match = makeMatcher("^group_(add|show)$");
    expect(match("group_add")).toBe(true);
    expect(match("group_add_member")).toBe(false);
  });

  it("matches invalid expressions literally", () => {
    const match = makeMatcher("user[");
    expect(match("a user[1]")).toBe(true);
    expect(match("user_show")).toBe(false);
  });

  it("matches everything without filter", () => {
    expect(makeMatcher("  ")("anything")).toBe(true);
  });
});

describe("command details", () => {
  const userShow = toCommandMetadata(COMMAND_METADATA.user_show);
  const userAdd = toCommandMetadata(COMMAND_METADATA.user_add);

  it("splits specific and common options like the legacy browser", () => {
    const { specific, common } = partitionOptions(userShow.takes_options);
    expect(specific.map((p) => p.name)).toEqual(["out", "no_members"]);
    expect(common.map((p) => p.name)).toEqual([
      "rights",
      "all",
      "raw",
      "version",
    ]);
    // options the server does not take are hidden
    expect(
      partitionOptions([
        { name: "a", include: ["installer"] },
        { name: "b", exclude: ["server"] },
        { name: "c", include: ["server"] },
      ]).specific.map((p) => p.name)
    ).toEqual(["c"]);
  });

  it("builds the CLI synopsis and option names", () => {
    expect(cliSynopsis(userShow)).toBe("ipa user-show LOGIN [options]");
    expect(cliSynopsis(toCommandMetadata(COMMAND_METADATA.env))).toBe(
      "ipa env [VARIABLES...] [options]"
    );
    // legacy replaced only the first underscore
    expect(
      cliOptionName({ name: "x", cli_name: "principal_expiration_date" })
    ).toBe("--principal-expiration-date");
    expect(cliOptionName({ name: "pkey_only" })).toBe("--pkey-only");
  });

  it("knows commands that are not in the CLI", () => {
    const aci = commands.find((c) => c.name === "aci_add");
    expect(isCliCommand(aci, undefined)).toBe(false);
    expect(isCliCommand(undefined, { ...userShow, NO_CLI: true })).toBe(false);
    expect(isCliCommand(undefined, userShow)).toBe(true);
  });

  it("builds an example request with the required params", () => {
    expect(
      JSON.parse(jsonRpcExample({ ...userShow, takes_args: [] }, undefined))
    ).toEqual({
      method: "user_show",
      params: [[], {}],
    });
    expect(JSON.parse(jsonRpcExample(userShow, "2.257"))).toEqual({
      method: "user_show",
      params: [["<uid>"], { version: "2.257" }],
    });
    expect(jsonRpcExample(userShow, "2.257")).toBe(
      [
        "{",
        '  "method": "user_show",',
        '  "params": [',
        '    ["<uid>"],',
        "    {",
        '      "version": "2.257"',
        "    }",
        "  ]",
        "}",
      ].join("\n")
    );
    expect(JSON.parse(jsonRpcExample(userAdd, undefined))).toEqual({
      method: "user_add",
      params: [["<uid>"], { givenname: "<givenname>", sn: "<sn>" }],
    });
  });

  it("shows the param flags", () => {
    const uid = userShow.takes_args[0];
    expect(paramFlags(uid)).toEqual(["required", "primaryKey"]);
    expect(
      paramFlags({
        name: "x",
        multivalue: true,
        sensitive: true,
        deprecated: true,
      })
    ).toEqual(["multivalued", "sensitive", "deprecated"]);
    // output-only attributes are not "required" as input
    expect(
      paramFlags({ name: "has_keytab", required: true, outputOnly: true })
    ).toEqual(["outputOnly"]);
    expect(usableLabel("<all>")).toBeUndefined();
    expect(usableLabel("User login")).toBe("User login");
  });

  it("formats values", () => {
    expect(formatValue(false)).toBe("false");
    expect(formatValue(0)).toBe("0");
    expect(formatValue(["a", "b"])).toBe("a, b");
    expect(formatValue({ a: 1 })).toBe('{"a":1}');
    expect(formatValue(undefined)).toBe("");
  });

  it("cleans doc strings", () => {
    expect(
      cleanDoc("\nSearch for ACIs.\n\n    EXAMPLES:\n      ipa aci-find\n  ")
    ).toBe("Search for ACIs.\n\nEXAMPLES:\n  ipa aci-find");
    expect(firstLine("\n  Users\n\nManage users")).toBe("Users");
  });
});

describe("cross references", () => {
  it("finds the command of a method by object class", () => {
    expect(commandOfMethod("user", "show", commands)).toBe("user_show");
    expect(commandOfMethod("userstatus", "find", commands)).toBe("user_status");
    expect(commandOfMethod("user", "stage", commands)).toBeUndefined();
  });

  it("lists the commands of an object that take a param", () => {
    expect(commandsUsingParam("user", "givenname", commands)).toEqual([
      "user_add",
      "user_find",
      "user_mod",
    ]);
  });

  it("lists the commands of a topic", () => {
    expect(commandsOfTopic("group", commands).map((c) => c.name)).toEqual([
      "group_add",
      "group_show",
    ]);
  });
});
