import React from "react";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  cleanup,
  configure,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes, useLocation } from "react-router";
import ApiBrowser from "src/pages/ApiBrowser/ApiBrowser";
import { adminMetadata, renderWithProviders } from "src/test/render";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  RpcHandler,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import {
  CLASSES,
  COMMAND_METADATA,
  COMMANDS,
  OBJECTS,
  OUTPUTS,
  PARAM_SCHEMA,
  TOPICS,
} from "./fixtures";

let server: MockIpaServer;

const handlers: Record<string, RpcHandler> = {
  command_find: () => findOutput(COMMANDS),
  topic_find: () => findOutput(TOPICS),
  json_metadata: (_args, options) => {
    if (options.object === "all") {
      return { objects: OBJECTS, methods: {}, commands: {} };
    }
    const name = String(options.command);
    return {
      objects: {},
      methods: {},
      commands: COMMAND_METADATA[name]
        ? { [name]: COMMAND_METADATA[name] }
        : {},
    };
  },
  param_find: (args) => findOutput(PARAM_SCHEMA[String(args[0])] ?? []),
  output_find: (args) => findOutput(OUTPUTS[String(args[0])] ?? []),
  class_show: (args) => {
    const name = String(args[0]);
    return CLASSES[name]
      ? showOutput(CLASSES[name], name)
      : rpcError(4001, "NotFound", `${name}: class not found`);
  },
};

const serve = (overrides: Record<string, RpcHandler> = {}) =>
  mockIpaServer({ handlers: { ...handlers, ...overrides } });

const Location = () => (
  <div data-testid="location">{useLocation().pathname}</div>
);

const renderPage = (route: string) =>
  renderWithProviders(
    <Routes>
      <Route
        path="/api-browser/:type?/:name?/:param?"
        element={
          <>
            <ApiBrowser />
            <Location />
          </>
        }
      />
      <Route path="*" element={<Location />} />
    </Routes>,
    { route, metadata: adminMetadata() }
  );

const byCy = (dataCy: string) =>
  document.querySelector(`[data-cy='${dataCy}']`) as HTMLElement | null;
const location = () => screen.getByTestId("location").textContent;
const list = () => screen.getByRole("navigation", { name: /./ });
const listNames = () =>
  within(byCy("api-browser-list") as HTMLElement)
    .getAllByRole("link")
    .map((link) => link.querySelector(".api-browser__code")?.textContent);
const title = async () => (
  await screen.findByTestId("location"), byCy("api-browser-title")
);
const filterInput = () =>
  within(byCy("search-api-browser") as HTMLElement).getByRole("textbox");

beforeAll(() => configure({ asyncUtilTimeout: 5000 }));
afterAll(() => configure({ asyncUtilTimeout: 1000 }));

afterEach(() => {
  cleanup();
  server.restore();
});

describe("API browser", { timeout: 30000 }, () => {
  it("shows the overview with the API version and links", async () => {
    server = serve();
    renderPage("/api-browser");
    expect(
      await screen.findByRole("heading", { name: "IPA JSON-RPC API" })
    ).toBeInTheDocument();
    expect(
      byCy("api-browser-overview-properties-api-version")
    ).toHaveTextContent("2.257");
    expect(
      await screen.findByText(`${COMMANDS.length} commands`)
    ).toBeInTheDocument();
    expect(await screen.findByText("5 objects")).toBeInTheDocument();
    expect(
      await screen.findByText(`${TOPICS.length} topics`)
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Browse commands" })
    ).toHaveAttribute("href", "/api-browser/command");
    expect(
      screen.getByRole("link", { name: "Browse objects" })
    ).toHaveAttribute("href", "/api-browser/object");

    // the commands are listed by default, no item is selected
    await waitFor(() => expect(listNames()).toContain("user_show"));
    expect(list()).toHaveAccessibleName("Commands");
    expect(screen.getByRole("button", { name: "Commands" })).toHaveAttribute(
      "aria-pressed",
      "true"
    );

    // request shapes (API.txt): command_find --all, topic_find
    expect(server.callsOf("command_find")[0]).toMatchObject({
      args: [],
      options: { all: true },
    });
    expect(server.callsOf("topic_find")).toHaveLength(1);
    expect(server.unhandled).toEqual([]);
  });

  it("opens the default command for /api-browser/command (legacy)", async () => {
    server = serve();
    renderPage("/api-browser/command");
    await waitFor(() =>
      expect(location()).toBe("/api-browser/command/user_show")
    );
    expect(
      await screen.findByRole("heading", { name: "Command user_show" })
    ).toBeInTheDocument();
  });

  it("shows a command with its args, options, CLI and request", async () => {
    server = serve();
    renderPage("/api-browser/command/user_show");
    expect(
      await screen.findByRole("heading", { name: "Command user_show" })
    ).toBeInTheDocument();
    await title();
    expect(byCy("api-browser-doc")).toHaveTextContent(
      "Display information about a user."
    );
    // object and topic links (command_find obj_class / topic_topic)
    expect(byCy("api-browser-object-link")).toHaveAttribute(
      "href",
      "/api-browser/object/user"
    );
    expect(byCy("api-browser-topic-link")).toHaveAttribute(
      "href",
      "/api-browser/topic/user"
    );
    expect(byCy("api-browser-cli")).toHaveTextContent(
      "ipa user-show LOGIN [options]"
    );
    // example request with the server's API version
    const request = byCy("api-browser-json-request") as HTMLElement;
    expect(
      JSON.parse(request.querySelector("code")?.textContent ?? "")
    ).toEqual({
      method: "user_show",
      params: [["<uid>"], { version: "2.257" }],
    });

    // arguments with flags, options and common options (legacy sections)
    const args = byCy("api-browser-section-arguments") as HTMLElement;
    const uid = within(args).getByRole("region", { name: "uid" });
    expect(within(uid).getByText("required")).toBeInTheDocument();
    expect(within(uid).getByText("primary key")).toBeInTheDocument();
    expect(byCy("api-browser-param-uid-properties-pattern")).toHaveTextContent(
      "(?!^[0-9]+$)"
    );
    // params of the object link to their page, the others do not
    expect(byCy("api-browser-param-uid-link")).toHaveAttribute(
      "href",
      "/api-browser/param/user/uid"
    );
    const options = byCy("api-browser-section-options") as HTMLElement;
    expect(within(options).getByText("out")).toBeInTheDocument();
    expect(byCy("api-browser-param-out-link")).toBeNull();
    expect(
      byCy("api-browser-param-out-properties-cli-option")
    ).toHaveTextContent("--out");
    const common = byCy("api-browser-section-common-options") as HTMLElement;
    expect(within(common).getByText("all")).toBeInTheDocument();
    expect(
      byCy("api-browser-param-all-properties-excluded-from")
    ).toHaveTextContent("web UI");
    // output_find
    const output = byCy("api-browser-section-output") as HTMLElement;
    expect(within(output).getByText("summary")).toBeInTheDocument();
    expect(within(output).getByText("value")).toBeInTheDocument();

    // one batch: json_metadata, param_find, output_find (API.txt shapes)
    expect(
      server
        .callsOf("json_metadata")
        .some((c) => c.inBatch && c.options.command === "user_show")
    ).toBe(true);
    const paramFind = server.callsOf("param_find")[0];
    expect(paramFind).toMatchObject({
      args: ["user_show"],
      options: { all: true },
      inBatch: true,
    });
    expect(server.callsOf("output_find")[0]).toMatchObject({
      args: ["user_show"],
      options: { all: true },
      inBatch: true,
    });

    // the side panel highlights the command
    const selected = within(list()).getByRole("link", { current: "page" });
    expect(selected).toHaveAttribute("href", "/api-browser/command/user_show");
  });

  it("shows schema-only details (default from, sensitive)", async () => {
    server = serve();
    renderPage("/api-browser/command/user_add");
    expect(
      await screen.findByRole("heading", { name: "Command user_add" })
    ).toBeInTheDocument();
    expect(
      byCy("api-browser-param-cn-properties-default-from")
    ).toHaveTextContent("givenname, sn");
    expect(
      byCy("api-browser-param-userpassword-flag-sensitive")
    ).toHaveTextContent("sensitive");
    expect(
      byCy("api-browser-param-krbprincipalexpiration-properties-cli-option")
    ).toHaveTextContent("--principal-expiration");
    expect(
      byCy("api-browser-param-ipauserauthtype-properties-values")
    ).toHaveTextContent("password, radius, otp");
    expect(
      byCy("api-browser-param-uidnumber-properties-max-value")
    ).toHaveTextContent("4294967295");
    const request = JSON.parse(
      byCy("api-browser-json-request")?.querySelector("code")?.textContent ?? ""
    );
    expect(request.params[1]).toEqual({
      givenname: "<givenname>",
      sn: "<sn>",
      version: "2.257",
    });
  });

  it("says when a command is not available on the command line", async () => {
    server = serve();
    renderPage("/api-browser/command/env");
    expect(
      await screen.findByRole("heading", { name: "Command env" })
    ).toBeInTheDocument();
    // old-style string arg "variables*"
    expect(byCy("api-browser-cli")).toHaveTextContent(
      "ipa env [VARIABLES...] [options]"
    );
    expect(byCy("api-browser-param-variables-flag-multivalued")).toBeTruthy();
  });

  it("filters the list with a case-insensitive regular expression", async () => {
    server = serve();
    renderPage("/api-browser/command/user_show");
    await waitFor(() => expect(listNames()).toContain("group_add"));

    fireEvent.change(filterInput(), { target: { value: "^USER_s" } });
    await waitFor(() =>
      expect(listNames()).toEqual(["user_show", "user_status"])
    );
    expect(
      screen.getByText(`2 of ${COMMANDS.length}`, { exact: false })
    ).toBeInTheDocument();

    // invalid expressions match literally
    fireEvent.change(filterInput(), { target: { value: "user[" } });
    expect(await screen.findByText("No matching entries")).toBeInTheDocument();

    // the filter stays while another item is opened (legacy)
    fireEvent.change(filterInput(), { target: { value: "group" } });
    await waitFor(() =>
      expect(listNames()).toEqual(["group_add", "group_show"])
    );
    fireEvent.click(within(list()).getByRole("link", { name: "group_add" }));
    await waitFor(() =>
      expect(location()).toBe("/api-browser/command/group_add")
    );
    expect(filterInput()).toHaveValue("group");
    expect(listNames()).toEqual(["group_add", "group_show"]);
  });

  it("switches the list to objects and topics", async () => {
    server = serve();
    renderPage("/api-browser/command/user_show");
    await waitFor(() => expect(listNames()).toContain("user_show"));

    fireEvent.click(screen.getByRole("button", { name: "Objects" }));
    await waitFor(() => expect(list()).toHaveAccessibleName("Objects"));
    expect(listNames()).toEqual([
      "automountlocation",
      "automountmap",
      "group",
      "user",
      "userstatus",
    ]);
    // the label is shown and matched by the filter
    fireEvent.change(filterInput(), { target: { value: "user groups" } });
    await waitFor(() => expect(listNames()).toEqual(["group"]));
    // the details did not change
    expect(location()).toBe("/api-browser/command/user_show");

    fireEvent.change(filterInput(), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Topics" }));
    await waitFor(() => expect(list()).toHaveAccessibleName("Topics"));
    expect(listNames()).toContain("hbacrule");
    expect(server.callsOf("topic_find")).toHaveLength(1);

    fireEvent.click(within(list()).getByRole("link", { name: /^hbac / }));
    await waitFor(() => expect(location()).toBe("/api-browser/topic/hbac"));
  });

  it("shows an object with methods and params", async () => {
    server = serve();
    renderPage("/api-browser/object/user");
    expect(
      await screen.findByRole("heading", { name: "Object user" })
    ).toBeInTheDocument();
    expect(
      byCy("api-browser-object-properties-label_singular")
    ).toHaveTextContent("User");
    expect(
      byCy("api-browser-object-properties-container_dn")
    ).toHaveTextContent("cn=users,cn=accounts");
    expect(byCy("api-browser-object-properties-bindable")).toHaveTextContent(
      "Yes"
    );
    expect(byCy("api-browser-primary-key-link")).toHaveAttribute(
      "href",
      "/api-browser/param/user/uid"
    );
    expect(
      byCy("api-browser-object-properties-relationships")
    ).toHaveTextContent('memberof: ["Member Of","in_","not_in_"]');
    // methods link to their commands, unknown ones are text
    expect(byCy("api-browser-method-link-show")).toHaveAttribute(
      "href",
      "/api-browser/command/user_show"
    );
    expect(byCy("api-browser-method-link-stage")).toBeNull();
    expect(byCy("api-browser-methods")).toHaveTextContent("stage");
    // params link to their pages
    expect(byCy("api-browser-param-givenname-link")).toHaveAttribute(
      "href",
      "/api-browser/param/user/givenname"
    );
    const selected = within(list()).getByRole("link", { current: "page" });
    expect(selected).toHaveAttribute("href", "/api-browser/object/user");

    // class_show + param_find of the object: schema name and the
    // attributes only in results (legacy "Output Params")
    await waitFor(() =>
      expect(byCy("api-browser-object-properties-full_name")).toHaveTextContent(
        "user/1"
      )
    );
    const output = byCy("api-browser-section-output-params") as HTMLElement;
    expect(
      within(output).getByRole("heading", { name: "Output-only attributes" })
    ).toBeInTheDocument();
    expect(byCy("api-browser-param-memberof_group-link")).toHaveAttribute(
      "href",
      "/api-browser/param/user/memberof_group"
    );
    expect(
      byCy("api-browser-param-memberof_group-flag-outputOnly")
    ).toHaveTextContent("output only");
    expect(
      byCy("api-browser-param-has_keytab-properties-label")
    ).toHaveTextContent("Kerberos keys available");
    // not required as input, no CLI option
    expect(byCy("api-browser-param-has_keytab-flag-required")).toBeNull();
    expect(
      byCy("api-browser-param-has_keytab-properties-cli-option")
    ).toBeNull();
    // object params are not repeated there
    expect(within(output).queryByText("givenname")).toBeNull();
    expect(server.callsOf("class_show")[0]).toMatchObject({
      args: ["user"],
      options: { all: true },
      inBatch: true,
    });
    expect(
      server
        .callsOf("param_find")
        .some((c) => c.inBatch && c.args[0] === "user" && c.options.all)
    ).toBe(true);
  });

  it("shows an object without schema when its class is unknown", async () => {
    server = serve();
    renderPage("/api-browser/object/automountmap");
    expect(
      await screen.findByRole("heading", { name: "Object automountmap" })
    ).toBeInTheDocument();
    await waitFor(() => expect(server.callsOf("class_show")).toHaveLength(1));
    await waitFor(() => expect(byCy("api-browser-class-loading")).toBeNull());
    expect(byCy("api-browser-section-output-params")).toBeNull();
    expect(byCy("api-browser-class-error")).toBeNull();
    expect(byCy("api-browser-object-properties-full_name")).toBeNull();
  });

  it("shows the error of the object schema with a retry action", async () => {
    let fail = true;
    server = serve({
      class_show: (args) =>
        fail
          ? rpcError(2100, "ACIError", "Insufficient access")
          : showOutput(CLASSES.user, String(args[0])),
    });
    renderPage("/api-browser/object/user");
    expect(
      await screen.findByText("Cannot load the schema of user", {
        exact: false,
      })
    ).toBeInTheDocument();
    // the object itself is still shown
    expect(byCy("api-browser-param-givenname-link")).toBeTruthy();
    fail = false;
    fireEvent.click(
      byCy("api-browser-class-error-button-retry") as HTMLElement
    );
    expect(
      await screen.findByRole("heading", { name: "Output-only attributes" })
    ).toBeInTheDocument();
  });

  it("links a method to its command by object class", async () => {
    server = serve();
    renderPage("/api-browser/object/userstatus");
    expect(
      await screen.findByRole("heading", { name: "Object userstatus" })
    ).toBeInTheDocument();
    expect(byCy("api-browser-parent-object-link")).toHaveAttribute(
      "href",
      "/api-browser/object/user"
    );
    expect(byCy("api-browser-method-link-find")).toHaveAttribute(
      "href",
      "/api-browser/command/user_status"
    );
  });

  it("shows a param of an object and the commands using it", async () => {
    server = serve();
    renderPage("/api-browser/param/user/givenname");
    expect(
      await screen.findByRole("heading", { name: "Parameter givenname" })
    ).toBeInTheDocument();
    expect(byCy("api-browser-object-link")).toHaveAttribute(
      "href",
      "/api-browser/object/user"
    );
    expect(byCy("api-browser-param-properties-label")).toHaveTextContent(
      "First name"
    );
    expect(byCy("api-browser-param-properties-cli-option")).toHaveTextContent(
      "--first"
    );
    expect(byCy("api-browser-used-by")).toHaveTextContent(
      "user_add, user_find, user_mod"
    );
    // the side panel lists the params of the object (legacy)
    expect(list()).toHaveAccessibleName("Parameters of user");
    expect(listNames()).toContain("uid");
    expect(
      within(list()).getByRole("link", { current: "page" })
    ).toHaveAttribute("href", "/api-browser/param/user/givenname");
    expect(byCy("api-browser-link-back-to-object")).toHaveAttribute(
      "href",
      "/api-browser/object/user"
    );
    // the attributes of the schema are listed after the params
    await waitFor(() => expect(listNames()).toContain("memberof_group"));
    expect(listNames().slice(-2)).toEqual(["memberof_group", "has_keytab"]);
  });

  it("shows an attribute that only the object's schema knows", async () => {
    server = serve();
    renderPage("/api-browser/param/user/memberof_group");
    expect(
      await screen.findByRole("heading", { name: /Parameter memberof_group/ })
    ).toBeInTheDocument();
    expect(byCy("api-browser-param-flag-outputOnly")).toHaveTextContent(
      "output only"
    );
    expect(byCy("api-browser-param-properties-label")).toHaveTextContent(
      "Member of groups"
    );
    expect(byCy("api-browser-param-properties-cli-option")).toBeNull();
    expect(byCy("api-browser-output-only")).toHaveTextContent(
      "none of them takes it as an option"
    );
    expect(
      within(list()).getByRole("link", { current: "page" })
    ).toHaveAttribute("href", "/api-browser/param/user/memberof_group");
  });

  it("shows a help topic with its subtopics and commands", async () => {
    server = serve();
    renderPage("/api-browser/topic/hbac");
    expect(
      await screen.findByRole("heading", { name: "Topic hbac" })
    ).toBeInTheDocument();
    expect(byCy("api-browser-topic-link-hbacrule")).toHaveAttribute(
      "href",
      "/api-browser/topic/hbacrule"
    );
    expect(byCy("api-browser-doc")).toHaveTextContent(
      "Host-based access control commands"
    );
    expect(
      screen.getByText("This topic has no commands of its own.")
    ).toBeTruthy();

    fireEvent.click(byCy("api-browser-topic-link-hbacrule") as HTMLElement);
    expect(
      await screen.findByRole("heading", { name: "Topic hbacrule" })
    ).toBeInTheDocument();
    expect(byCy("api-browser-parent-topic-link")).toHaveAttribute(
      "href",
      "/api-browser/topic/hbac"
    );
    expect(
      byCy("api-browser-topic-commands-list-hbacrule_add")
    ).toHaveTextContent("Create a new HBAC rule.");
  });

  it("reports items that do not exist", async () => {
    server = serve();
    renderPage("/api-browser/command/nope_show");
    expect(
      await screen.findByText('The server has no command "nope_show".')
    ).toBeInTheDocument();
    expect(byCy("api-browser-link-overview")).toHaveAttribute(
      "href",
      "/api-browser"
    );
    cleanup();
    server.restore();

    server = serve();
    renderPage("/api-browser/param/user/nope");
    expect(
      await screen.findByText('The object "user" has no parameter "nope".')
    ).toBeInTheDocument();
    cleanup();
    server.restore();

    server = serve();
    renderPage("/api-browser/object/nope");
    expect(
      await screen.findByText('The server has no object "nope".')
    ).toBeInTheDocument();
  });

  it("goes back to the overview for an unknown type", async () => {
    server = serve();
    renderPage("/api-browser/foo/bar");
    await waitFor(() => expect(location()).toBe("/api-browser"));
  });

  it("shows request errors with a retry action", async () => {
    let fail = true;
    server = serve({
      command_find: () =>
        fail
          ? rpcError(2100, "ACIError", "Insufficient access")
          : findOutput(COMMANDS),
    });
    renderPage("/api-browser/object/user");
    const alert = await screen.findByText("Cannot load the commands", {
      exact: false,
    });
    expect(alert).toBeInTheDocument();
    expect(screen.getAllByText("Insufficient access").length).toBeGreaterThan(
      0
    );

    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "Objects" }));
    fireEvent.click(screen.getByRole("button", { name: "Commands" }));
    fireEvent.click(byCy("api-browser-list-error-button-retry") as HTMLElement);
    await waitFor(() => expect(listNames()).toContain("user_show"));
    expect(
      await screen.findByRole("heading", { name: "Object user" })
    ).toBeInTheDocument();
  });

  it("shows the error of the command details", async () => {
    server = serve({
      json_metadata: (_args, options) =>
        options.object === "all"
          ? { objects: OBJECTS, methods: {}, commands: {} }
          : rpcError(4001, "NotFound", "metadata unavailable"),
    });
    renderPage("/api-browser/command/user_show");
    expect(
      await screen.findByText("Cannot load the command user_show", {
        exact: false,
      })
    ).toBeInTheDocument();
    expect(screen.getByText("metadata unavailable")).toBeInTheDocument();
  });
});
