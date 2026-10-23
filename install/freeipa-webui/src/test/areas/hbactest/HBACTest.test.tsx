import React from "react";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from "vitest";
import {
  cleanup,
  configure,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes, useLocation } from "react-router";
import HBACTest from "src/pages/HBACTest/HBACTest";
import { i18n } from "src/i18n";
import { resetSavedHbacTestState } from "src/pages/HBACTest/hbacTestState";
import { adminMetadata, renderWithProviders } from "src/test/render";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  RpcHandler,
  rpcError,
  showOutput,
} from "src/test/rpcMock";

type Entry = Record<string, unknown>;

const USERS: Record<string, Entry> = {
  admin: { uid: ["admin"], sn: ["Administrator"], nsaccountlock: false },
  jdoe: {
    uid: ["jdoe"],
    givenname: ["John"],
    sn: ["Doe"],
    nsaccountlock: true,
  },
};
const HOSTS: Record<string, Entry> = {
  "web.ipa.test": {
    fqdn: ["web.ipa.test"],
    description: ["Web server"],
    has_keytab: true,
  },
  "db.ipa.test": { fqdn: ["db.ipa.test"], has_keytab: false },
};
const SERVICES: Record<string, Entry> = {
  sshd: { cn: ["sshd"], description: ["sshd"] },
  login: { cn: ["login"], description: ["login"] },
};
const RULES: Record<string, Entry> = {
  allow_all: {
    cn: ["allow_all"],
    ipaenabledflag: [true],
    description: ["Allow all users to access any host from any host"],
    usercategory: ["all"],
    hostcategory: ["all"],
    servicecategory: ["all"],
  },
  deny_old: {
    cn: ["deny_old"],
    ipaenabledflag: [false],
    description: ["Old rule"],
    memberuser_user: ["jdoe"],
    memberhost_hostgroup: ["webservers"],
    memberservice_hbacsvc: ["sshd"],
  },
};

/** <obj>_find (pkey only, filtered) and <obj>_show of a fixture. */
const objectHandlers = (
  object: string,
  pkey: string,
  data: Record<string, Entry>
): Record<string, RpcHandler> => ({
  [`${object}_find`]: (args) =>
    findOutput(
      Object.keys(data)
        .filter((key) => key.includes(String(args[0] ?? "")))
        .map((key) => ({ [pkey]: [key] }))
    ),
  [`${object}_show`]: (args) => {
    const key = String(args[0]);
    return data[key]
      ? showOutput(data[key], key)
      : rpcError(4001, "NotFound", `${key}: not found`);
  },
});

const GRANTED = {
  summary: "Access granted: True",
  value: true,
  matched: ["allow_all"],
  notmatched: ["deny_old"],
  error: null,
  warning: null,
};

let server: MockIpaServer;

const serve = (hbactest: RpcHandler = () => GRANTED) =>
  mockIpaServer({
    handlers: {
      ...objectHandlers("user", "uid", USERS),
      ...objectHandlers("host", "fqdn", HOSTS),
      ...objectHandlers("hbacsvc", "cn", SERVICES),
      ...objectHandlers("hbacrule", "cn", RULES),
      hbactest,
    },
  });

const Location = () => (
  <div data-testid="location">{useLocation().pathname}</div>
);

const renderPage = (route = "/hbac-test") =>
  renderWithProviders(
    <Routes>
      <Route
        path="/hbac-test/:step?"
        element={
          <>
            <HBACTest />
            <Location />
          </>
        }
      />
      <Route path="*" element={<Location />} />
    </Routes>,
    { route, metadata: adminMetadata() }
  );

const byCy = (dataCy: string) =>
  document.querySelector(`[data-cy='${dataCy}']`) as HTMLElement;
const location = () => screen.getByTestId("location").textContent;
const runButton = () => byCy("hbac-test-button-run");
const clickNext = () =>
  fireEvent.click(screen.getByRole("button", { name: /^Next/ }));

/** Walk through the steps (each one selects its first entry). */
const walkToRunStep = async (beforeRun?: () => Promise<void>) => {
  expect(await screen.findByText("Selected: admin")).toBeInTheDocument();
  clickNext();
  expect(await screen.findByText("Selected: web.ipa.test")).toBeInTheDocument();
  clickNext();
  expect(await screen.findByText("Selected: sshd")).toBeInTheDocument();
  clickNext();
  expect(await screen.findByText("deny_old")).toBeInTheDocument();
  if (beforeRun) await beforeRun();
  clickNext();
  await waitFor(() => expect(runButton()).not.toBeNull());
};

// The wizard flows render many steps: allow for a loaded test runner
beforeAll(() => configure({ asyncUtilTimeout: 5000 }));
afterAll(() => configure({ asyncUtilTimeout: 1000 }));

beforeEach(() => {
  resetSavedHbacTestState();
});

afterEach(async () => {
  cleanup();
  server.restore();
  await i18n.setLanguage("en");
});

describe("HBAC test wizard", { timeout: 30000 }, () => {
  it("lists all users and selects the first one (legacy)", async () => {
    server = serve();
    renderPage();
    expect(await screen.findByText("Selected: admin")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "User", level: 2 })
    ).toBeVisible();

    // all primary keys, then the entries of the page
    const find = server.callsOf("user_find")[0];
    expect(find.args).toEqual([""]);
    expect(find.options).toMatchObject({ pkey_only: true, sizelimit: 0 });
    await screen.findByText("Doe");
    const shows = server.callsOf("user_show");
    expect(shows.map((c) => c.args[0])).toEqual(["admin", "jdoe"]);
    expect(shows.every((c) => c.inBatch && c.options.no_members)).toBe(true);

    expect(byCy("hbac-test-user-radio-admin")).toBeChecked();
    // disabled user: status "Disabled", row dimmed
    const jdoe = byCy("hbac-test-user-row-jdoe");
    expect(within(jdoe).getByText("Disabled")).toBeInTheDocument();
    expect(jdoe).toHaveClass("pf-v6-u-text-color-subtle");
    expect(within(jdoe).getByRole("link", { name: "jdoe" })).toHaveAttribute(
      "href",
      "/active-users/jdoe"
    );
  });

  it("selects another user or an external user", async () => {
    server = serve();
    renderPage();
    await screen.findByText("Selected: admin");
    await screen.findByText("Doe");

    fireEvent.click(screen.getByRole("radio", { name: "Select jdoe" }));
    expect(screen.getByText("Selected: jdoe")).toBeInTheDocument();

    fireEvent.change(byCy("hbac-test-user-textbox-external"), {
      target: { value: "bob@ad.test" },
    });
    expect(
      screen.getByText("Selected (external): bob@ad.test")
    ).toBeInTheDocument();
    expect(byCy("hbac-test-user-radio-external")).toBeChecked();
    expect(byCy("hbac-test-user-radio-jdoe")).not.toBeChecked();

    // external chosen with an empty name: nothing selected
    fireEvent.change(byCy("hbac-test-user-textbox-external"), {
      target: { value: "" },
    });
    expect(screen.getByText("Nothing selected")).toBeInTheDocument();
  });

  it("searches the list", async () => {
    server = serve();
    renderPage();
    await screen.findByText("Selected: admin");
    const search = within(byCy("search")).getByRole("textbox");
    fireEvent.change(search, { target: { value: "jd" } });
    fireEvent.keyDown(search, { key: "Enter", code: "Enter" });
    await waitFor(() =>
      expect(server.callsOf("user_find").map((c) => c.args[0])).toContain("jd")
    );
    expect(await screen.findByText("Doe")).toBeInTheDocument();
    await waitFor(() => expect(byCy("hbac-test-user-row-admin")).toBeNull());
    // the selection is kept although admin is not listed
    expect(screen.getByText("Selected: admin")).toBeInTheDocument();
  });

  it("moves between the steps and keeps the URL in sync", async () => {
    server = serve();
    renderPage();
    await screen.findByText("Selected: admin");
    clickNext();
    expect(await screen.findByText("Web server")).toBeInTheDocument();
    expect(location()).toBe("/hbac-test/target-host");
    expect(
      screen.getByRole("heading", { name: "Target host", level: 2 })
    ).toBeInTheDocument();
    expect(
      within(byCy("hbac-test-targethost-row-db.ipa.test")).getByText("No")
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(await screen.findByText("Selected: admin")).toBeInTheDocument();
    expect(location()).toBe("/hbac-test/user");

    // nav item of a later step
    fireEvent.click(screen.getByRole("button", { name: "Rules" }));
    expect(await screen.findByText("allow_all")).toBeInTheDocument();
    expect(location()).toBe("/hbac-test/rules");
  });

  it("opens the step of the URL and redirects unknown steps", async () => {
    server = serve();
    renderPage("/hbac-test/service");
    expect(await screen.findByText("Selected: sshd")).toBeInTheDocument();
    cleanup();
    server.restore();

    server = serve();
    renderPage("/hbac-test/unknown");
    await waitFor(() => expect(location()).toBe("/hbac-test"));
    expect(await screen.findByText("Selected: admin")).toBeInTheDocument();
  });

  it("selects rules with the include options and runs the test", async () => {
    server = serve();
    renderPage();
    await walkToRunStep(async () => {
      // disabled rule shown dimmed (once its entry is read)
      await waitFor(() =>
        expect(byCy("hbac-test-rules-row-deny_old")).toHaveClass(
          "pf-v6-u-text-color-subtle"
        )
      );
      fireEvent.click(
        screen.getByRole("checkbox", { name: "Select deny_old" })
      );
      expect(screen.getByText("1 rule selected")).toBeInTheDocument();
      fireEvent.click(
        screen.getByRole("checkbox", { name: /Include disabled/ })
      );
    });
    expect(location()).toBe("/hbac-test/run-test");

    // request summary
    expect(byCy("hbac-test-request-user")).toHaveTextContent("admin");
    expect(byCy("hbac-test-request-targethost")).toHaveTextContent(
      "web.ipa.test"
    );
    expect(byCy("hbac-test-request-service")).toHaveTextContent("sshd");
    expect(byCy("hbac-test-request-rules")).toHaveTextContent(
      "Selected rules: deny_old"
    );

    fireEvent.click(runButton());
    const result = await screen.findByText("Access granted");
    expect(result).toBeInTheDocument();
    expect(byCy("hbac-test-result")).toHaveAttribute("data-access", "granted");
    expect(
      screen.getByText("User admin accessing web.ipa.test via sshd")
    ).toBeInTheDocument();

    const call = server.callsOf("hbactest")[0];
    expect(call.args).toEqual([]);
    expect(call.options).toMatchObject({
      user: "admin",
      targethost: "web.ipa.test",
      service: "sshd",
      rules: ["deny_old"],
      disabled: true,
      sizelimit: 0,
    });
    expect(call.options.enabled).toBeUndefined();

    // matched first, with details of each rule
    const table = byCy("hbac-test-results-table");
    await within(table).findByText(
      "Allow all users to access any host from any host"
    );
    const rows = within(table)
      .getAllByRole("row")
      .filter((row) => row.id !== "" && !row.id.startsWith("hbac-test"));
    expect(rows.map((row) => row.id)).toEqual(["allow_all", "deny_old"]);
    expect(within(rows[0]).getByText("Yes")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Enabled")).toBeInTheDocument();
    expect(within(rows[1]).getByText("No")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Disabled")).toBeInTheDocument();
    // rule details are read with their members
    const details = server
      .callsOf("hbacrule_show")
      .filter((c) => c.options.no_members === undefined);
    expect(details.map((c) => c.args[0])).toEqual(["allow_all", "deny_old"]);
  });

  it("filters matched / unmatched rules and expands rule details", async () => {
    server = serve();
    renderPage();
    await walkToRunStep();
    fireEvent.click(runButton());
    await screen.findByText("Old rule");

    fireEvent.click(
      screen.getByRole("button", { name: "Details of deny_old" })
    );
    const details = byCy("hbac-test-details-deny_old");
    expect(within(details).getByText("Users: jdoe")).toBeInTheDocument();
    expect(
      within(details).getByText("Host groups: webservers")
    ).toBeInTheDocument();
    expect(within(details).getByText("Services: sshd")).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole("button", { name: "Details of allow_all" })
    );
    expect(
      within(byCy("hbac-test-details-allow_all")).getByText("Anyone")
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("checkbox", { name: "Matched" }));
    await waitFor(() =>
      expect(byCy("hbac-test-results-row-allow_all")).toBeNull()
    );
    expect(byCy("hbac-test-results-row-deny_old")).not.toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: "Unmatched" }));
    expect(await screen.findByText("No rules to show")).toBeInTheDocument();
  });

  it("lists missing values with links to their steps (validation dialog)", async () => {
    server = serve();
    renderPage("/hbac-test/run-test");
    await waitFor(() => expect(runButton()).not.toBeNull());
    fireEvent.click(runButton());
    const modal = await screen.findByRole("dialog");
    expect(within(modal).getByText("Validation error")).toBeInTheDocument();
    expect(
      within(modal).getByText("Input form contains invalid or missing values.")
    ).toBeInTheDocument();
    for (const name of ["User", "Target host", "Service"]) {
      expect(within(modal).getByRole("button", { name })).toBeInTheDocument();
    }
    expect(server.callsOf("hbactest")).toHaveLength(0);
    expect(byCy("hbac-test-request-user")).toHaveTextContent("Not selected");

    fireEvent.click(within(modal).getByRole("button", { name: "Target host" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(location()).toBe("/hbac-test/target-host");
    expect(
      await screen.findByText("Selected: web.ipa.test")
    ).toBeInTheDocument();
  });

  it("shows non-existent rules, server messages and errors", async () => {
    server = serve(() => ({
      summary: "Unresolved rules in --rules",
      error: ["gone"],
      matched: null,
      notmatched: null,
      warning: null,
      value: false,
      messages: [
        {
          type: "warning",
          name: "SearchResultTruncated",
          code: 13017,
          message: "Search result has been truncated",
        },
      ],
    }));
    renderPage();
    await walkToRunStep();
    fireEvent.click(runButton());
    expect(await screen.findByText("Access denied")).toBeInTheDocument();
    expect(
      screen.getByText("Non-existent or invalid rules: gone")
    ).toBeInTheDocument();
    expect(
      screen.getByText("Search result has been truncated")
    ).toBeInTheDocument();
    expect(screen.getByText("No rules to show")).toBeInTheDocument();
    cleanup();
    server.restore();

    resetSavedHbacTestState();
    server = serve(() =>
      rpcError(
        3009,
        "ValidationError",
        "invalid 'Trust setup': No trusted domain is configured"
      )
    );
    renderPage();
    await walkToRunStep();
    fireEvent.click(runButton());
    expect(
      await screen.findByText("The test could not be run")
    ).toBeInTheDocument();
    expect(
      screen.getByText("invalid 'Trust setup': No trusted domain is configured")
    ).toBeInTheDocument();
  });

  it("keeps the wizard when leaving the page; New test starts over", async () => {
    server = serve();
    renderPage();
    await walkToRunStep();
    fireEvent.click(runButton());
    await screen.findByText("Access granted");
    cleanup();

    // back on the page (e.g. after opening a rule): selections and result
    renderPage("/hbac-test/run-test");
    expect(await screen.findByText("Access granted")).toBeInTheDocument();
    expect(byCy("hbac-test-request-user")).toHaveTextContent("admin");

    fireEvent.click(screen.getByRole("button", { name: "New test" }));
    await waitFor(() => expect(location()).toBe("/hbac-test/user"));
    expect(await screen.findByText("Selected: admin")).toBeInTheDocument();
    // run step (nav item): no result, the other values are reset
    fireEvent.click(screen.getByRole("button", { name: "Run test" }));
    await waitFor(() => expect(location()).toBe("/hbac-test/run-test"));
    expect(byCy("hbac-test-result")).toBeNull();
    expect(byCy("hbac-test-request-user")).toHaveTextContent("admin");
    expect(byCy("hbac-test-request-targethost")).toHaveTextContent(
      "Not selected"
    );
    expect(byCy("hbac-test-request-rules")).toHaveTextContent(
      "All enabled rules"
    );
  });
  it("is translated", async () => {
    await i18n.setLanguage("de");
    server = serve();
    renderPage("/hbac-test/run-test");
    expect(
      await screen.findByRole("heading", { name: "Test ausführen", level: 2 })
    ).toBeInTheDocument();
    expect(byCy("hbac-test-request-user")).toHaveTextContent(
      "Nicht ausgewählt"
    );
    expect(
      screen.getByRole("button", { name: "Benutzer ändern" })
    ).toBeInTheDocument();
    fireEvent.click(runButton());
    expect(await screen.findByText("Validierungsfehler")).toBeInTheDocument();
  });
});
