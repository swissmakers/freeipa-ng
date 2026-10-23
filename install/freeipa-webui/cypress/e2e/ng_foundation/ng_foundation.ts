import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";

// Recorded bodies of POST /ipa/session/json
let jsonRpcBodies: { method: string; params?: unknown[] }[] = [];

Given("I record the JSON-RPC requests", () => {
  jsonRpcBodies = [];
  cy.intercept({ method: "POST", url: "**/ipa/session/json" }, (req) => {
    jsonRpcBodies.push(req.body);
  });
});

const isBootstrapBatch = (body: { method: string; params?: unknown[] }) =>
  body.method === "batch" &&
  Array.isArray(body.params?.[0]) &&
  (body.params?.[0] as { method?: string }[]).some(
    (cmd) => cmd.method === "whoami"
  );

Then("every recorded JSON-RPC request carries the server API version", () => {
  cy.wrap(null).then(() => {
    // Only the initial batch of a page load is sent without version (the
    // server then reports its version in a VersionMissing message); all
    // other commands carry the server's version (4.13.x: 2.257), never the
    // old hard-coded 2.254.
    const versions = jsonRpcBodies
      .filter((body) => !isBootstrapBatch(body))
      .map((body) => {
        const options = (body.params?.[1] ?? {}) as { version?: string };
        return options.version;
      });
    expect(versions.length).to.be.greaterThan(0);
    for (const version of versions) {
      expect(version).to.match(/^2\.\d+$/);
      expect(version).not.to.equal("2.254");
    }
    expect(new Set(versions).size).to.equal(1);
  });
});

When("I open the user menu", () => {
  cy.dataCy("toolbar-username").click();
  cy.dataCy("toolbar-username").should("have.attr", "aria-expanded", "true");
});

Then(
  "the {string} element should match {string}",
  (element: string, pattern: string) => {
    cy.dataCy(element).invoke("text").should("match", new RegExp(pattern));
  }
);

Then("the preferred table page size should be {int}", (size: number) => {
  cy.window().then((win) => {
    const stored = JSON.parse(
      win.localStorage.getItem("freeipa-ng.ui.preferences") || "{}"
    );
    expect(stored.tablePageSize).to.equal(size);
  });
});

When(
  "I choose {string} in the {string} form select",
  (value: string, select: string) => {
    cy.dataCy(select).select(value);
  }
);

// The sidebar is collapsed at the default Cypress viewport width: check
// that menu entries exist, not that they are visible.
Then("the navigation should contain {string}", (text: string) => {
  cy.get("nav").contains(text).should("exist");
});

Then("the navigation should contain the {string} link", (dataCy: string) => {
  cy.dataCy(dataCy).should("exist");
});

Then("the dark theme should be active", () => {
  cy.get("html").should("have.class", "pf-v6-theme-dark");
});

Then("the dark theme should not be active", () => {
  cy.get("html").should("not.have.class", "pf-v6-theme-dark");
});

When("my session expires", () => {
  cy.clearCookie("ipa_session");
});

When("I type the admin password in the session dialog", () => {
  cy.dataCy("reauth-modal-textbox-password").type(
    Cypress.env("ADMIN_PASSWORD"),
    { log: false }
  );
});

When(
  "I log in as {string} with expired password {string} and new password {string}",
  (username: string, oldPassword: string, newPassword: string) => {
    const login = (password: string) => {
      cy.visit(Cypress.env("BASE_URL") + "/login");
      cy.get("#pf-login-username-id").type(username);
      cy.get("#pf-login-password-id").type(password, { log: false });
      cy.get("button[type='submit']").click();
    };
    // IPA expires passwords set by an administrator: reset it first
    login(oldPassword);
    cy.location("pathname").should(
      "match",
      new RegExp(`reset-password/${username}$`)
    );
    cy.dataCy("reset-password-textbox-current-password").type(oldPassword, {
      log: false,
    });
    cy.dataCy("reset-password-textbox-new-password").type(newPassword, {
      log: false,
    });
    cy.dataCy("reset-password-textbox-verify-password").type(newPassword, {
      log: false,
    });
    cy.dataCy("reset-password-button-reset").click();
    cy.location("pathname").should("match", /login$/);
    login(newPassword);
  }
);

Then("I should see a page title", () => {
  // pages are loaded lazily: wait for the page's heading
  cy.get("main h1, h1", { timeout: 30000 }).first().should("be.visible");
});
