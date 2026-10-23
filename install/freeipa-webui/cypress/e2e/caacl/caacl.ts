import { Given, Then } from "@badeball/cypress-cucumber-preprocessor";

// Seeding and cleanup run `ipa` inside the test server container
// (cy.ipa, see cypress/support/commands.ts). Cleanup never fails, so that
// a scenario can be re-run after an aborted run.

// The shared test server can be slow while other suites run: wait for the
// data of a page before interacting with it (instead of the 4 s default).
const PAGE_LOAD_TIMEOUT = 30000;

Given("CA ACL {string} exists", (name: string) => {
  cy.ipa({ command: "caacl-add", name });
});

Given(
  "CA ACL {string} has members {string}",
  (name: string, options: string) => {
    // e.g. "caacl-add-user|--users=admin --groups=admins"
    const [command, specificOptions] = options.split("|");
    cy.ipa({ command, name, specificOptions });
  }
);

Given("I delete CA ACL {string}", (name: string) => {
  cy.ipa({
    command: "caacl-del",
    name,
    options: { failOnNonZeroExit: false },
  });
});

Given("host group {string} exists", (name: string) => {
  cy.ipa({ command: "hostgroup-add", name });
});

Given("I delete host group {string}", (name: string) => {
  cy.ipa({
    command: "hostgroup-del",
    name,
    options: { failOnNonZeroExit: false },
  });
});

Then("CA ACL {string} should show {string}", (name: string, text: string) => {
  cy.ipa({ command: "caacl-show", name }).its("stdout").should("contain", text);
});

Then(
  "CA ACL {string} should not show {string}",
  (name: string, text: string) => {
    cy.ipa({ command: "caacl-show", name })
      .its("stdout")
      .should("not.contain", text);
  }
);

Then("CA ACL {string} should not exist", (name: string) => {
  cy.ipa({
    command: "caacl-show",
    name,
    options: { failOnNonZeroExit: false },
  })
    .its("exitCode")
    .should("not.equal", 0);
});

Then(
  "I should see {string} in the {string} element",
  (text: string, element: string) => {
    cy.dataCy(element).should("contain.text", text);
  }
);

Then("the CA ACL list is loaded", () => {
  cy.get("[data-cy='ca-acls-table']", { timeout: PAGE_LOAD_TIMEOUT }).should(
    "exist"
  );
  cy.get("[data-cy='ca-acls-button-refresh']", {
    timeout: PAGE_LOAD_TIMEOUT,
  }).should("be.enabled");
});

Then("the CA ACL details are loaded", () => {
  cy.get("[data-cy='ca-acls-tab-settings-textbox-description']", {
    timeout: PAGE_LOAD_TIMEOUT,
  }).should("exist");
});
