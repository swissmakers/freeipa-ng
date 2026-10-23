/**
 * Step definitions of the topology-servers features (IPA servers, server
 * roles, domain level, IPA locations). Loaded for every feature of this
 * folder.
 *
 * SAFETY: the test server has a single IPA server; server_del of the last
 * server would destroy it. The features only open the delete dialog and
 * never confirm it.
 */
import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { navigateTo } from "../common/navigation";

// Lazy page chunks and the first requests can be slow while other runs use
// the shared test server: wait for the page (title, no spinner) before the
// next step (the common steps only wait 4 s).
const waitForPage = () => {
  cy.get("h1", { timeout: 60000 }).should("exist");
  cy.get(".pf-v6-c-spinner", { timeout: 60000 }).should("not.exist");
};

// ---- UI ------------------------------------------------------------------

Given("I open the {string} page", (handle: string) => {
  navigateTo(handle);
  waitForPage();
});

When("I go to the {string} page", (handle: string) => {
  navigateTo(handle);
  waitForPage();
});

When("I click on the {string} link", (link: string) => {
  cy.dataCy(link).click();
});

When(
  "I choose {string} in the {string} form select",
  (value: string, select: string) => {
    cy.dataCy(select).find(`option:contains("${value}")`).should("exist");
    cy.dataCy(select).select(value);
    cy.dataCy(select).find("option:selected").should("contain.text", value);
  }
);

// Elements below the fold of a scroll container count as hidden for
// Cypress: scroll them into view first. Also used for the alerts of
// server_mod, which updates the DNS system records and can take a while.
Then(
  "the {string} element should contain {string}",
  (element: string, text: string) => {
    cy.get(`[data-cy='${element}']`, { timeout: 30000 }).should(
      "contain.text",
      text
    );
  }
);

Then(
  "I should see {string} in the {string} column of {string}",
  (value: string, column: string, row: string) => {
    cy.dataCy(`table-row-${row}-${column}`).should("contain.text", value);
  }
);

// server_conncheck runs ipa-replica-conncheck on the server (10-60 s)
Then(
  "I should see the connection check output containing {string}",
  (text: string) => {
    cy.get("[data-cy='conncheck-modal-output']", { timeout: 120000 }).should(
      "contain.text",
      text
    );
  }
);

// ---- Seeding / cleanup (ipa CLI in the test server container) -------------

Given("IPA location {string} exists", (name: string) => {
  cy.ipa({
    command: "location-add",
    name,
    options: { failOnNonZeroExit: false },
  });
});

Given("I delete IPA location {string}", (name: string) => {
  cy.ipa({
    command: "location-del",
    name,
    options: { failOnNonZeroExit: false },
  });
});

Given(
  "server {string} is in IPA location {string}",
  (server: string, location: string) => {
    cy.ipa({
      command: "server-mod",
      name: server,
      specificOptions: `--location="${location}"`,
      options: { failOnNonZeroExit: false },
    });
  }
);

Given("server {string} is in no IPA location", (server: string) => {
  cy.ipa({
    command: "server-mod",
    name: server,
    specificOptions: `--location="" --service-weight=""`,
    options: { failOnNonZeroExit: false },
  });
});
