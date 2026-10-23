import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { searchForEntry } from "../common/data_tables";

// The test server is shared: allow for slow answers
const SERVER_TIMEOUT = { timeout: 20000 };
const byCy = (dataCy: string) =>
  cy.get(`[data-cy='${dataCy}']`, SERVER_TIMEOUT);

// Steps of the HBAC test wizard (legacy hbactest.js). Seeding and cleanup
// run `ipa` inside the test server container (cy.ipa); cleanup never
// fails, so that a feature can be re-run after an aborted run.

Given(
  "HBAC rule {string} allows user {string} to access {string} via {string}",
  (rule: string, user: string, host: string, service: string) => {
    cy.ipa({ command: "hbacrule-add", name: rule });
    cy.ipa({
      command: "hbacrule-add-user",
      name: rule,
      specificOptions: `--users="${user}"`,
    });
    cy.ipa({
      command: "hbacrule-add-host",
      name: rule,
      specificOptions: `--hosts="${host}"`,
    });
    cy.ipa({
      command: "hbacrule-add-service",
      name: rule,
      specificOptions: `--hbacsvcs="${service}"`,
    });
  }
);

Given("disabled HBAC rule {string} applies to anyone", (rule: string) => {
  cy.ipa({
    command: "hbacrule-add",
    name: rule,
    specificOptions: "--usercat=all --hostcat=all --servicecat=all",
  });
  cy.ipa({ command: "hbacrule-disable", name: rule });
});

Given(
  "I remove the HBAC test object {string} {string}",
  (kind: string, name: string) => {
    cy.ipa({
      command: `${kind}-del`,
      name,
      options: { failOnNonZeroExit: false },
    });
  }
);

When(
  "I choose {string} in the HBAC test {string} step",
  (pkey: string, step: string) => {
    searchForEntry(pkey);
    byCy(`hbac-test-${step}-radio-${pkey}`).check();
    byCy(`hbac-test-${step}-selected`).should("have.text", `Selected: ${pkey}`);
  }
);

When(
  "I specify the external {string} {string} in the HBAC test",
  (step: string, value: string) => {
    cy.dataCy(`hbac-test-${step}-textbox-external`).clear();
    cy.dataCy(`hbac-test-${step}-textbox-external`).type(value);
    cy.dataCy(`hbac-test-${step}-radio-external`).should("be.checked");
  }
);

When("I check the HBAC test rule {string}", (rule: string) => {
  searchForEntry(rule);
  byCy(`hbac-test-rules-checkbox-${rule}`).check();
  byCy(`hbac-test-rules-checkbox-${rule}`).should("be.checked");
});

When("I go to the next HBAC test step", () => {
  cy.dataCy("hbac-test-button-next").click();
});

When("I open the HBAC test step {string}", (step: string) => {
  cy.dataCy(`hbac-test-nav-${step}`).find("button").click();
});

When("I run the HBAC test", () => {
  cy.dataCy("hbac-test-button-run").click();
  byCy("hbac-test-button-run").should("not.be.disabled");
});

When("I expand the details of HBAC test result {string}", (rule: string) => {
  cy.dataCy(`hbac-test-results-toggle-${rule}`).click();
});

Then(
  "the HBAC test {string} step should have {string} selected",
  (step: string, value: string) => {
    byCy(`hbac-test-${step}-selected`).should("have.text", value);
  }
);

Then(
  "the HBAC test request should show {string} for {string}",
  (value: string, step: string) => {
    cy.dataCy(`hbac-test-request-${step}`).should("contain.text", value);
  }
);

Then("the HBAC test should report access {string}", (access: string) => {
  byCy("hbac-test-result")
    .should("be.visible")
    .and("have.attr", "data-access", access);
});

Then(
  "I should see the HBAC test result {string} as {string}",
  (rule: string, matched: string) => {
    byCy(`hbac-test-results-row-${rule}`)
      .find("[data-cy='hbac-test-results-matched']")
      .should("have.text", matched);
  }
);

Then(
  "I should see the HBAC test result {string} with status {string}",
  (rule: string, status: string) => {
    byCy(`hbac-test-results-row-${rule}`).should("contain.text", status);
  }
);

Then("I should not see the HBAC test result {string}", (rule: string) => {
  cy.dataCy(`hbac-test-results-row-${rule}`).should("not.exist");
});

Then(
  "the details of HBAC test result {string} should show {string}",
  (rule: string, text: string) => {
    byCy(`hbac-test-details-${rule}`).should("contain.text", text);
  }
);

Then("the HBAC test should show the error {string}", (message: string) => {
  byCy("hbac-test-run-error").should("contain.text", message);
});

Then("the HBAC test validation should list {string}", (step: string) => {
  cy.dataCy(`hbac-test-validation-link-${step}`).should("be.visible");
});

When("I show {int} HBAC test results per page", (perPage: number) => {
  cy.get("#hbac-test-results-pagination-top-toggle").click();
  cy.get(`[data-action='per-page-${perPage}']`).click();
  cy.get("#hbac-test-results-pagination-top-toggle").should(
    "contain.text",
    "of"
  );
});

Then(
  "the HBAC test {string} step should not have {string} selected",
  (step: string, value: string) => {
    byCy(`hbac-test-${step}-selected`)
      .should("contain.text", "Selected:")
      .and("not.have.text", value);
  }
);
