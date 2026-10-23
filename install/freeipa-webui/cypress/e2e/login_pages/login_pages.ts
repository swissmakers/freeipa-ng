import { Then, When } from "@badeball/cypress-cucumber-preprocessor";

// Steps of the pages outside the application (login-pages area). The login,
// typing and alert steps are the common ones (cypress/e2e/common).

// The test server is shared: allow for slow answers
const SERVER_TIMEOUT = { timeout: 20000 };

Then(
  "the {string} alert should contain {string}",
  (alert: string, text: string) => {
    cy.get(`[data-cy='${alert}']`, SERVER_TIMEOUT).should("contain.text", text);
  }
);

When("I choose the {string} language on the login page", (lang: string) => {
  cy.dataCy("login-pages-select-language").select(lang);
  cy.dataCy("login-pages-select-language").should("have.value", lang);
});

Then("I should see the login page title {string}", (title: string) => {
  cy.contains("h1, h2", title, SERVER_TIMEOUT).should("be.visible");
});

When("I click on the {string} section toggle", (section: string) => {
  cy.dataCy(section).find("button").first().click();
});

// A file of the web UI that is not a route (public/*.html)
When("I open the static page {string}", (file: string) => {
  cy.visit(Cypress.env("BASE_URL") + "/" + file);
});

Then(
  "I should see the {string} link to {string}",
  (name: string, href: string) => {
    cy.contains("a", name).should("have.attr", "href", href);
  }
);
