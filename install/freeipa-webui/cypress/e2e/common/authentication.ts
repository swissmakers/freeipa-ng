import { When, Given, Then } from "@badeball/cypress-cucumber-preprocessor";
import { navigateTo } from "./navigation";

// The shared test server can be slow (lazily loaded pages, concurrent runs):
// logging in and waiting for the application get more time than other steps.
const LOGIN_TIMEOUT = { timeout: 20000 };

const login = (username: string, password: string) => {
  navigateTo("login");

  cy.get("#pf-login-username-id", LOGIN_TIMEOUT).type(username);
  cy.get("#pf-login-username-id").should("have.value", username);

  cy.get("#pf-login-password-id").type(password);
  cy.get("#pf-login-password-id").should("have.value", password);

  cy.get("button[type='submit']").click();
};

// The toggle also shows the initials: compare only the name
const assertUserMenuName = (name: string) => {
  cy.get(
    "[data-cy='toolbar-username'] .pf-v6-c-menu-toggle__text",
    LOGIN_TIMEOUT
  ).should("have.text", name);
};

export const loginAsAdmin = () => {
  login(Cypress.env("ADMIN_LOGIN"), Cypress.env("ADMIN_PASSWORD"));
  assertUserMenuName("Administrator");
};

export const logout = () => {
  logoutStep();
  cy.location("pathname").should("match", new RegExp(`.*login$`));
};

const logoutStep = () => {
  cy.get("[data-cy='toolbar-username']", LOGIN_TIMEOUT).click();
  cy.dataCy("toolbar-username").should("have.attr", "aria-expanded", "true");
  cy.dataCy("toolbar-button-logout").click();
};

Given("I am logged in as admin", () => {
  loginAsAdmin();
});

When(
  "I log in as {string} with password {string}",
  (username: string, password: string) => login(username, password)
);

Then("I should be logged in as {string}", (username: string) => {
  assertUserMenuName(username);
});

When("I log out", () => {
  logoutStep();
});

Then("I should be logged out", () => {
  cy.location("pathname").should("match", new RegExp(`.*login$`));
});
