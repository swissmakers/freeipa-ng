import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";

import { loginAsAdmin, logout } from "../common/authentication";
import {
  extractOTPSecret,
  generateOTP,
  getMsUntilNextPeriod,
  setOTPSecret,
} from "./otp";

// Server round trips (token creation, page loads) on a loaded test server
const SERVER_TIMEOUT = { timeout: 30000 };

// Used for the When and Then step of otp, as we need ensure the same token is used for both of these steps
let otpToken: string;

Given("User {string} has OTP enabled", (login: string) => {
  loginAsAdmin();

  cy.visit(Cypress.env("BASE_URL") + "/active-users/" + login);

  // the user page is loaded lazily: the first visit after a deploy is slow
  cy.get("[data-cy='user-tab-settings-checkbox-ipauserauthtype-otp']", {
    timeout: 20000,
  }).should("exist");
  cy.dataCy("user-tab-settings-checkbox-ipauserauthtype-otp").check();
  cy.dataCy("user-tab-settings-checkbox-ipauserauthtype-otp").should(
    "be.checked"
  );

  cy.dataCy("user-tab-settings-kebab").click();
  cy.dataCy("user-tab-settings-kebab-add-otp-token").click();
  cy.dataCy("add-otp-token-modal").should("exist");

  cy.dataCy("modal-textbox-clock-interval").clear();
  cy.dataCy("modal-textbox-clock-interval").type("30");
  cy.dataCy("modal-textbox-clock-interval").should("have.value", "30");

  cy.dataCy("modal-button-add").click();
  // otptoken-add: the modal closes once the server has created the token
  cy.get("[data-cy='add-otp-token-modal']", SERVER_TIMEOUT).should("not.exist");

  cy.get("[data-cy='configure-your-token-modal']", SERVER_TIMEOUT).should(
    "exist"
  );
  cy.dataCy("qr-code-link").should("exist");

  cy.dataCy("qr-code-link")
    .invoke("attr", "href")
    .then((qrCodeLink) => {
      const secret = extractOTPSecret(qrCodeLink ?? "");
      if (!secret) throw new Error(`no secret in the QR code link`);
      setOTPSecret(secret);
    });

  cy.dataCy("modal-button-ok").click();
  cy.dataCy("configure-your-token-modal").should("not.exist");

  cy.dataCy("user-tab-settings-button-save").click();
  cy.dataCy("user-tab-settings-button-save").should("be.disabled");

  logout();
});

// The wait for a usable TOTP period is computed when the command runs (not
// when the step is queued): the steps before it take a variable time.
const waitForUsableOTP = () => cy.then(() => cy.wait(getMsUntilNextPeriod()));

When("I type in the {string} textbox text otp token", (textbox: string) => {
  waitForUsableOTP().then(() => {
    otpToken = generateOTP();

    cy.dataCy(textbox).clear();
    cy.dataCy(textbox).should("have.value", "");
    cy.dataCy(textbox).type(otpToken);
  });
});

Then("I should see otp token in the {string} textbox", (textbox: string) => {
  cy.dataCy(textbox).should("have.value", otpToken);
});

When(
  "I log in as {string} with password {string} and generated OTP",
  (username: string, password: string) => {
    cy.visit(Cypress.env("BASE_URL") + "/login");

    cy.get("#pf-login-username-id").type(username);
    cy.get("#pf-login-username-id").should("have.value", username);

    waitForUsableOTP().then(() => {
      otpToken = generateOTP();

      cy.get("#pf-login-password-id").type(password + otpToken);
      cy.get("#pf-login-password-id").should("have.value", password + otpToken);

      cy.get("button[type='submit']").click();
    });
  }
);
