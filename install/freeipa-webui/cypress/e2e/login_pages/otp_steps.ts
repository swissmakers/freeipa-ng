import { Given, When } from "@badeball/cypress-cucumber-preprocessor";
import { TOTP } from "otpauth";
import { IPA_PREFIX, IPA_PREFIX_INTERACTIVE } from "../../support/utils";

// OTP steps of the login pages (cypress/e2e/login_pages/otp_login.feature).
// The secrets of the tokens created by the seed step, by token ID (module
// state lives as long as the spec).
const secrets: Record<string, string> = {};

const SERVER_TIMEOUT = { timeout: 20000 };

/** TOTP code of the token `seconds` after `now` (30 s periods, 6 digits). */
const codeOf = (token: string, seconds: number, now = Date.now()) => {
  const secret = secrets[token];
  if (!secret) throw new Error(`no secret for OTP token ${token}`);
  return new TOTP({
    secret,
    period: 30,
    digits: 6,
    algorithm: "SHA1",
  }).generate({ timestamp: now + seconds * 1000 });
};

Given(
  "OTP user {string} {string} {string} with password {string} and TOTP token {string} exists",
  (
    login: string,
    first: string,
    last: string,
    password: string,
    token: string
  ) => {
    cy.exec(
      `echo "${password}" | ${IPA_PREFIX_INTERACTIVE} user-add "${login}" --first="${first}" --last="${last}" --user-auth-type=otp --password`
    );
    cy.exec(
      `${IPA_PREFIX} otptoken-add "${token}" --type=totp --owner="${login}" --interval=30 --no-qrcode`
    ).then((result) => {
      const match = /secret=([A-Z2-7]+)/.exec(result.stdout);
      expect(match, "secret in the otptoken-add output").to.not.equal(null);
      secrets[token] = (match as RegExpExecArray)[1];
    });
  }
);

Given("the password of user {string} does not expire", (login: string) => {
  cy.exec(
    `${IPA_PREFIX} user-mod "${login}" --password-expiration=20991231235959Z`
  );
});

When(
  "I log in as {string} with password {string} and the {string} code of {int} seconds from now",
  (login: string, password: string, token: string, seconds: number) => {
    cy.visit(Cypress.env("BASE_URL") + "/login");
    cy.get("#pf-login-username-id", SERVER_TIMEOUT).type(login);
    cy.get("#pf-login-username-id").should("have.value", login);
    // Computed right before typing: the code belongs to the current period
    cy.then(() => {
      const value = password + codeOf(token, seconds);
      cy.get("#pf-login-password-id").type(value, { log: false });
      cy.get("#pf-login-password-id").should("have.value", value);
    });
    cy.dataCy("login-button-login").click();
  }
);

When(
  "I type the {string} codes of {int} and {int} seconds from now in the {string} and {string} textboxes",
  (
    token: string,
    firstSeconds: number,
    secondSeconds: number,
    firstTextbox: string,
    secondTextbox: string
  ) => {
    // Both codes from the same instant: two consecutive periods
    cy.then(() => {
      const now = Date.now();
      const first = codeOf(token, firstSeconds, now);
      const second = codeOf(token, secondSeconds, now);
      cy.dataCy(firstTextbox).type(first);
      cy.dataCy(firstTextbox).should("have.value", first);
      cy.dataCy(secondTextbox).type(second);
      cy.dataCy(secondTextbox).should("have.value", second);
    });
  }
);

When(
  "I type in the {string} textbox the {string} code of {int} seconds from now",
  (textbox: string, token: string, seconds: number) => {
    cy.then(() => {
      const code = codeOf(token, seconds);
      cy.dataCy(textbox).type(code);
      cy.dataCy(textbox).should("have.value", code);
    });
  }
);

Given(
  "I delete the TOTP token {string} and user {string}",
  (token: string, login: string) => {
    cy.exec(`${IPA_PREFIX} otptoken-del "${token}"`, {
      failOnNonZeroExit: false,
    });
    cy.exec(`${IPA_PREFIX} user-del "${login}"`, { failOnNonZeroExit: false });
  }
);
