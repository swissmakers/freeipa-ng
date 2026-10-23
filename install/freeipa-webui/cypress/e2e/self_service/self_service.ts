import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { IPA_PREFIX, KINIT_PREFIX_INTERACTIVE } from "cypress/support/utils";

// Steps of the self-service profile (self-service area). Users, OTP tokens
// and vaults are seeded and checked with the `ipa` CLI in the test server
// container (as admin); the first password of a user created by an admin is
// expired, so it is changed with kinit.

// The test server is shared and pages are loaded lazily: allow for slow
// answers (logging in reloads the application)
const SERVER_TIMEOUT = { timeout: 30000 };

Given(
  "the self-service test users {string} and {string} do not exist",
  (first: string, second: string) => {
    for (const uid of [first, second]) {
      // deleting a user also deletes the OTP tokens it owns
      cy.exec(`${IPA_PREFIX} user-del ${uid}`, { failOnNonZeroExit: false });
    }
  }
);

Given(
  "the password of {string} is changed from {string} to {string}",
  (uid: string, oldPassword: string, newPassword: string) => {
    cy.exec(
      `printf '${oldPassword}\\n${newPassword}\\n${newPassword}\\n' | ${KINIT_PREFIX_INTERACTIVE} -c FILE:/tmp/${uid}_cc ${uid}`
    );
    // only the password change matters: drop the user's ticket again
    cy.exec(
      `podman exec ${Cypress.env("IPA_CONTAINER") || "webui"} kdestroy -c FILE:/tmp/${uid}_cc`,
      { failOnNonZeroExit: false }
    );
  }
);

Given(
  "the password policy of group {string} for {string} has a minimum lifetime of 0 hours and a maximum lifetime of 2 days",
  (group: string, uid: string) => {
    cy.exec(`${IPA_PREFIX} pwpolicy-del ${group}`, {
      failOnNonZeroExit: false,
    });
    cy.exec(`${IPA_PREFIX} group-del ${group}`, { failOnNonZeroExit: false });
    cy.exec(`${IPA_PREFIX} group-add ${group}`);
    cy.exec(`${IPA_PREFIX} group-add-member ${group} --users=${uid}`);
    cy.exec(
      `${IPA_PREFIX} pwpolicy-add ${group} --minlife=0 --maxlife=2 --priority=990`
    );
  }
);

// A token as the self-service adder creates it: owned and managed by the user
Given(
  "OTP token {string} of {string} exists",
  (tokenId: string, uid: string) => {
    cy.exec(`${IPA_PREFIX} otptoken-del ${tokenId}`, {
      failOnNonZeroExit: false,
    });
    cy.exec(
      `${IPA_PREFIX} otptoken-add ${tokenId} --type=totp --owner=${uid} --desc="seeded token"`
    );
    cy.exec(`${IPA_PREFIX} otptoken-add-managedby ${tokenId} --users=${uid}`);
  }
);

Given("I delete the password policy group {string}", (group: string) => {
  cy.exec(`${IPA_PREFIX} pwpolicy-del ${group}`, { failOnNonZeroExit: false });
  cy.exec(`${IPA_PREFIX} group-del ${group}`, { failOnNonZeroExit: false });
});

Given(
  "standard vault {string} of {string} exists and is owned by the user",
  (name: string, uid: string) => {
    cy.exec(`${IPA_PREFIX} vault-del ${name} --user=${uid}`, {
      failOnNonZeroExit: false,
    });
    cy.exec(`${IPA_PREFIX} vault-add ${name} --user=${uid} --type=standard`);
    cy.exec(
      `${IPA_PREFIX} vault-add-owner ${name} --user=${uid} --users=${uid}`
    );
  }
);

Given(
  "I delete the vault {string} and the vault container of {string}",
  (name: string, uid: string) => {
    cy.exec(`${IPA_PREFIX} vault-del ${name} --user=${uid}`, {
      failOnNonZeroExit: false,
    });
    // (the container is not deleted with the user)
    cy.exec(`${IPA_PREFIX} vaultcontainer-del --user=${uid}`, {
      failOnNonZeroExit: false,
    });
  }
);

// Redirects (landing page, route guard) happen after the application has
// loaded the identity: wait longer than "I should be on ... page"
Then("I should be sent to the {string} page", (handle: string) => {
  cy.location("pathname", SERVER_TIMEOUT).should(
    "match",
    new RegExp(`.*${handle}$`)
  );
});

Then("the menu should have the {string} entry", (id: string) => {
  // (the sidebar may be collapsed at the test viewport: check the DOM)
  cy.get(`[data-cy='nav-link-${id}']`, SERVER_TIMEOUT).should("exist");
});

Then("the menu should not have the {string} entry", (id: string) => {
  cy.get(`[data-cy='nav-link-${id}']`).should("not.exist");
});

Then("I should see the {string} row", (id: string) => {
  cy.get(`tr[id='${id}']`, SERVER_TIMEOUT).should("exist");
});

Then("the {string} radio button should be disabled", (radioButton: string) => {
  cy.dataCy(radioButton).should("be.disabled");
});

When("I open the self-service user action {string}", (action: string) => {
  cy.get("[data-cy='user-tab-settings-kebab']", SERVER_TIMEOUT).click();
  cy.dataCy(`user-tab-settings-kebab-${action}`).click();
});

Then(
  "the IPA user {string} should have {string} {string}",
  (uid: string, label: string, value: string) => {
    cy.exec(`${IPA_PREFIX} user-show ${uid} --all`)
      .its("stdout")
      .should("match", new RegExp(`${label}: ${value}`));
  }
);

Then(
  "the IPA user {string} should own an OTP token with description {string}",
  (uid: string, description: string) => {
    cy.exec(`${IPA_PREFIX} otptoken-find --owner=${uid}`)
      .its("stdout")
      .should("contain", `Description: ${description}`);
  }
);

Then(
  "the OTP token {string} should have the description {string}",
  (tokenId: string, description: string) => {
    // the save request may still be running
    cy.get("[data-cy='otp-tokens-tab-settings-button-save']").should(
      "be.disabled"
    );
    cy.exec(`${IPA_PREFIX} otptoken-show ${tokenId}`)
      .its("stdout")
      .should("contain", `Description: ${description}`);
  }
);

Then(
  "the vault {string} of {string} should have the description {string}",
  (name: string, uid: string, description: string) => {
    cy.exec(`${IPA_PREFIX} vault-show ${name} --user=${uid}`)
      .its("stdout")
      .should("contain", `Description: ${description}`);
  }
);
