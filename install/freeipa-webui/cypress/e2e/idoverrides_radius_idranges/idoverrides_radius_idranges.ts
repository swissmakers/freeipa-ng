/**
 * Steps of the "idoverrides-radius-idranges" area: ID override details,
 * RADIUS server details, ID range details and the user group tab of user
 * ID override members. Shared steps come from cypress/e2e/common.
 */
import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { IPA_PREFIX_INTERACTIVE } from "cypress/support/utils";

// Self-signed test certificate (CN=iro-test-user,O=IPA.TEST), base64 DER.
// Only used as a value of usercertificate; no key exists for it.
const TEST_CERTIFICATE =
  "MIIDNzCCAh+gAwIBAgIUbY1F/qE9UXFsU/1pTYY3/08y6CQwDQYJKoZIhvcNAQELBQAwKzERMA8GA1UECgwISVBBLlRFU1QxFjAUBgNVBAMMDWlyby10ZXN0LXVzZXIwHhcNMjYxMDIzMDc0NTA2WhcNMzYxMDIwMDc0NTA2WjArMREwDwYDVQQKDAhJUEEuVEVTVDEWMBQGA1UEAwwNaXJvLXRlc3QtdXNlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANmnrSzDret6rSzYLk0ElOkiPEVHadTrsbiTRnkqizNmBkEVLFIpbRxBQNphO9ln+bToZnn9Y4ZE4wO+nY64Tr3YiWjILNFxKvRN/anJz4PSvVmz7zi+Zlr3B7Aifac2O0bKAuEOm48Fnf3MTRg/Nmv1vvfqtOSVMowDH9PT6+f8UgJz831wzxIlO0ovVaW2ZQDMktHKEkiQ4N/ravxfBaJDoZpy+ceDJcY7CAbuiJo9o8mEAoIta8rDVTaxLzum+VMFJTd4ltp60e9DFlh6MkCN4iuk91ly8dqamKu+8tv8EEGIgz+O+cXj8v74OeOYH7k1YAUHmTP0Kis9a+7GmSECAwEAAaNTMFEwHQYDVR0OBBYEFHk58MnQxPpTTbihbakIDzPhnFxQMB8GA1UdIwQYMBaAFHk58MnQxPpTTbihbakIDzPhnFxQMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADI0LBShA4Wf/GRFBuZvMnFx+HipGhqGAt445EScfXzVMKzMFw8x/jFrqZVEyKMg96W1U0Lf+5FNcsxF2N/kVxKSlkF0SjCLhsjZsGKVlAz0Lg/Jj0wa3TGuhlmYgsOuIBt/NoyZgqJb5NKihN++Zgn9NYVICCT9LhCyDxaX6vpG4oWeSVKPm6ngyc13gaavK7sy1nzuOVlLfXWmUorcL7o6+6ffWCbT0iSgxGwrCfAE6OWlsApVyzZXBOKUDJk2By7viKq1j3mHA/RjmeLOoJtaqOt13Zj1btidZ0dvLDGkKsqu50sxYSiJfUiCGxkfGNLnX/ondLcqWgGWv5x57BE=";

const TEST_SSH_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl iro@example";

// Seeding and cleanup (ipa CLI in the test server container)

Given(
  "user {string} has an ID override in view {string}",
  (user: string, view: string) => {
    cy.ipa({
      command: "idoverrideuser-add",
      name: view,
      specificOptions: `"${user}"`,
    });
  }
);

Given(
  "user {string} has an ID override in view {string} with a certificate",
  (user: string, view: string) => {
    cy.ipa({
      command: "idoverrideuser-add",
      name: view,
      specificOptions: `"${user}" --certificate="${TEST_CERTIFICATE}"`,
    });
  }
);

Given(
  "group {string} has an ID override in view {string}",
  (group: string, view: string) => {
    cy.ipa({
      command: "idoverridegroup-add",
      name: view,
      specificOptions: `"${group}"`,
    });
  }
);

Given("I remove view {string}", (view: string) => {
  cy.ipa({
    command: "idview-del",
    name: view,
    options: { failOnNonZeroExit: false },
  });
});

Given("I remove user {string}", (user: string) => {
  cy.ipa({
    command: "user-del",
    name: user,
    options: { failOnNonZeroExit: false },
  });
});

Given("I remove user group {string}", (group: string) => {
  cy.ipa({
    command: "group-del",
    name: group,
    options: { failOnNonZeroExit: false },
  });
});

Given(
  "RADIUS server {string} exists with server {string}",
  (name: string, host: string) => {
    // the secret is read from stdin
    cy.exec(
      `echo "Secret123" | ${IPA_PREFIX_INTERACTIVE} radiusproxy-add "${name}" --server="${host}" --secret`
    );
  }
);

Given("I remove RADIUS server {string}", (name: string) => {
  cy.ipa({
    command: "radiusproxy-del",
    name,
    options: { failOnNonZeroExit: false },
  });
});

Given(
  "local ID range {string} exists with base ID {string} and size {string}",
  (name: string, baseId: string, size: string) => {
    // RID bases far away from the realm's own range
    cy.ipa({
      command: "idrange-add",
      name,
      specificOptions: `--base-id=${baseId} --range-size=${size} --rid-base=700000000 --secondary-rid-base=710000000`,
    });
  }
);

Given("I remove ID range {string}", (name: string) => {
  cy.ipa({
    command: "idrange-del",
    name,
    options: { failOnNonZeroExit: false },
  });
});

// UI

When("I click on the {string} link in the table", (name: string) => {
  // list pages load the entries in two steps (find + batch of show)
  cy.get("table", { timeout: 20000 })
    .contains("a", name, { timeout: 20000 })
    .click();
});

Then(
  "I should see {string} element with text {string}",
  (element: string, text: string) => {
    cy.dataCy(element).should("contain.text", text);
  }
);

Then("I should see the {string} textbox is read-only", (textbox: string) => {
  cy.dataCy(textbox).should("have.attr", "readonly");
});

When("I type the test SSH public key into {string}", (textarea: string) => {
  cy.dataCy(textarea).clear();
  cy.dataCy(textarea).type(TEST_SSH_KEY, { delay: 0 });
});

When("I type the test certificate into {string}", (textarea: string) => {
  cy.dataCy(textarea).clear();
  cy.dataCy(textarea).type(TEST_CERTIFICATE, { delay: 0 });
});

Then(
  "user {string} in view {string} has the test SSH public key",
  (user: string, view: string) => {
    cy.ipa({
      command: "idoverrideuser-show",
      name: view,
      specificOptions: `"${user}"`,
    }).then((result) => {
      expect(result.stdout).to.contain("SSH public key: " + TEST_SSH_KEY);
    });
  }
);

Then(
  "user {string} in view {string} has {int} certificate(s)",
  (user: string, view: string, count: number) => {
    cy.ipa({
      command: "idoverrideuser-show",
      name: view,
      specificOptions: `"${user}"`,
    }).then((result) => {
      const matches = result.stdout.match(/MII[A-Za-z0-9+/=]+/g) ?? [];
      expect(matches).to.have.length(count);
    });
  }
);

Then(
  "RADIUS server {string} has secret {string}",
  (name: string, secret: string) => {
    cy.ipa({
      command: "radiusproxy-show",
      name,
      specificOptions: "--all",
    }).then((result) => {
      // the CLI shows the secret base64 encoded
      expect(result.stdout).to.contain("Secret: " + btoa(secret));
    });
  }
);
