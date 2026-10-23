import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import {
  VAULT_TEST_PRIVATE_KEY,
  VAULT_TEST_PUBLIC_KEY,
} from "./vault_test_keys";

// Vault commands go through the KRA and the browser derives symmetric keys
// with 100000 PBKDF2 rounds; on the shared test server (concurrent runs)
// the default 4 s are too short. Applies to the vault specs only (this step
// file is loaded for cypress/e2e/vaults/*.feature).
Cypress.config("defaultCommandTimeout", 15000);

/** Container option of the ipa CLI ("shared", "user admin", "service X"). */
const containerOption = (container: string) => {
  if (container === "shared") return "--shared";
  const [kind, ...rest] = container.split(" ");
  const owner = rest.join(" ");
  if (kind === "user") return `--user "${owner}"`;
  if (kind === "service") return `--service "${owner}"`;
  throw new Error(`unknown vault container "${container}"`);
};

const b64 = (text: string) =>
  Cypress.Buffer.from(text, "utf8").toString("base64");

/** `Data: <base64>` line of `ipa vault-retrieve` (stdout is trimmed). */
const dataLine = (text: string) =>
  new RegExp(
    `Data:${text ? " " + b64(text).replace(/[+/=]/g, "\\$&") : ""}\\s*$`,
    "m"
  );

// Seeding and cleanup through the ipa CLI in the test server container

Given(
  "standard vault {string} exists in container {string}",
  (name: string, container: string) => {
    cy.ipa({
      command: "vault-add",
      name,
      specificOptions: `${containerOption(container)} --type standard`,
    });
  }
);

Given(
  "I delete vault {string} in container {string}",
  (name: string, container: string) => {
    cy.ipa({
      command: "vault-del",
      name,
      specificOptions: containerOption(container),
      options: { failOnNonZeroExit: false },
    });
  }
);

Given(
  "the IPA CLI archives {string} in vault {string} in container {string}",
  (text: string, name: string, container: string) => {
    cy.ipa({
      command: "vault-archive",
      name,
      specificOptions: `${containerOption(container)} --data ${b64(text)}`,
    });
  }
);

Given(
  "the IPA CLI archives {string} in vault {string} in container {string} with password {string}",
  (text: string, name: string, container: string, password: string) => {
    cy.ipa({
      command: "vault-archive",
      name,
      specificOptions: `${containerOption(container)} --data ${b64(text)} --password "${password}"`,
    });
  }
);

// Cross-checks of browser-side encryption with the reference client

Then(
  "the IPA CLI retrieves {string} from vault {string} in container {string}",
  (text: string, name: string, container: string) => {
    cy.ipa({
      command: "vault-retrieve",
      name,
      specificOptions: containerOption(container),
    })
      .its("stdout")
      .should("match", dataLine(text));
  }
);

Then(
  "the IPA CLI retrieves {string} from vault {string} in container {string} with password {string}",
  (text: string, name: string, container: string, password: string) => {
    cy.ipa({
      command: "vault-retrieve",
      name,
      specificOptions: `${containerOption(container)} --password "${password}"`,
    })
      .its("stdout")
      .should("match", dataLine(text));
  }
);

Then(
  "the IPA CLI retrieves {string} from vault {string} in container {string} with the test private key",
  (text: string, name: string, container: string) => {
    cy.ipa({
      command: "vault-retrieve",
      name,
      // Bytes option: base64 of the PEM file
      specificOptions: `${containerOption(container)} --private-key ${b64(VAULT_TEST_PRIVATE_KEY)}`,
    })
      .its("stdout")
      .should("match", dataLine(text));
  }
);

Then(
  "the IPA CLI shows vault {string} in container {string} with type {string}",
  (name: string, container: string, type: string) => {
    cy.ipa({
      command: "vault-show",
      name,
      specificOptions: containerOption(container),
    })
      .its("stdout")
      .should("contain", `Type: ${type}`);
  }
);

Then(
  "the IPA CLI shows vault {string} in container {string} with {string} {string}",
  (name: string, container: string, label: string, value: string) => {
    cy.ipa({
      command: "vault-show",
      name,
      specificOptions: containerOption(container),
    })
      .its("stdout")
      .should("match", new RegExp(`${label}: .*${value}`));
  }
);

// Browser-side keys (loaded through the file chooser of the key fields)

When("I load the test public key into {string}", (dataCy: string) => {
  cy.dataCy(dataCy + "-file-input").selectFile(
    {
      contents: Cypress.Buffer.from(VAULT_TEST_PUBLIC_KEY),
      fileName: "vault.pub",
    },
    { force: true }
  );
  cy.dataCy(dataCy).should("contain.value", "BEGIN PUBLIC KEY");
});

When("I load the test private key into {string}", (dataCy: string) => {
  cy.dataCy(dataCy + "-file-input").selectFile(
    {
      contents: Cypress.Buffer.from(VAULT_TEST_PRIVATE_KEY),
      fileName: "vault.key",
    },
    { force: true }
  );
  cy.dataCy(dataCy).should("contain.value", "BEGIN PRIVATE KEY");
});

Then("I should see {string} as retrieved secret", (text: string) => {
  // PBKDF2 (100000 rounds) and the KRA round trip take a moment
  cy.get("[data-cy='vault-secret-textarea-retrieved']", {
    timeout: 20000,
  }).should("have.value", text);
});

Then(
  "I should see the {string} element containing {string}",
  (dataCy: string, text: string) => {
    cy.dataCy(dataCy).should("contain.text", text);
  }
);

Then(
  "I should see the {string} textarea starting with {string}",
  (dataCy: string, text: string) => {
    cy.dataCy(dataCy)
      .invoke("val")
      .should("match", new RegExp("^" + text));
  }
);

When("I click on the {string} menu item", (dataCy: string) => {
  cy.dataCy(dataCy).find("button").click();
});

Then("I should see {string} text", (text: string) => {
  cy.contains(text).should("be.visible");
});
