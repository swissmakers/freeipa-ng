import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { IPA_PREFIX, IPA_PREFIX_INTERACTIVE } from "cypress/support/utils";

/*
 * Steps of the cas-profiles features (certificate authorities and
 * certificate profiles). Seeding/cleanup use the ipa CLI in the test
 * server container (cy.ipa / IPA_PREFIX).
 */

// This file is bundled with the features of this folder only. CA and
// profile commands go through the CA backend (certificates, chains, key
// generation for new CAs, profile import/update), which takes seconds on
// a busy test server: allow more than the default 4 s for these specs.
Cypress.config("defaultCommandTimeout", 20000);

// ---------------------------------------------------------------------------
// Generic helpers

/** Set the value of a React controlled text area (fast, no typing). */
const setTextAreaValue = (
  dataCy: string,
  change: (value: string) => string
) => {
  cy.get<HTMLTextAreaElement>(`[data-cy='${dataCy}']`).then(($el) => {
    const el = $el[0];
    const setter = Object.getOwnPropertyDescriptor(
      HTMLTextAreaElement.prototype,
      "value"
    )?.set;
    setter?.call(el, change(el.value));
    el.dispatchEvent(new Event("input", { bubbles: true }));
  });
};

/** Raw configuration of a profile, read with the CLI in the server. */
const profileConfig = (profileId: string) =>
  cy
    .exec(`${IPA_PREFIX} certprofile-show "${profileId}" --out /dev/stdout`)
    .then((result) =>
      result.stdout
        .split("\n")
        .filter((line) => /^[A-Za-z0-9_.]+=/.test(line))
        .join("\n")
        .concat("\n")
    );

Then(
  "the {string} element should contain {string}",
  (element: string, text: string) => {
    cy.dataCy(element).should("contain.text", text);
  }
);

Then(
  "the downloaded file {string} should contain {string}",
  (fileName: string, text: string) => {
    cy.readFile(`${Cypress.config("downloadsFolder")}/${fileName}`, {
      timeout: 15000,
    }).should("contain", text);
  }
);

Then(
  "the downloaded file {string} should contain {int} certificates",
  (fileName: string, count: number) => {
    cy.readFile(`${Cypress.config("downloadsFolder")}/${fileName}`, {
      timeout: 15000,
    }).then((content: string) => {
      expect(content.match(/-----BEGIN CERTIFICATE-----/g)).to.have.length(
        count
      );
    });
  }
);

// ---------------------------------------------------------------------------
// Certificate authorities

Then(
  "I should see the settings of certificate authority {string}",
  (name: string) => {
    cy.dataCy("certificate-authorities-tab-settings-textbox-cn").should(
      "have.value",
      name
    );
  }
);

Given(
  "certificate authority {string} exists with subject {string}",
  (name: string, subject: string) => {
    cy.ipa({
      command: "ca-add",
      name,
      specificOptions: `--subject "${subject}" --desc "E2E test CA"`,
      options: { timeout: 120000 },
    });
  }
);

Given("I delete certificate authority {string}", (name: string) => {
  // the server deletes disabled CAs only; both may fail if it is gone
  cy.ipa({
    command: "ca-disable",
    name,
    options: { failOnNonZeroExit: false },
  });
  cy.ipa({ command: "ca-del", name, options: { failOnNonZeroExit: false } });
});

Then(
  "I should see that certificate authority {string} cannot be selected",
  (name: string) => {
    cy.get(`tr[id='${name}'] input[type=checkbox]`).should("be.disabled");
  }
);

Then(
  "the certificate authority {string} should have the description {string}",
  (name: string, description: string) => {
    cy.exec(`${IPA_PREFIX} ca-show "${name}"`)
      .its("stdout")
      .should("contain", `Description: ${description}`);
  }
);

Then("the certificate authority {string} should exist", (name: string) => {
  cy.exec(`${IPA_PREFIX} ca-show "${name}"`, { failOnNonZeroExit: false })
    .its("exitCode")
    .should("eq", 0);
});

Then("the certificate authority {string} should not exist", (name: string) => {
  cy.exec(`${IPA_PREFIX} ca-show "${name}"`, { failOnNonZeroExit: false })
    .its("exitCode")
    .should("not.eq", 0);
});

// ---------------------------------------------------------------------------
// Certificate profiles

Then(
  "I should see the settings of certificate profile {string}",
  (profileId: string) => {
    cy.dataCy("certificate-profiles-tab-settings-textbox-cn").should(
      "have.value",
      profileId
    );
  }
);

Given(
  "certificate profile {string} exists as a copy of {string}",
  (profileId: string, source: string) => {
    profileConfig(source).then((config) => {
      const content = config.replace(
        /^profileId=.*$/m,
        `profileId=${profileId}`
      );
      // the CLI in the server container reads the file from stdin
      cy.exec(
        `printf '%s' "$PROFILE_CONFIG" | ${IPA_PREFIX_INTERACTIVE} ` +
          `certprofile-import "${profileId}" --file /dev/stdin ` +
          `--desc "E2E test profile" --store=true`,
        { env: { PROFILE_CONFIG: content } }
      );
    });
  }
);

Given("I delete certificate profile {string}", (profileId: string) => {
  cy.ipa({
    command: "certprofile-del",
    name: profileId,
    options: { failOnNonZeroExit: false },
  });
});

Then(
  "I should see {string} profile with store issued certificates {string}",
  (profileId: string, value: string) => {
    cy.dataCy(`table-row-${profileId}-ipacertprofilestoreissued`).should(
      "have.text",
      value
    );
  }
);

When(
  "I upload the {string} configuration as {string} into the import dialog",
  (source: string, profileId: string) => {
    profileConfig(source).then((config) => {
      const content = config.replace(
        /^profileId=.*$/m,
        `profileId=${profileId}`
      );
      cy.dataCy("modal-file-upload-profile-config")
        .find("input[type=file]")
        .selectFile(
          {
            contents: Cypress.Buffer.from(content),
            fileName: `${profileId}.cfg`,
            mimeType: "text/plain",
          },
          { force: true }
        );
    });
  }
);

Then(
  "I should see the import dialog configuration containing {string}",
  (text: string) => {
    cy.dataCy("modal-textbox-profile-config")
      .invoke("val")
      .should("contain", text);
  }
);

Then(
  "I should see the profile configuration containing {string}",
  (text: string) => {
    cy.get(
      "[data-cy='certificate-profiles-tab-configuration-textbox-profile-config']",
      { timeout: 20000 }
    )
      .invoke("val")
      .should("contain", text);
  }
);

When(
  "I replace {string} with {string} in the profile configuration",
  (from: string, to: string) => {
    const editor =
      "certificate-profiles-tab-configuration-textbox-profile-config";
    cy.dataCy(editor).invoke("val").should("contain", from);
    setTextAreaValue(editor, (value) => value.replace(from, to));
    cy.dataCy(editor).invoke("val").should("contain", to);
  }
);

Then(
  "the certificate profile {string} should have the description {string}",
  (profileId: string, description: string) => {
    cy.exec(`${IPA_PREFIX} certprofile-show "${profileId}"`)
      .its("stdout")
      .should("contain", `Profile description: ${description}`);
  }
);
