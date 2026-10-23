import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { addItemToRightList } from "../common/ui/dual_list";

// Seeding and cleanup run the ipa CLI in the test server container.

Given("automount location {string} exists", (location: string) => {
  cy.ipa({ command: "automountlocation-add", name: location });
});

Given("I delete automount location {string}", (location: string) => {
  cy.ipa({
    command: "automountlocation-del",
    name: location,
    options: { failOnNonZeroExit: false },
  });
});

Given(
  "automount map {string} exists in location {string}",
  (map: string, location: string) => {
    cy.ipa({
      command: "automountmap-add",
      name: location,
      specificOptions: `"${map}"`,
    });
  }
);

Given(
  "automount key {string} with mount information {string} exists in map {string} of location {string}",
  (key: string, info: string, map: string, location: string) => {
    cy.ipa({
      command: "automountkey-add",
      name: location,
      specificOptions: `"${map}" --key="${key}" --info="${info}"`,
    });
  }
);

Given(
  "SELinux user map {string} exists with SELinux user {string}",
  (name: string, selinuxUser: string) => {
    cy.ipa({
      command: "selinuxusermap-add",
      name,
      specificOptions: `--selinuxuser="${selinuxUser}"`,
    });
  }
);

Given(
  "user {string} is a member of SELinux user map {string}",
  (user: string, name: string) => {
    cy.ipa({
      command: "selinuxusermap-add-user",
      name,
      specificOptions: `--users="${user}"`,
    });
  }
);

Given("I delete SELinux user map {string}", (name: string) => {
  cy.ipa({
    command: "selinuxusermap-del",
    name,
    options: { failOnNonZeroExit: false },
  });
});

// UI

When("I click on the {string} link", (name: string) => {
  cy.get("a")
    .contains(new RegExp(`^${Cypress._.escapeRegExp(name)}$`))
    .click();
});

When("I choose {string} in the dual list", (item: string) => {
  addItemToRightList(item);
});

Then(
  "I should see {string} in the automount file {string}",
  (line: string, path: string) => {
    cy.dataCy(`automount-export-file-${path}`)
      .invoke("text")
      .should("contain", line);
  }
);

Then("I should see the SELinux user map status {string}", (status: string) => {
  cy.dataCy("selinux-user-map-status").should("have.text", status);
});

When("I select {string} in the HBAC rule selector", (rule: string) => {
  cy.dataCy("selinux-user-map-tab-settings-select-seealso").click();
  cy.dataCy(`selinux-user-map-tab-settings-select-seealso-option-${rule}`)
    .should("be.visible")
    .click();
  cy.dataCy("selinux-user-map-tab-settings-select-seealso").should(
    "contain.text",
    rule
  );
});

Then("I should see the {string} warning", (name: string) => {
  cy.dataCy(name).should("be.visible");
});

When("I check {string} in the members table", (name: string) => {
  cy.get(`tr[id='${name}'] input[type=checkbox]`).check();
  cy.get(`tr[id='${name}'] input[type=checkbox]`).should("be.checked");
});
