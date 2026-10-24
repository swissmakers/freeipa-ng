/**
 * Step definitions of the misc-config area features (realm domains,
 * passkeys, managed permissions, DNS forward zone permissions, automember
 * default group, configuration fields, service delegation).
 *
 * Seeding and cleanup use the `ipa` CLI in the test server container
 * (cypress/support/utils.ts); cleanup steps ignore "not found" errors so a
 * failed run can be repeated.
 */
import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { IPA_PREFIX } from "cypress/support/utils";

// Valid passkey mapping (EC P-256 key generated for the tests)
const PASSKEY_ID = "ETK9zhIQE3urwRxDNmPQR6kSzSRbrv3Qs4tQAjVigNk=";
const PASSKEY_MAPPING =
  "passkey:" +
  PASSKEY_ID +
  ",MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnLwsif7E1x1oFSdVr/BEKBya81ybjGOUVzCyLcgCK5mqdrLAxHo+blvc3BzIN65bu2mDL109VYlI8Gx+iaOnZw==";

/** Run an ipa command (arguments already quoted). */
const ipa = (args: string, failOnNonZeroExit = true) =>
  cy.exec(`${IPA_PREFIX} ${args}`, { failOnNonZeroExit });

// ------------------------------------------------------------- seeding

Given("misc-config user {string} exists", (uid: string) => {
  ipa(`user-add "${uid}" --first=Misc --last=Config`);
});

Given("misc-config stage user {string} exists", (uid: string) => {
  ipa(`stageuser-add "${uid}" --first=Misc --last=Stage`);
});

Given("I delete misc-config stage user {string}", (uid: string) => {
  ipa(`stageuser-del "${uid}"`, false);
});

Given("I delete misc-config user {string}", (uid: string) => {
  ipa(`user-del "${uid}"`, false);
});

Given("realm domain {string} is not configured", (domain: string) => {
  ipa(`realmdomains-mod --del-domain="${domain}" --force`, false);
});

Given("passkey user verification is required", () => {
  ipa("passkeyconfig-mod --require-user-verification=True", false);
});

Given("misc-config DNS forward zone {string} exists", (zone: string) => {
  ipa(
    `dnsforwardzone-add "${zone}" --forwarder=10.89.150.20 --skip-overlap-check`
  );
});

Given("I delete misc-config DNS forward zone {string}", (zone: string) => {
  ipa(`dnsforwardzone-del "${zone}"`, false);
});

Given(
  "host group {string} is the default automember host group",
  (group: string) => {
    ipa(`hostgroup-add "${group}"`);
    ipa(
      `automember-default-group-set --default-group="${group}" --type=hostgroup`
    );
  }
);

Given(
  "I delete misc-config host group {string} and the default host group",
  (group: string) => {
    ipa("automember-default-group-remove --type=hostgroup", false);
    ipa(`hostgroup-del "${group}"`, false);
  }
);

Given("the service key type and size is {string}", (value: string) => {
  ipa(`config-mod --key-type-size="${value}"`, false);
});

Given("service delegation target {string} exists", (cn: string) => {
  ipa(`servicedelegationtarget-add "${cn}"`);
});

Given("I delete service delegation rule {string}", (cn: string) => {
  ipa(`servicedelegationrule-del "${cn}"`, false);
});

Given("I delete service delegation target {string}", (cn: string) => {
  ipa(`servicedelegationtarget-del "${cn}"`, false);
});

// ------------------------------------------------------------- checks

Then(
  "the IPA command {string} prints {string}",
  (args: string, expected: string) => {
    ipa(args).its("stdout").should("contain", expected);
  }
);

Then(
  "the IPA command {string} does not print {string}",
  (args: string, unexpected: string) => {
    ipa(args, false).its("stdout").should("not.contain", unexpected);
  }
);

Then("the navigation should contain the {string} entry", (dataCy: string) => {
  cy.dataCy(dataCy).should("exist");
});

// ------------------------------------------------------- realm domains

When("I add realm domain {string}", (domain: string) => {
  cy.dataCy("realm-domains-associateddomain-button-add").click();
  cy.get("[data-cy^='realm-domains-associateddomain-textbox-']")
    .last()
    .should("have.focus")
    .type(domain);
});

When("I remove realm domain {string}", (domain: string) => {
  cy.get(`[data-cy^='realm-domains-associateddomain-textbox-']`)
    .filter((_idx, el) => (el as HTMLInputElement).value === domain)
    .invoke("attr", "data-cy")
    .then((dataCy) => {
      const idx = String(dataCy).split("-").pop();
      cy.dataCy(`realm-domains-associateddomain-button-remove-${idx}`).click();
    });
});

Then("I should see realm domain {string}", (domain: string) => {
  cy.get("[data-cy^='realm-domains-associateddomain-textbox-']").should(
    ($inputs) => {
      const values = $inputs
        .toArray()
        .map((el) => (el as HTMLInputElement).value);
      expect(values).to.include(domain);
    }
  );
});

Then("I should not see realm domain {string}", (domain: string) => {
  cy.get("[data-cy='realm-domains-associateddomain']").should(($list) => {
    const values = $list
      .find("input")
      .toArray()
      .map((el) => (el as HTMLInputElement).value);
    expect(values).not.to.include(domain);
  });
});

// realmdomains-mod resolves every realm domain on the server, also with
// --force (the _kerberos TXT realm detection; without --force also SOA/NS).
// Domains outside the server's zones go to the resolver, which may take
// longer than the default command timeout: wait up to 30 s for the result.
Then(
  "I should see {string} alert after the server-side DNS lookup",
  (name: string) => {
    cy.get(`[data-cy='${name}']`, { timeout: 30000 }).should("be.visible");
  }
);

// ------------------------------------------------------------ passkeys

When("I add the test passkey in {string}", (widget: string) => {
  cy.dataCy(widget + "-button-add").click();
  cy.dataCy("add-passkey-modal").should("exist");
  cy.dataCy("add-passkey-modal-textarea-passkey").type(PASSKEY_MAPPING, {
    delay: 0,
  });
  cy.dataCy("modal-button-add").should("be.enabled").click();
  cy.dataCy("add-passkey-modal").should("not.exist");
});

Then("I should see the test passkey in {string}", (widget: string) => {
  cy.dataCy(widget).should("contain.text", "(server-side) " + PASSKEY_ID);
});

Then("I should not see the test passkey in {string}", (widget: string) => {
  cy.dataCy(widget).should("not.contain.text", PASSKEY_ID);
});

When("I remove the test passkey in {string}", (widget: string) => {
  cy.dataCy(widget)
    .contains("(server-side) " + PASSKEY_ID)
    .closest(`[data-cy^='${widget}-item-']`)
    .find("button")
    .click();
  cy.dataCy("remove-passkey-modal").should("exist");
  cy.dataCy("modal-button-remove").click();
  cy.dataCy("remove-passkey-modal").should("not.exist");
});

// -------------------------------------------------------------- tables

When(
  "I select {string} in the {string} add dialog",
  (value: string, modal: string) => {
    cy.dataCy(`${modal}-row-${value}`).find("input[type=checkbox]").check();
    cy.dataCy(`${modal}-row-${value}`)
      .find("input[type=checkbox]")
      .should("be.checked");
  }
);

When(
  "I search for {string} in the {string} add dialog",
  (value: string, modal: string) => {
    cy.dataCy(`${modal}-search`).find("input").clear();
    cy.dataCy(`${modal}-search`)
      .find("input")
      .type(value + "{enter}");
  }
);

When("I open the {string} entry", (cn: string) => {
  cy.get(`tr[id='${cn}'] a`).click();
});

// --------------------------------------------------------- generic checks

Given("misc-config permission {string} exists", (name: string) => {
  ipa(
    `permission-add "${name}" --bindtype=permission --right=read --type=user --attrs=uid`
  );
});

Given("I delete misc-config permission {string}", (name: string) => {
  ipa(`permission-del "${name}"`, false);
});

Then(
  "the {string} element should contain {string}",
  (dataCy: string, text: string) => {
    cy.dataCy(dataCy).should("contain.text", text);
  }
);

Then("the {string} checkbox should be disabled", (dataCy: string) => {
  cy.dataCy(dataCy).should("be.disabled");
});

Then(
  "the {string} input should have value {string}",
  (dataCy: string, value: string) => {
    cy.dataCy(dataCy).find("input").should("have.value", value);
  }
);

Then("the {string} row checkbox should be disabled", (cn: string) => {
  cy.get(`tr[id='${cn}'] input[type=checkbox]`).should("be.disabled");
});

// Settings pages load several entries first: allow more time
