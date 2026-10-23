import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";
import { IPA_PREFIX, IPA_PREFIX_INTERACTIVE } from "../../support/utils";

// Requests to the CA (cert_request, cert_revoke) and lazily loaded pages can
// take longer than the default timeout of 4 seconds.
const SLOW = { timeout: 30000 };

const byDataCy = (value: string) => cy.get(`[data-cy='${value}']`, SLOW);

// Throw-away certificate request for CN=ngcerttest.ipa.test,O=IPA.TEST (the
// key was discarded; IPA only needs the subject and public key). The same
// CSR can be signed several times.
const CSR_NGCERTTEST = [
  "-----BEGIN CERTIFICATE REQUEST-----",
  "MIICdjCCAV4CAQAwMTERMA8GA1UECgwISVBBLlRFU1QxHDAaBgNVBAMME25nY2Vy",
  "dHRlc3QuaXBhLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDf",
  "H/aVnUs20bhdN+Q5wBKRALIXJgISuFJcvb4f6sxrMBE+yX8DJQtBk8pkpYE5aVIv",
  "cGrGHa6f5eQuHHnHUNcFXCGngmag7LAqjNbF90Q7tz3tA77HxtgN0PJxdprIwwgB",
  "tTwLTrJNHgqolfqVv4Mlp9FlSAaquWM5aIgLtAI28NQ/aId3ZVHG7jY0etLjUVYw",
  "LMVySnwdTokUWxKFaPCFze6iA8UxlW/TR87v0WQ+AuPK1XNoxTv0NIjlMAUycfRo",
  "oHXETsJ30qsQobWGclKLytZfmXWTk369eSK4W8nGrI5I/BDYca8HLGVo9VDMPewV",
  "g5t9h2CKIDI3e7POPYfXAgMBAAGgADANBgkqhkiG9w0BAQsFAAOCAQEAFLY7XEt7",
  "yYRbn7VPejyqaC00HlbSt9x3n7jN4RM5vjJe86bRt61cYZQMhDPUItTArKuccGMx",
  "2WMunlRE3TB5vVaNvNVdVqlSoTCkNKEELovQskd4urCr1JpGgcCb0+bLo7aldxpX",
  "DqpYpoDo4aGt9EkD2MRixM9/jTxjH3qbwjCCzc6ntyaZ6SW3d4mR8hGGZkLql5MY",
  "sNncwOupyiKUOEyD6a91S6FyBfeD7zo1WEeTKdBcUzStwYoC9oFju4/Mqa3GUxx7",
  "MZE+EDEr45gxCa2FTaFZxkYw9AE/3+iBSNkNd+9aDhfQY5jsM5aBgGJATeHHmmNb",
  "dPTO97Nw12VrtA==",
  "-----END CERTIFICATE REQUEST-----",
].join("\n");

const CSRS: Record<string, string> = {
  "ngcerttest.ipa.test": CSR_NGCERTTEST,
};

// ---------------------------------------------------------------------------
// Seeding / cleanup (ipa CLI in the test server container)
// ---------------------------------------------------------------------------

Given("the certificate test host {string} exists", (host: string) => {
  // a leftover of an aborted run is removed first: host-del also deletes the
  // host's services and revokes their certificates
  cy.ipa({
    command: "host-del",
    name: host,
    options: { failOnNonZeroExit: false },
  });
  cy.ipa({ command: "host-add --force", name: host });
});

Given("a certificate is issued for service {string}", (principal: string) => {
  const host = principal.split("/")[1].split("@")[0];
  const csr = CSRS[host];
  expect(csr, `test CSR for ${host}`).to.be.a("string");
  // the CSR goes through stdin: the podman guard only allows `ipa ...`
  cy.exec(
    `printf '%s\\n' "${csr}" | ${IPA_PREFIX_INTERACTIVE} cert-request /dev/stdin --principal "${principal}" --add`
  );
});

Given(
  "the certificate test sub-CA {string} with CA ACL {string} exists",
  (ca: string, acl: string) => {
    cy.exec(`${IPA_PREFIX} caacl-del "${acl}"`, { failOnNonZeroExit: false });
    cy.exec(`${IPA_PREFIX} ca-disable "${ca}"`, { failOnNonZeroExit: false });
    cy.exec(`${IPA_PREFIX} ca-del "${ca}"`, { failOnNonZeroExit: false });
    cy.exec(
      `${IPA_PREFIX} ca-add "${ca}" --subject "CN=${ca} test CA,O=IPA.TEST" --desc "freeipa-ng certificates e2e"`,
      { timeout: 120000 }
    );
    cy.exec(`${IPA_PREFIX} caacl-add "${acl}" --servicecat=all`);
    cy.exec(`${IPA_PREFIX} caacl-add-ca "${acl}" --cas "${ca}"`);
    cy.exec(
      `${IPA_PREFIX} caacl-add-profile "${acl}" --certprofiles caIPAserviceCert`
    );
  }
);

Given(
  "I delete the certificate test sub-CA {string} with CA ACL {string}",
  (ca: string, acl: string) => {
    cy.exec(`${IPA_PREFIX} caacl-del "${acl}"`, { failOnNonZeroExit: false });
    cy.exec(`${IPA_PREFIX} ca-disable "${ca}"`, { failOnNonZeroExit: false });
    cy.exec(`${IPA_PREFIX} ca-del "${ca}"`, { failOnNonZeroExit: false });
  }
);

// ---------------------------------------------------------------------------
// UI steps
// ---------------------------------------------------------------------------

When(
  "I paste the test certificate request for {string} into the {string} textbox",
  (host: string, textbox: string) => {
    const csr = CSRS[host];
    expect(csr, `test CSR for ${host}`).to.be.a("string");
    // set the value at once (typing 1000 characters is slow) and let React
    // see the change
    cy.get(`[data-cy='${textbox}']`).then(($el) => {
      const element = $el[0] as HTMLTextAreaElement;
      const setter = Object.getOwnPropertyDescriptor(
        HTMLTextAreaElement.prototype,
        "value"
      )?.set;
      setter?.call(element, csr);
      element.dispatchEvent(new Event("input", { bubbles: true }));
    });
    byDataCy(textbox).should("contain.value", "BEGIN CERTIFICATE REQUEST");
  }
);

When(
  "I choose {string} in the {string} form select",
  (value: string, select: string) => {
    byDataCy(select).find(`option[value='${value}']`).should("exist");
    byDataCy(select).select(value);
    byDataCy(select).should("have.value", value);
  }
);

Then(
  "the {string} element should contain {string}",
  (element: string, text: string) => {
    byDataCy(element).should("contain.text", text);
  }
);

Given("I am on the certificates page", () => {
  cy.visit(`${Cypress.env("BASE_URL")}/certificates`);
  byDataCy("certificates-table").should("exist");
  byDataCy("certificates-button-issue").should("be.enabled");
});

When("I search certificates by subject {string}", (subject: string) => {
  byDataCy("search").find("input").clear();
  byDataCy("search").find("input").type(`${subject}{enter}`);
  cy.location("search").should("contain", "subject=");
});

const openFirstCertificate = (query: string) => {
  cy.visit(`${Cypress.env("BASE_URL")}/certificates?${query}`);
  cy.get("[data-cy='certificates-table'] tbody a", SLOW).first().click();
  cy.location("pathname").should("match", /certificates\/\d+$/);
  byDataCy("certificate-details-subject").should("be.visible");
};

When(
  "I open the certificate of {string} with status {string}",
  (host: string, status: string) => {
    openFirstCertificate(
      `subject=${encodeURIComponent(host)}&exactly=true&status=${status}`
    );
    byDataCy("certificate-details-subject").should(
      "contain.text",
      `CN=${host}`
    );
  }
);

When("I open the first certificate found by {string}", (query: string) => {
  openFirstCertificate(query);
});

Then("the page URL should contain {string}", (fragment: string) => {
  cy.location("href").should("contain", fragment);
});

// The sidebar is collapsed at the default viewport width: check existence
Then("the navigation should contain the {string} link", (dataCy: string) => {
  cy.dataCy(dataCy).should("exist");
});

Then(
  "the certificates table should list {string} with status {string}",
  (subject: string, status: string) => {
    // older certificates of the same subject (other runs) may be listed too
    cy.get("[data-cy='certificates-table'] tbody tr", SLOW)
      .filter(`:contains("${subject}")`)
      .filter(`:contains("${status}")`)
      .should("have.length.at.least", 1);
  }
);

Then("the certificates table should be empty", () => {
  byDataCy("certificates-table-empty").should("exist");
});

Then(
  "the certificate chain should have {int} certificates",
  (count: number) => {
    cy.get("[data-cy='certificate-details-chain'] tbody tr", SLOW).should(
      "have.length",
      count
    );
  }
);

Then("a downloaded file name should contain {string}", (fragment: string) => {
  cy.verifyDownload(fragment, { contains: true, timeout: 15000 });
});

Then(
  "the {string} select should have value {string}",
  (select: string, value: string) => {
    byDataCy(select).should("have.value", value);
  }
);
