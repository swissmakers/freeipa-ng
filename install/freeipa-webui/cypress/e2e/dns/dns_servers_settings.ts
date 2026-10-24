import { Given, When } from "@badeball/cypress-cucumber-preprocessor";
import { typeInTextbox } from "../common/ui/textbox";
import {
  addElementToTextboxList,
  removeElementFromTextboxList,
} from "../common/ui/textbox_list";

When("I change SOA name to {string}", (soaName: string) => {
  typeInTextbox("dns-servers-tab-settings-textbox-idnssoamname", soaName);
});

When("I add new forwarder to {string}", (forwarder: string) => {
  addElementToTextboxList(
    "dns-servers-tab-settings-textbox-idnsforwarders-button-add",
    "dns-servers-tab-settings-textbox-idnsforwarders",
    forwarder
  );
});

When("I remove forwarder {string}", (forwarder: string) => {
  removeElementFromTextboxList(
    forwarder,
    "dns-servers-tab-settings-textbox-idnsforwarders"
  );
});

/**
 * Set the DNS server configuration with `ipa dnsserver-mod`. An empty
 * `--forwarder=` removes all forwarders. "no modifications to be performed"
 * is accepted (the server already has the wanted configuration), any other
 * error fails the step.
 */
const setDnsServer = (serverName: string, options: string) => {
  cy.ipa({
    command: "dnsserver-mod",
    name: serverName,
    specificOptions: options,
    options: { failOnNonZeroExit: false },
  }).then((result) => {
    if (result.exitCode !== 0) {
      expect(result.stderr).to.contain("no modifications to be performed");
    }
  });
};

// The scenarios that add a forwarder must not leave it behind: the server
// would forward every query ("only") to an unreachable address and later
// features doing server-side DNS lookups would hit resolver timeouts.
Given(
  "I reset DNS server {string} SOA name to {string}, remove its forwarders and set forward policy to {string}",
  (serverName: string, soaName: string, forwardPolicy: string) => {
    setDnsServer(
      serverName,
      `--soa-mname-override=${soaName} --forwarder= --forward-policy=${forwardPolicy}`
    );
  }
);

Given(
  "DNS server {string} has no forwarders and forward policy {string}",
  (serverName: string, forwardPolicy: string) => {
    setDnsServer(serverName, `--forwarder= --forward-policy=${forwardPolicy}`);
  }
);
