Feature: DNS forward zone actions
  Add and remove the "Manage DNS zone" permission of a DNS forward zone,
  disable and enable it (legacy dns.js details actions)

  @seed
  Scenario: Create the forward zone
    Given misc-config DNS forward zone "mcfwd.example." exists

  @test
  Scenario: Add and remove the zone permission
    Given I am logged in as admin
    And I am on "dns-forward-zones/mcfwd.example." page
    When I click on the "dns-forward-zones-tab-settings-kebab" kebab menu
    Then I should see the "dns-forward-zones-tab-settings-kebab-remove-permission" kebab menu item is disabled
    When I click on the "dns-forward-zones-tab-settings-kebab-add-permission" button
    Then I should see "dns-forward-zone-permission-modal" modal
    When I click on the "modal-button-ok" button
    Then I should see "dns-forward-zone-permission-success" alert
    And the IPA command "permission-show 'Manage DNS zone mcfwd.example.'" prints "Manage DNS zone mcfwd.example."

    When I click on the "dns-forward-zones-tab-settings-kebab" kebab menu
    Then I should see the "dns-forward-zones-tab-settings-kebab-add-permission" kebab menu item is disabled
    When I click on the "dns-forward-zones-tab-settings-kebab-remove-permission" button
    And I click on the "modal-button-ok" button
    Then I should see "dns-forward-zone-permission-success" alert
    And the IPA command "dnsforwardzone-show mcfwd.example. --all --raw" does not print "managedby"

  @test
  Scenario: Disable and enable the zone
    Given I am logged in as admin
    And I am on "dns-forward-zones/mcfwd.example." page
    When I click on the "dns-forward-zones-tab-settings-kebab" kebab menu
    Then I should see the "dns-forward-zones-tab-settings-kebab-enable" kebab menu item is disabled
    When I click on the "dns-forward-zones-tab-settings-kebab-disable" button
    Then I should see "dns-forward-zone-disable-modal" modal
    When I click on the "modal-button-ok" button
    Then I should see "dns-forward-zone-disable-success" alert
    And the IPA command "dnsforwardzone-show mcfwd.example. --all --raw" prints "idnszoneactive: FALSE"

    When I click on the "dns-forward-zones-tab-settings-kebab" kebab menu
    Then I should see the "dns-forward-zones-tab-settings-kebab-disable" kebab menu item is disabled
    When I click on the "dns-forward-zones-tab-settings-kebab-enable" button
    And I click on the "modal-button-ok" button
    Then I should see "dns-forward-zone-enable-success" alert
    And the IPA command "dnsforwardzone-show mcfwd.example. --all --raw" prints "idnszoneactive: TRUE"

  @cleanup
  Scenario: Delete the forward zone
    Given I delete misc-config DNS forward zone "mcfwd.example."
