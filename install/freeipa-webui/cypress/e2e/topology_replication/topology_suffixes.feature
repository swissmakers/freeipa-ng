Feature: Topology suffixes
  Suffixes of the replication topology (legacy topologysuffix entity):
  list, search, settings and verification

  @test
  Scenario: List the topology suffixes of the test server
    Given I am logged in as admin
    When I navigate to "topology-suffixes" page
    Then I should see "domain" entry in the data table
    And I should see "ca" entry in the data table
    And I should see "o=ipaca" in the "table-row-ca-iparepltopoconfroot" table cell

  @test
  Scenario: Search the topology suffixes
    Given I am logged in as admin
    And I navigate to "topology-suffixes" page
    When I search for "dom" in the data table
    Then I should see "domain" entry in the data table
    And I should not see "ca" entry in the data table

  @test
  Scenario: Open the segments of a suffix
    Given I am logged in as admin
    And I navigate to "topology-suffixes" page
    When I open the "domain" link
    Then I should be on "topology-suffixes/domain" page
    And I should see "topology-suffixes-tab-segments" tab selected
    And I should see the "topology-segments-table" element

  @test
  Scenario: Show the settings of a suffix
    Given I am logged in as admin
    And I navigate to "topology-suffixes/domain" page
    When I click on the "topology-suffixes-tab-settings" tab
    Then I should be on "topology-suffixes/domain/settings" page
    And I should see "domain" in the "topology-suffixes-tab-settings-textbox-cn" textbox
    And I should see "dc=ipa,dc=test" in the "topology-suffixes-tab-settings-textbox-iparepltopoconfroot" textbox
    And I should see the "topology-suffixes-tab-settings-button-save" button is disabled

  @test
  Scenario: Revert a changed managed suffix DN
    Given I am logged in as admin
    And I navigate to "topology-suffixes/domain/settings" page
    When I type in the "topology-suffixes-tab-settings-textbox-iparepltopoconfroot" textbox text "dc=other,dc=test"
    Then I should see the "topology-suffixes-tab-settings-button-save" button is enabled
    When I click on the "topology-suffixes-tab-settings-button-revert" button
    Then I should see "dc=ipa,dc=test" in the "topology-suffixes-tab-settings-textbox-iparepltopoconfroot" textbox
    And I should see the "topology-suffixes-tab-settings-button-save" button is disabled

  @test
  Scenario: Verify the replication topology of a suffix
    Given I am logged in as admin
    And I navigate to "topology-suffixes/ca/settings" page
    When I click on the "topology-suffixes-tab-settings-kebab" kebab menu
    And I click on the "topology-suffixes-tab-settings-kebab-verify" button
    Then I should see "verify-topology-modal" modal
    And the topology of suffix "ca" should be verified as "in-order"

  @test
  Scenario: Unknown suffix
    Given I am logged in as admin
    When I navigate to "topology-suffixes/nosuchsuffix" page
    Then I should see the "topology-not-found" element

  # Changing the DN for real would break replication of the test server:
  # the command is answered in the browser.
  @test
  Scenario: Change the managed suffix DN after a confirmation (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-suffixes/ca/settings" page
    When I type in the "topology-suffixes-tab-settings-textbox-iparepltopoconfroot" textbox text "o=ipaca2"
    And I click on the "topology-suffixes-tab-settings-button-save" button
    Then I should see "topology-suffix-confirm-dn-modal" modal
    When I click on the "modal-button-save" button
    Then I should see "topology-suffix-modified" alert
    And the "topologysuffix_mod" command should have been sent with the arguments '["ca"]'
    And the "topologysuffix_mod" command should have been sent with the option "iparepltopoconfroot" set to "o=ipaca2"
