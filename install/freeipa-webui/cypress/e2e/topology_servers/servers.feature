Feature: IPA servers
  List IPA servers, show a server with its roles, set its location and
  service weight, hide/unhide, connection check and the delete dialog
  (legacy topology.js server facets).

  @test
  Scenario: List the IPA servers
    Given I am logged in as admin
    And I open the "servers" page
    Then I should see "webui.ipa.test" entry in the data table
    And I should see "domain, ca" in the "iparepltopomanagedsuffix_topologysuffix" column of "webui.ipa.test"
    And I should see "CA server" in the "enabled_role_servrole" column of "webui.ipa.test"

  @test
  Scenario: Search for IPA servers
    Given I am logged in as admin
    And I open the "servers" page
    When I search for "no-such-server" in the data table
    Then I should not see "webui.ipa.test" entry in the data table
    And I should see the "servers-table-empty" element

    When I search for "webui" in the data table
    Then I should see "webui.ipa.test" entry in the data table

  @test
  Scenario: Show the details and roles of an IPA server
    Given I am logged in as admin
    And I open the "servers" page
    When I click on the "servers-link-webui.ipa.test" link
    Then I should be on "servers/webui.ipa.test" page
    And the "server-details-cn" element should contain "webui.ipa.test"
    And the "server-details-suffixes" element should contain "domain, ca"
    And the "server-details-state" element should contain "Enabled"
    And the "server-details-ca-renewal-master" element should contain "Yes"
    And I should see "CA server" entry in the data table
    And I should see "IPA master" entry in the data table
    And I should see "Enabled" in the "status" column of "CA server"
    And I should see "Absent" in the "status" column of "AD trust agent"

  @seed
  Scenario: Create a location for the server tests
    Given IPA location "ngtest-srvloc" exists

  @test
  Scenario: Set the location and the service weight of an IPA server
    Given I am logged in as admin
    And I open the "servers/webui.ipa.test" page
    Then I should see the "server-button-save" button is disabled

    When I choose "ngtest-srvloc" in the "server-select-location" form select
    And I type in the "server-textbox-weight" textbox text "150"
    Then I should see the "server-button-save" button is enabled

    When I click on the "server-button-save" button
    Then I should see the "server-save-success" element
    And I should see the "server-button-save" button is disabled

    When I go to the "locations/ngtest-srvloc" page
    Then I should see "webui.ipa.test" entry in the data table
    And I should see "150" in the "ipaserviceweight" column of "webui.ipa.test"
    And I should see "100.0%" in the "service_relative_weight" column of "webui.ipa.test"

    When I go to the "servers" page
    Then I should see "ngtest-srvloc" in the "ipalocation_location" column of "webui.ipa.test"

  @test
  Scenario: Take an IPA server out of its location
    Given I am logged in as admin
    And I open the "servers/webui.ipa.test" page
    Then I should see "150" in the "server-textbox-weight" textbox

    When I choose "No location" in the "server-select-location" form select
    And I clear the "server-textbox-weight" textbox
    And I click on the "server-button-save" button
    Then I should see the "server-save-success" element

    When I go to the "locations/ngtest-srvloc" page
    Then I should see the "location-servers-table-empty" element

  @cleanup
  Scenario: Remove the server from the location and delete the location
    Given server "webui.ipa.test" is in no IPA location
    And I delete IPA location "ngtest-srvloc"

  @test
  Scenario: Revert unsaved changes of an IPA server
    Given I am logged in as admin
    And I open the "servers/webui.ipa.test" page
    When I type in the "server-textbox-weight" textbox text "70000"
    Then I should see the "server-button-save" button is disabled
    And I should see the "server-button-revert" button is enabled

    When I click on the "server-button-revert" button
    Then I should see the "server-textbox-weight" textbox is empty
    And I should see the "server-button-revert" button is disabled

  @test
  Scenario: The last server of a role cannot be hidden
    Given I am logged in as admin
    And I open the "servers/webui.ipa.test" page
    Then the "server-details-state" element should contain "Enabled"

    When I click on the "server-kebab" kebab menu
    Then I should see the "server-kebab-unhide" kebab menu item is disabled

    When I click on the "server-kebab-hide" button
    Then I should see "server-state-modal" modal

    When I click on the "modal-button-confirm" button
    Then the "server-state-modal-error" element should contain "Cannot hide CA renewal master"

    When I click on the "modal-button-cancel" button
    Then I should not see "server-state-modal" modal
    And the "server-details-state" element should contain "Enabled"

  @test
  Scenario: Check the connection to an IPA server
    Given I am logged in as admin
    And I open the "servers/webui.ipa.test" page
    When I click on the "server-kebab" kebab menu
    And I click on the "server-kebab-conncheck" button
    Then I should see "conncheck-modal" modal
    And I should see "webui.ipa.test" in the "conncheck-modal-textbox-from" textbox

    When I click on the "modal-button-check" button
    Then I should see the connection check output containing "Directory Service"

    When I click on the "modal-button-close" button
    Then I should not see "conncheck-modal" modal

  # Never confirm: deleting the only server would destroy the test server
  @test
  Scenario: The delete dialog offers the server_del options
    Given I am logged in as admin
    And I open the "servers/webui.ipa.test" page
    When I click on the "server-kebab" kebab menu
    And I click on the "server-kebab-delete" button
    Then I should see "delete-server-modal" modal
    And I should see the "delete-server-modal-checkbox-ignore-topology" checkbox is unchecked
    And I should see the "delete-server-modal-checkbox-ignore-last-of-role" checkbox is unchecked
    And I should see the "delete-server-modal-checkbox-force" checkbox is unchecked

    When I click on the "delete-server-modal-checkbox-ignore-last-of-role" checkbox
    Then I should see the "delete-server-modal-checkbox-ignore-last-of-role" checkbox is checked

    When I click on the "modal-button-cancel" button
    Then I should not see "delete-server-modal" modal
    And I should be on "servers/webui.ipa.test" page

  @test
  Scenario: An unknown IPA server shows a not found page
    Given I am logged in as admin
    When I go to the "servers/no-such-server.ipa.test" page
    Then I should see the "server-not-found" element
