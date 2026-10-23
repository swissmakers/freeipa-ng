Feature: IPA locations
  Add, edit and delete IPA locations and manage the servers of a location
  (legacy topology.js location facets).

  @cleanup
  Scenario: Remove leftovers of earlier runs
    Given server "webui.ipa.test" is in no IPA location
    And I delete IPA location "ngtest-loc1"
    And I delete IPA location "ngtest-loc2"

  @test
  Scenario: Add an IPA location
    Given I am logged in as admin
    And I open the "locations" page
    When I click on the "locations-button-add" button
    Then I should see "add-location-modal" modal

    When I type in the "modal-textbox-location-name" textbox text "ngtest-loc1"
    And I type in the "modal-textbox-description" textbox text "ng test location"
    And I click on the "modal-button-add" button
    Then I should not see "add-location-modal" modal
    And I should see "add-location-success" alert

    When I search for "ngtest-loc1" in the data table
    Then I should see "ngtest-loc1" entry in the data table
    And I should see "ng test location" in the "description" column of "ngtest-loc1"

  @test
  Scenario: Add an IPA location and edit it
    Given I am logged in as admin
    And I open the "locations" page
    When I click on the "locations-button-add" button
    And I type in the "modal-textbox-location-name" textbox text "ngtest-loc2"
    And I click on the "modal-button-add-and-edit" button
    Then I should not see "add-location-modal" modal
    And I should be on "locations/ngtest-loc2" page
    And I should see the "location-servers-table-empty" element

  @test
  Scenario: A duplicate IPA location is refused
    Given I am logged in as admin
    And I open the "locations" page
    When I click on the "locations-button-add" button
    And I type in the "modal-textbox-location-name" textbox text "ngtest-loc1"
    And I click on the "modal-button-add" button
    Then the "add-location-modal-error" element should contain "already exists"

    When I click on the "modal-button-cancel" button
    Then I should not see "add-location-modal" modal

  @test
  Scenario: Edit the description of an IPA location
    Given I am logged in as admin
    And I open the "locations/ngtest-loc1" page
    Then I should see "ng test location" in the "location-textbox-description" textbox

    When I type in the "location-textbox-description" textbox text "changed description"
    And I click on the "location-button-save" button
    Then I should see "location-save-success" alert

    When I click on the "location-button-refresh" button
    Then I should see "changed description" in the "location-textbox-description" textbox

  @test
  Scenario: Add an IPA server to a location and remove it again
    Given I am logged in as admin
    And I open the "locations/ngtest-loc1" page
    Then I should see the "location-servers-table-empty" element

    When I click on the "location-servers-button-add" button
    Then I should see "add-location-server-modal" modal

    When I choose "webui.ipa.test" in the "add-location-server-modal-select-server" form select
    And I type in the "add-location-server-modal-textbox-weight" textbox text "200"
    And I click on the "modal-button-add" button
    Then I should not see "add-location-server-modal" modal
    And I should see the "add-location-server-success" element
    And I should see "webui.ipa.test" entry in the data table
    And I should see "200" in the "ipaserviceweight" column of "webui.ipa.test"
    And I should see "100.0%" in the "service_relative_weight" column of "webui.ipa.test"
    And the "location-dns-servers" element should contain "webui.ipa.test"

    When I check entry "webui.ipa.test" in the data table
    And I click on the "location-servers-button-remove" button
    Then I should see "remove-location-servers-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "remove-location-servers-modal" modal
    And I should see the "remove-location-servers-success" element
    And I should see the "location-servers-table-empty" element

  @seed
  Scenario: Put the server into a location
    Given server "webui.ipa.test" is in IPA location "ngtest-loc1"

  @test
  Scenario: A location with servers cannot be deleted
    Given I am logged in as admin
    And I open the "locations" page
    When I select entry "ngtest-loc1" in the data table
    And I click on the "locations-button-delete" button
    Then I should see "delete-locations-modal" modal

    When I click on the "modal-button-delete" button
    Then the "delete-locations-modal-error" element should contain "requires it"

    When I click on the "modal-button-cancel" button
    Then I should not see "delete-locations-modal" modal
    And I should see "ngtest-loc1" entry in the data table

  @cleanup
  Scenario: Take the server out of the location
    Given server "webui.ipa.test" is in no IPA location

  @test
  Scenario: Delete IPA locations
    Given I am logged in as admin
    And I open the "locations" page
    When I search for "ngtest-loc" in the data table
    Then I should see "ngtest-loc1" entry in the data table
    And I should see "ngtest-loc2" entry in the data table

    When I check entry "ngtest-loc1" in the data table
    And I check entry "ngtest-loc2" in the data table
    And I click on the "locations-button-delete" button
    Then I should see "delete-locations-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "delete-locations-modal" modal
    And I should see "delete-locations-success" alert
    And I should not see "ngtest-loc1" entry in the data table
    And I should not see "ngtest-loc2" entry in the data table

  @cleanup
  Scenario: Delete the test locations
    Given I delete IPA location "ngtest-loc1"
    And I delete IPA location "ngtest-loc2"
