Feature: ID range settings
  Details of an ID range (legacy idrange details facet). The server refuses
  idrange_mod for the ranges of the local IPA domain, so the page shows them
  read-only; trusted domain ranges (editable) need an AD trust and are
  covered by the unit tests.

  @seed
  Scenario: Seed: local ID range
    Given local ID range "iro_local_range" exists with base ID "930000000" and size "1000"

  @test
  Scenario: Open an ID range from the list
    Given I am logged in as admin
    And I am on "id-ranges" page
    When I click on the "iro_local_range" link in the table
    Then I should be on "id-ranges/iro_local_range" page
    And I should see "930000000" in the "id-ranges-tab-settings-textbox-ipabaseid" textbox
    And I should see "1000" in the "id-ranges-tab-settings-textbox-ipaidrangesize" textbox
    And I should see "930000000 - 930000999" in the "id-ranges-tab-settings-textbox-calculatedeffectiverange" textbox
    And I should see "700000000" in the "id-ranges-tab-settings-textbox-ipabaserid" textbox
    And I should see "710000000" in the "id-ranges-tab-settings-textbox-ipasecondarybaserid" textbox

  @test
  Scenario: Ranges of the local domain are read-only
    Given I am logged in as admin
    And I am on "id-ranges/iro_local_range" page
    Then I should see "id-ranges-tab-settings-local-read-only" element
    And I should see the "id-ranges-tab-settings-textbox-ipabaseid" textbox is read-only
    And I should see the "id-ranges-tab-settings-textbox-ipaidrangesize" textbox is read-only
    And I should not see "id-ranges-tab-settings-button-save" element
    And I should not see "id-ranges-tab-settings-textbox-ipanttrusteddomainsid" element
    And I should see "id-ranges-tab-settings-button-refresh" element

  @test
  Scenario: Unknown ID range
    Given I am logged in as admin
    And I am on "id-ranges/iro_no_such_range" page
    Then I should see "id-ranges-not-found" element

  @cleanup
  Scenario: Cleanup: local ID range
    Given I remove ID range "iro_local_range"
