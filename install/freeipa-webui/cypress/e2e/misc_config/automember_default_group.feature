Feature: Automember default group removal
  Remove the default (fallback) group of automember rules (legacy
  automember.js default group widget)

  @seed
  Scenario: Set a default host group
    Given host group "mc_default_hg" is the default automember host group

  @test
  Scenario: Remove the default host group
    Given I am logged in as admin
    And I am on "host-group-rules" page
    Then the "typeahead-select-input" input should have value "mc_default_hg"
    When I click on the "typeahead-select-toggle" button
    And I click on the "typeahead-select-no-selection" button
    Then I should see "auto-member-default-host-rules-modal" modal
    When I click on the "modal-button-ok" button
    Then I should see "default-group-success" alert
    And the IPA command "automember-default-group-show --type=hostgroup" prints "No default (fallback) group set"

  @cleanup
  Scenario: Delete the host group
    Given I delete misc-config host group "mc_default_hg" and the default host group
