Feature: Domain level
  Show the domain level and set it (legacy topology.js domainlevel facet).
  The test server supports level 1 only, so only refused changes are
  tried.

  @test
  Scenario: Show the domain level
    Given I am logged in as admin
    And I open the "domain-level" page
    Then the "domain-level-current" element should contain "1"
    And the "domain-level-supported" element should contain "1"
    And I should see "webui.ipa.test" entry in the data table

  @test
  Scenario: The domain level cannot be set to the current level again
    Given I am logged in as admin
    And I open the "domain-level" page
    When I click on the "domain-level-button-set" button
    Then I should see "domain-level-modal" modal
    And I should see "1" in the "domain-level-modal-textbox-level" textbox
    And I should see the "modal-button-set" button is disabled

    When I click on the "modal-button-cancel" button
    Then I should not see "domain-level-modal" modal

  @test
  Scenario: The server refuses a level a server does not support
    Given I am logged in as admin
    And I open the "domain-level" page
    When I click on the "domain-level-button-set" button
    And I type in the "domain-level-modal-textbox-level" textbox text "2"
    And I click on the "modal-button-set" button
    Then the "domain-level-modal-error" element should contain "does not support it"

    When I type in the "domain-level-modal-textbox-level" textbox text "0"
    And I click on the "modal-button-set" button
    Then the "domain-level-modal-error" element should contain "must be at least 1"

    When I click on the "modal-button-cancel" button
    Then I should not see "domain-level-modal" modal
    And the "domain-level-current" element should contain "1"
