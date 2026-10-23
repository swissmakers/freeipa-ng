Feature: User group members of type user ID override
  The "User ID overrides" members tab of user groups (legacy group.js
  member_idoverrideuser). Only overrides of AD users in the Default Trust
  View can be members; the test server has no AD trust, so adding members
  is covered by the unit tests and this feature checks the tab and adder.

  @seed
  Scenario: Seed: user group
    Given user group "iro_group2" exists

  @test
  Scenario: Show the ID override members of a user group
    Given I am logged in as admin
    And I am on "user-groups/iro_group2/member_user" page
    When I click on the "user-groups-tab-member-idoverrideuser" button
    Then I should be on "user-groups/iro_group2/member_idoverrideuser" page
    And I should see "user-groups-tab-member-idoverrideuser-count" element with text "0"
    And I should see the "member-of-button-delete" button is disabled

  @test
  Scenario: Open the adder of ID override members
    Given I am logged in as admin
    And I am on "user-groups/iro_group2/member_idoverrideuser" page
    When I click on the "member-of-button-add" button
    Then I should see "member-of-add-modal" modal
    # no AD trust: the adder explains why it lists nothing
    And I should see "idoverrideuser-adder-error" alert
    When I click on the "modal-button-cancel" button
    Then I should not see "member-of-add-modal" modal

  @cleanup
  Scenario: Cleanup: user group
    Given I remove user group "iro_group2"
