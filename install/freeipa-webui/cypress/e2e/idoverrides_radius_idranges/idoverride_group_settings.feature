Feature: Group ID override settings
  Details and editing of a group ID override (legacy idoverridegroup
  details facet)

  @seed
  Scenario: Seed: user group, ID view and group ID override
    Given user group "iro_group1" exists
    And view "iro_view2" exists
    And group "iro_group1" has an ID override in view "iro_view2"

  @test
  Scenario: Open a group ID override from the ID view
    Given I am logged in as admin
    And I am on "id-views/iro_view2/override-groups" page
    When I click on the "iro_group1" link in the table
    Then I should be on "id-views/iro_view2/override-groups/iro_group1" page
    And I should see "idoverridegroup-tab-settings-anchor" element with text "iro_group1"
    And I should not see "idoverrideuser-tab-settings-sshkeys" element

  @test
  Scenario: Edit the attributes of a group ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view2/override-groups/iro_group1" page
    When I type in the "idoverridegroup-tab-settings-textbox-cn" textbox text "iro_group_renamed"
    And I type in the "idoverridegroup-tab-settings-textbox-gidnumber" textbox text "910000010"
    And I type in the "idoverridegroup-tab-settings-textarea-description" textbox text "group override"
    And I click on the "idoverridegroup-tab-settings-button-save" button
    Then I should see "idoverridegroup-save-success" alert

    When I click on the "idoverridegroup-tab-settings-button-refresh" button
    Then I should see "iro_group_renamed" in the "idoverridegroup-tab-settings-textbox-cn" textbox
    And I should see "910000010" in the "idoverridegroup-tab-settings-textbox-gidnumber" textbox
    And I should see "group override" in the "idoverridegroup-tab-settings-textarea-description" textbox

  @test
  Scenario: Clear an attribute of a group ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view2/override-groups/iro_group1" page
    When I clear the "idoverridegroup-tab-settings-textbox-gidnumber" textbox
    And I click on the "idoverridegroup-tab-settings-button-save" button
    Then I should see "idoverridegroup-save-success" alert
    When I click on the "idoverridegroup-tab-settings-button-refresh" button
    Then I should see the "idoverridegroup-tab-settings-textbox-gidnumber" textbox is empty

  @test
  Scenario: Delete a group ID override from its page
    Given I am logged in as admin
    And I am on "id-views/iro_view2/override-groups/iro_group1" page
    When I click on the "idoverridegroup-tab-settings-kebab" button
    And I click on the "idoverridegroup-tab-settings-kebab-delete" button
    Then I should see "idoverridegroup-delete-modal" modal
    When I click on the "modal-button-confirm" button
    Then I should see "idoverridegroup-delete-success" alert
    And I should be on "id-views/iro_view2/override-groups" page

  @cleanup
  Scenario: Cleanup: user group and ID view
    Given I remove view "iro_view2"
    And I remove user group "iro_group1"
