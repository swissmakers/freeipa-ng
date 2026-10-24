Feature: SELinux user map details
  General settings with the HBAC rule, user and host categories with their
  members, enable/disable and delete (legacy selinux.js details facet)

  @seed
  Scenario: Create the SELinux user map and its future members
    Given SELinux user map "ng_e2e_selinux" exists with SELinux user "xguest_u:s0"
    And User "ngseluser" "Selinux" "Tester" exists and is using password "Secret123"
    And user group "ngselgroup" exists
    And host "ngselhost.ipa.test" exists
    And hbac rule "ng_e2e_hbac" exists

  @test
  Scenario: Open the details from the list
    Given I am logged in as admin
    And I am on "selinux-user-maps" page

    When I search for "ng_e2e_selinux" in the data table
    Then I should see "ng_e2e_selinux" entry in the data table

    When I click on the "ng_e2e_selinux" link
    Then I should be on "selinux-user-maps/ng_e2e_selinux" page
    And I should see "ng_e2e_selinux" in the "selinux-user-map-tab-settings-textbox-cn" textbox
    And I should see "xguest_u:s0" in the "selinux-user-map-tab-settings-textbox-ipaselinuxuser" textbox
    And I should see the SELinux user map status "Enabled"
    And I should see the "selinux-user-map-tab-settings-radio-usercategory-specified" radio button is selected
    And I should see the "selinux-user-map-tab-settings-radio-hostcategory-specified" radio button is selected

  @test
  Scenario: Change and revert the general settings
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I type in the "selinux-user-map-tab-settings-textarea-description" textbox text "temporary"
    And I click on the "selinux-user-map-tab-settings-button-revert" button
    Then I should see the "selinux-user-map-tab-settings-textarea-description" textbox is empty

    When I type in the "selinux-user-map-tab-settings-textarea-description" textbox text "e2e SELinux user map"
    And I type in the "selinux-user-map-tab-settings-textbox-ipaselinuxuser" textbox text "staff_u:s0-s0:c0.c1023"
    And I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-success" alert

    When I click on the "selinux-user-map-tab-settings-button-refresh" button
    Then I should see "e2e SELinux user map" in the "selinux-user-map-tab-settings-textarea-description" textbox
    And I should see "staff_u:s0-s0:c0.c1023" in the "selinux-user-map-tab-settings-textbox-ipaselinuxuser" textbox

  @test
  Scenario: Reject an invalid SELinux user
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I type in the "selinux-user-map-tab-settings-textbox-ipaselinuxuser" textbox text "staff_u:bad"
    And I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-error" alert

  @test
  Scenario: Add a user and a user group
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I click on the "selinux-user-map-user-button-add" button
    Then I should see "selinux-user-map-add-members-modal" modal

    When I search for "ngseluser" in the dual list
    And I choose "ngseluser" in the dual list
    And I click on the "modal-button-add" button
    Then I should not see "selinux-user-map-add-members-modal" modal
    And I should see "selinux-user-map-user-add-success" alert
    And I should see "ngseluser" entry in the data table

    When I click on the "selinux-user-map-tab-settings-tab-group" tab
    And I click on the "selinux-user-map-group-button-add" button
    Then I should see "selinux-user-map-add-members-modal" modal

    When I search for "ngselgroup" in the dual list
    And I choose "ngselgroup" in the dual list
    And I click on the "modal-button-add" button
    Then I should not see "selinux-user-map-add-members-modal" modal
    And I should see "selinux-user-map-group-add-success" alert
    And I should see "ngselgroup" entry in the data table

  @test
  Scenario: The HBAC rule cannot be combined with members
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I select "ng_e2e_hbac" in the HBAC rule selector
    And I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-error" alert

  @test
  Scenario: Remove a user
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I check "ngseluser" in the members table
    And I click on the "selinux-user-map-user-button-delete" button
    Then I should see "selinux-user-map-remove-members-modal" modal

    When I click on the "modal-button-ok" button
    Then I should see "selinux-user-map-user-remove-success" alert
    And I should not see "ngseluser" entry in the data table

  @test
  Scenario: Switching the user category to anyone removes the members
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I click on the "selinux-user-map-tab-settings-radio-usercategory-all" radio button
    Then I should see the "selinux-user-map-usercategory-warning" warning
    And I should see the "selinux-user-map-user-button-add" button is disabled

    When I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-success" alert
    And I should see the "selinux-user-map-tab-settings-radio-usercategory-all" radio button is selected

    When I click on the "selinux-user-map-tab-settings-tab-group" tab
    Then I should not see "ngselgroup" entry in the data table

  @test
  Scenario: Add a host after switching back to specified hosts
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I click on the "selinux-user-map-tab-settings-radio-hostcategory-all" radio button
    And I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-success" alert
    # the saved category is shown right away, also while the details are
    # fetched again (T5-R3-F2: "specified" until the refetch answered)
    And I should see the "selinux-user-map-tab-settings-radio-hostcategory-all" radio button is selected
    And I should see the "selinux-user-map-host-button-add" button is disabled
    And I should see the "selinux-user-map-tab-settings-button-save" button is disabled

    When I click on the "selinux-user-map-tab-settings-radio-hostcategory-specified" radio button
    Then I should see the "selinux-user-map-host-button-add" button is enabled
    And I should see the "selinux-user-map-tab-settings-button-save" button is enabled

    When I click on the "selinux-user-map-host-button-add" button
    Then I should see "selinux-user-map-add-members-modal" modal

    When I search for "ngselhost" in the dual list
    And I choose "ngselhost.ipa.test" in the dual list
    And I click on the "modal-button-add" button
    Then I should see "selinux-user-map-host-add-success" alert
    And I should see "ngselhost.ipa.test" entry in the data table
    And I should see the "selinux-user-map-tab-settings-radio-hostcategory-specified" radio button is selected

  @test
  Scenario: Use an HBAC rule instead of local members
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    # clear the categories and members first
    When I click on the "selinux-user-map-tab-settings-radio-usercategory-specified" radio button
    And I check "ngselhost.ipa.test" in the members table
    And I click on the "selinux-user-map-host-button-delete" button
    And I click on the "modal-button-ok" button
    Then I should see "selinux-user-map-host-remove-success" alert

    When I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-success" alert

    When I select "ng_e2e_hbac" in the HBAC rule selector
    And I click on the "selinux-user-map-tab-settings-button-save" button
    Then I should see "save-selinux-user-map-success" alert
    And I should see "selinux-user-map-tab-settings-link-seealso" element

  @test
  Scenario: Disable, enable and delete from the actions menu
    Given I am logged in as admin
    And I am on "selinux-user-maps/ng_e2e_selinux" page

    When I click on the "selinux-user-map-tab-settings-kebab" kebab menu
    And I click on the "selinux-user-map-tab-settings-kebab-disable" button
    Then I should see "selinux-user-map-disable-modal" modal

    When I click on the "modal-button-ok" button
    Then I should see "disable-selinux-user-map-success" alert
    And I should see the SELinux user map status "Disabled"

    When I click on the "selinux-user-map-tab-settings-kebab" kebab menu
    And I click on the "selinux-user-map-tab-settings-kebab-enable" button
    And I click on the "modal-button-ok" button
    Then I should see "enable-selinux-user-map-success" alert
    And I should see the SELinux user map status "Enabled"

    When I click on the "selinux-user-map-tab-settings-kebab" kebab menu
    And I click on the "selinux-user-map-tab-settings-kebab-delete" button
    Then I should see "selinux-user-map-delete-modal" modal

    When I click on the "modal-button-ok" button
    Then I should see "delete-selinux-user-map-success" alert
    And I should be on "selinux-user-maps" page

  @cleanup
  Scenario: Delete the test data
    Given I delete SELinux user map "ng_e2e_selinux"
    And I delete user "ngseluser"
    And I delete user group "ngselgroup"
    And I delete host "ngselhost.ipa.test"
    And I delete hbac rule "ng_e2e_hbac"
