Feature: CA ACLs
  Search, add, delete, enable and disable CA ACLs (legacy caacl search facet)

  @test
  Scenario: Add a new CA ACL for all CAs
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I click on the "ca-acls-button-add" button
    Then I should see "add-caacl-modal" modal

    When I type in the "modal-textbox-cn" textbox text "ngcaacl-add"
    Then I should see "ngcaacl-add" in the "modal-textbox-cn" textbox

    When I click on the "modal-checkbox-ipacacategory" checkbox
    Then I should see the "modal-checkbox-ipacacategory" checkbox is checked

    When I type in the "modal-textbox-description" textbox text "added by e2e"
    And I click on the "modal-button-add" button
    Then I should not see "add-caacl-modal" modal
    And I should see "add-caacl-success" alert

    When I search for "ngcaacl-add" in the data table
    Then I should see "ngcaacl-add" entry in the data table
    And I should see "ngcaacl-add" entry in the data table with attribute "Description" set to "added by e2e"
    And I should see "ngcaacl-add" entry in the data table with attribute "Status" set to "Enabled"
    And CA ACL "ngcaacl-add" should show "CA category: all"

  @cleanup
  Scenario: Delete the added CA ACL
    Given I delete CA ACL "ngcaacl-add"

  @test
  Scenario: Add and edit opens the details page
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I click on the "ca-acls-button-add" button
    And I type in the "modal-textbox-cn" textbox text "ngcaacl-edit"
    And I click on the "modal-button-add-and-edit" button
    Then I should see "add-caacl-success" alert
    And I should be on "ca-acls/ngcaacl-edit" page
    And I should see the "ca-acls-tab-settings-textbox-description" element

  @cleanup
  Scenario: Delete the CA ACL opened for editing
    Given I delete CA ACL "ngcaacl-edit"

  @test
  Scenario: The name is required
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I click on the "ca-acls-button-add" button
    And I click on the "modal-button-add" button
    Then I should see "add-caacl-modal" modal
    And I should see "Enter a name for the CA ACL." in the "add-caacl-modal" element

    When I click on the "modal-button-cancel" button
    Then I should not see "add-caacl-modal" modal

  @seed
  Scenario: Create CA ACLs to search
    Given CA ACL "ngcaacl-search1" exists
    And CA ACL "ngcaacl-search2" exists

  @test
  Scenario: Search for a CA ACL
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I search for "ngcaacl-search1" in the data table
    Then I should see "ngcaacl-search1" entry in the data table
    And I should not see "ngcaacl-search2" entry in the data table

  @cleanup
  Scenario: Delete the searched CA ACLs
    Given I delete CA ACL "ngcaacl-search1"
    And I delete CA ACL "ngcaacl-search2"

  @seed
  Scenario: Create a CA ACL to disable
    Given CA ACL "ngcaacl-status" exists

  @test
  Scenario: Disable a CA ACL
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I select entry "ngcaacl-status" in the data table
    Then I should see the "ca-acls-button-disable" button is enabled
    And I should see the "ca-acls-button-enable" button is disabled

    When I click on the "ca-acls-button-disable" button
    Then I should see "disable-caacls-modal" modal

    When I click on the "modal-button-disable" button
    Then I should not see "disable-caacls-modal" modal
    And I should see "disable-caacls-success" alert

    When I search for "ngcaacl-status" in the data table
    Then I should see "ngcaacl-status" entry in the data table with attribute "Status" set to "Disabled"
    And CA ACL "ngcaacl-status" should show "Enabled: False"

  @test
  Scenario: Re-enable a CA ACL
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I select entry "ngcaacl-status" in the data table
    Then I should see the "ca-acls-button-enable" button is enabled
    And I should see the "ca-acls-button-disable" button is disabled

    When I click on the "ca-acls-button-enable" button
    Then I should see "enable-caacls-modal" modal

    When I click on the "modal-button-enable" button
    Then I should not see "enable-caacls-modal" modal
    And I should see "enable-caacls-success" alert

    When I search for "ngcaacl-status" in the data table
    Then I should see "ngcaacl-status" entry in the data table with attribute "Status" set to "Enabled"
    And CA ACL "ngcaacl-status" should show "Enabled: True"

  @cleanup
  Scenario: Delete the CA ACL whose status changed
    Given I delete CA ACL "ngcaacl-status"

  @seed
  Scenario: Create CA ACLs to delete
    Given CA ACL "ngcaacl-del1" exists
    And CA ACL "ngcaacl-del2" exists

  @test
  Scenario: Delete several CA ACLs
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I select entry "ngcaacl-del1" in the data table
    And I select entry "ngcaacl-del2" in the data table
    And I search for "ngcaacl-del" in the data table
    Then I should see "ngcaacl-del1" entry selected in the data table
    And I should see "ngcaacl-del2" entry selected in the data table

    When I click on the "ca-acls-button-delete" button
    Then I should see "delete-caacls-modal" modal
    And I should see "ngcaacl-del1" in the "delete-caacls-modal-entries" element
    And I should see "ngcaacl-del2" in the "delete-caacls-modal-entries" element

    When I click on the "modal-button-delete" button
    Then I should not see "delete-caacls-modal" modal
    And I should see "remove-caacls-success" alert
    And I should not see "ngcaacl-del1" entry in the data table
    And I should not see "ngcaacl-del2" entry in the data table
    And CA ACL "ngcaacl-del1" should not exist

  @cleanup
  Scenario: Delete leftovers of the deletion test
    Given I delete CA ACL "ngcaacl-del1"
    And I delete CA ACL "ngcaacl-del2"

  @test
  Scenario: The default CA ACL cannot be deleted
    Given I am logged in as admin
    And I am on "ca-acls" page
    And the CA ACL list is loaded

    When I select entry "hosts_services_caIPAserviceCert" in the data table
    And I click on the "ca-acls-button-delete" button
    Then I should see "delete-caacls-modal" modal

    When I click on the "modal-button-delete" button
    Then I should see "delete-caacls-error-0" alert
    And I should see "hosts_services_caIPAserviceCert" entry in the data table
