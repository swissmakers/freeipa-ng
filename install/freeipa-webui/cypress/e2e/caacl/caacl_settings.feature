Feature: CA ACL settings
  Details of a CA ACL: description, categories, member tables and actions
  (legacy caacl details facet)

  @seed
  Scenario: Create a CA ACL with a user
    Given CA ACL "ngcaacl-set" exists
    And CA ACL "ngcaacl-set" has members "caacl-add-user|--users=admin"

  @test
  Scenario: Modify the description
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I type in the "ca-acls-tab-settings-textbox-description" textbox text "changed by e2e"
    Then I should see the "ca-acls-tab-settings-button-save" button is enabled

    When I click on the "ca-acls-tab-settings-button-save" button
    Then I should see "caacl-save-success" alert
    And I should see the "ca-acls-tab-settings-button-save" button is disabled
    And CA ACL "ngcaacl-set" should show "Description: changed by e2e"

  @test
  Scenario: Revert a change
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I type in the "ca-acls-tab-settings-textbox-description" textbox text "not saved"
    And I click on the "ca-acls-tab-settings-button-revert" button
    Then I should see "changed by e2e" in the "ca-acls-tab-settings-textbox-description" textbox
    And I should see the "ca-acls-tab-settings-button-save" button is disabled

  @test
  Scenario: Add a certificate profile
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I click on the "settings-button-add-certprofile" button
    Then I should see "dual-list-modal" modal
    And I should see "item-caIPAserviceCert" dual list item on the left

    When I click on "item-caIPAserviceCert" dual list item
    Then I should see "item-caIPAserviceCert" dual list item selected

    When I click on the "dual-list-add-selected" button
    Then I should see "item-caIPAserviceCert" dual list item on the right

    When I click on the "modal-button-add" button
    Then I should not see "dual-list-modal" modal
    And I should see "add-member-success" alert
    And I should see "caIPAserviceCert" entry in the data table
    And CA ACL "ngcaacl-set" should show "Profiles: caIPAserviceCert"

  @test
  Scenario: Add a user group
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I click on the "ca-acls-tab-settings-tab-group" tab
    And I click on the "settings-button-add-group" button
    Then I should see "dual-list-modal" modal

    When I search for "admins" in the dual list
    And I click on "item-admins" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "add-member-success" alert
    And I should see "admins" entry in the data table
    And CA ACL "ngcaacl-set" should show "User Groups: admins"

  @test
  Scenario: Remove a user
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    Then I should see "admin" entry in the data table
    When I select entry "admin" in the settings data table "user"
    And I click on the "settings-button-delete-user" button
    Then I should see "remove-caacl-members-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "remove-caacl-members-modal" modal
    And I should see "remove-member-success" alert
    And I should not see "admin" entry in the data table
    And CA ACL "ngcaacl-set" should not show "Users: admin"

  @test
  Scenario: Allowing anyone removes the specified groups
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I click on the "ca-acls-tab-settings-toggle-group-usercategory-all" button
    Then I should see the "ca-acls-tab-settings-toggle-group-usercategory-all" toggle button is pressed
    And I should see the "ca-acls-clear-warning-usercategory" element

    When I click on the "ca-acls-tab-settings-button-save" button
    Then I should see "caacl-save-success" alert
    And CA ACL "ngcaacl-set" should show "User category: all"
    And CA ACL "ngcaacl-set" should not show "User Groups: admins"

  @test
  Scenario: Specify a host instead of any host
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I click on the "ca-acls-tab-settings-toggle-group-hostcategory-all" button
    And I click on the "ca-acls-tab-settings-button-save" button
    Then I should see "caacl-save-success" alert
    And CA ACL "ngcaacl-set" should show "Host category: all"

    When I click on the "ca-acls-tab-settings-toggle-group-hostcategory-specified" button
    And I click on the "settings-button-add-host" button
    Then I should see "dual-list-modal" modal

    When I search for "webui1" in the dual list
    And I click on "item-webui1.ipa.test" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "add-member-success" alert
    And I should see "webui1.ipa.test" entry in the data table
    And CA ACL "ngcaacl-set" should not show "Host category"
    And CA ACL "ngcaacl-set" should show "Hosts: webui1.ipa.test"

  @test
  Scenario: Add a service and a CA
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-set" page
    And the CA ACL details are loaded

    When I click on the "settings-button-add-service" button
    And I search for "HTTP/webui1" in the dual list
    And I click on "item-HTTP/webui1.ipa.test@IPA.TEST" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "add-member-success" alert
    And I should see "HTTP/webui1.ipa.test@IPA.TEST" entry in the data table

    When I click on the "settings-button-add-ca" button
    And I click on "item-ipa" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "add-member-success" alert
    And I should see "ipa" entry in the data table
    And CA ACL "ngcaacl-set" should show "Services: HTTP/webui1.ipa.test@IPA.TEST"
    And CA ACL "ngcaacl-set" should show "CAs: ipa"

  @cleanup
  Scenario: Delete the CA ACL of the settings tests
    Given I delete CA ACL "ngcaacl-set"

  @seed
  Scenario: Create a CA ACL and a host group
    Given CA ACL "ngcaacl-hg" exists
    And host group "ngcaacl-hostgroup" exists

  @test
  Scenario: Add a host group
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-hg" page
    And the CA ACL details are loaded

    When I click on the "ca-acls-tab-settings-tab-hostgroup" tab
    And I click on the "settings-button-add-hostgroup" button
    And I search for "ngcaacl-hostgroup" in the dual list
    And I click on "item-ngcaacl-hostgroup" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "add-member-success" alert
    And I should see "ngcaacl-hostgroup" entry in the data table
    And CA ACL "ngcaacl-hg" should show "Host Groups: ngcaacl-hostgroup"

  @test
  Scenario: Disable and enable from the actions menu
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-hg" page
    And the CA ACL details are loaded

    When I click on the "ca-acls-tab-settings-kebab" kebab menu
    And I click on the "ca-acls-tab-settings-kebab-disable" button
    Then I should see "disable-caacls-modal" modal

    When I click on the "modal-button-disable" button
    Then I should see "disable-caacls-success" alert
    And I should see "Disabled" in the "ca-acls-status" element
    And CA ACL "ngcaacl-hg" should show "Enabled: False"

    When I click on the "ca-acls-tab-settings-kebab" kebab menu
    And I click on the "ca-acls-tab-settings-kebab-enable" button
    And I click on the "modal-button-enable" button
    Then I should see "enable-caacls-success" alert
    And I should see "Enabled" in the "ca-acls-status" element

  @test
  Scenario: Delete from the actions menu
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-hg" page
    And the CA ACL details are loaded

    When I click on the "ca-acls-tab-settings-kebab" kebab menu
    And I click on the "ca-acls-tab-settings-kebab-delete" button
    Then I should see "delete-caacls-modal" modal

    When I click on the "modal-button-delete" button
    Then I should see "remove-caacls-success" alert
    And I should be on "ca-acls" page
    And CA ACL "ngcaacl-hg" should not exist

  @cleanup
  Scenario: Delete the host group test data
    Given I delete CA ACL "ngcaacl-hg"
    And I delete host group "ngcaacl-hostgroup"

  @test
  Scenario: Unknown CA ACLs show a not found page
    Given I am logged in as admin
    And I am on "ca-acls/ngcaacl-missing" page
    Then I should see the "ca-acls-not-found" element
