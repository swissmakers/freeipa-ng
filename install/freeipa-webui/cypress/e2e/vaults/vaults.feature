Feature: Vaults
  Search, add, modify and delete user, service and shared vaults, manage
  their members and owners, vault containers and the vault configuration.

  @test
  Scenario: Add a standard shared vault
    Given I am logged in as admin
    And I am on "shared-vaults" page

    When I click on the "vaults-button-add" button
    Then I should see "add-vault-modal" modal
    And I should see the "modal-radio-container-shared" radio button is selected
    And I should see the "modal-radio-type-standard" radio button is selected

    When I type in the "modal-textbox-vault-name" textbox text "ngv_shared"
    Then I should see "ngv_shared" in the "modal-textbox-vault-name" textbox

    When I type in the "modal-textbox-description" textbox text "e2e shared vault"
    And I click on the "modal-button-add" button
    Then I should not see "add-vault-modal" modal
    And I should see "add-vault-success" alert

    When I search for "ngv_shared" in the data table
    Then I should see "ngv_shared" entry in the data table
    And the IPA CLI shows vault "ngv_shared" in container "shared" with type "standard"

  @test
  Scenario: Modify the description of a shared vault
    Given I am logged in as admin
    And I am on "shared-vaults/ngv_shared" page
    Then I should see "ngv_shared" in the "vault-tab-settings-textbox-cn" textbox
    And I should see "Standard" in the "vault-tab-settings-textbox-type" textbox

    When I type in the "vault-tab-settings-textarea-description" textbox text "changed in the UI"
    And I click on the "vault-tab-settings-button-save" button
    Then I should see "save-vault-success" alert
    And the IPA CLI shows vault "ngv_shared" in container "shared" with "Description" "changed in the UI"

  @test
  Scenario: Add and remove a member user
    Given I am logged in as admin
    And I am on "shared-vaults/ngv_shared/member_user" page

    When I click on the "vault-members-button-add" button
    Then I should see "vault-members-add-modal" modal

    When I search for "admin" in the dual list
    And I click on "item-admin" dual list item
    And I click on the "dual-list-add-selected" button
    Then I should see "item-admin" dual list item on the right

    When I click on the "modal-button-add" button
    Then I should not see "vault-members-add-modal" modal
    And I should see "vault-members-add-success" alert
    And I should see "admin" entry in the data table
    And the IPA CLI shows vault "ngv_shared" in container "shared" with "Member users" "admin"

    When I check entry "admin" in the data table
    And I click on the "vault-members-button-delete" button
    Then I should see "vault-members-delete-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "vault-members-delete-modal" modal
    And I should see "vault-members-remove-success" alert
    And I should not see "admin" entry in the data table

  @test
  Scenario: Add a user group as owner
    Given I am logged in as admin
    And I am on "shared-vaults/ngv_shared/owner_user" page
    Then I should see "admin" entry in the data table

    When I click on the "vault-owners-tab-group" tab
    Then I should see "vault-owners-tab-group" tab selected
    And I should see "No user groups" text

    When I click on the "vault-owners-button-add" button
    Then I should see "vault-members-add-modal" modal

    When I search for "admins" in the dual list
    And I click on "item-admins" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "vault-owners-add-success" alert
    And I should see "admins" entry in the data table
    And the IPA CLI shows vault "ngv_shared" in container "shared" with "Owner groups" "admins"

  @cleanup
  Scenario: Delete the shared vault
    Given I delete vault "ngv_shared" in container "shared"

  @test
  Scenario: Add a vault for a user and delete it from the list
    Given I am logged in as admin
    And I am on "user-vaults" page

    When I click on the "vaults-button-add" button
    Then I should see "add-vault-modal" modal
    And I should see the "modal-radio-container-user" radio button is selected

    When I type in the "modal-textbox-username" textbox text "admin"
    And I click on the "modal-textbox-username-option-admin" button
    Then I should see "admin" in the "modal-textbox-username" textbox

    When I type in the "modal-textbox-vault-name" textbox text "ngv_user"
    And I click on the "modal-button-add" button
    Then I should not see "add-vault-modal" modal
    And I should see "add-vault-success" alert
    And I should see "admin/ngv_user" entry in the data table

    When I check entry "admin/ngv_user" in the data table
    And I click on the "vaults-button-delete" button
    Then I should see "delete-vaults-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "delete-vaults-modal" modal
    And I should see "remove-vaults-success" alert
    And I should not see "admin/ngv_user" entry in the data table

  @cleanup
  Scenario: Delete the user vault
    Given I delete vault "ngv_user" in container "user admin"

  @seed
  Scenario: Create a service vault
    Given standard vault "ngv_service" exists in container "service HTTP/webui1.ipa.test@IPA.TEST"

  @test
  Scenario: Open a service vault from the service vaults
    Given I am logged in as admin
    And I am on "service-vaults" page

    When I search for "ngv_service" in the data table
    Then I should see "HTTP/webui1.ipa.test@IPA.TEST/ngv_service" entry in the data table

    When I navigate to "service-vaults/HTTP%252Fwebui1.ipa.test%2540IPA.TEST/ngv_service" page
    Then I should see "ngv_service" in the "vault-tab-settings-textbox-cn" textbox
    And I should see the "vault-tab-settings-container" element containing "Service HTTP/webui1.ipa.test@IPA.TEST"

  @cleanup
  Scenario: Delete the service vault
    Given I delete vault "ngv_service" in container "service HTTP/webui1.ipa.test@IPA.TEST"

  @seed
  Scenario: Create a vault of the admin user
    Given standard vault "ngv_own" exists in container "user admin"

  @test
  Scenario: Manage the owners of my vault container
    Given I am logged in as admin
    And I am on "vaults" page
    Then I should see "ngv_own" entry in the data table

    When I click on the "vaults-kebab" kebab menu
    And I click on the "vaults-kebab-container" menu item
    Then I should be on "vault-containers/own" page
    And I should see "ngv_own" entry in the data table

    When I click on the "vault-container-tab-owners" tab
    Then I should see "admin" entry in the data table

    When I click on the "vault-owners-tab-group" tab
    Then I should see "vault-owners-tab-group" tab selected

    When I click on the "vault-owners-button-add" button
    And I search for "admins" in the dual list
    And I click on "item-admins" dual list item
    And I click on the "dual-list-add-selected" button
    And I click on the "modal-button-add" button
    Then I should see "vault-owners-add-success" alert
    And I should see "admins" entry in the data table

    When I check entry "admins" in the data table
    And I click on the "vault-owners-button-delete" button
    And I click on the "modal-button-delete" button
    Then I should see "vault-owners-remove-success" alert
    And I should not see "admins" entry in the data table

  @cleanup
  Scenario: Delete the vault of the admin user
    Given I delete vault "ngv_own" in container "user admin"

  @test
  Scenario: Vault configuration shows the KRA
    Given I am logged in as admin
    And I am on "vault-config" page
    Then I should see the "vault-config-kra-servers" element containing "webui1.ipa.test"
    And I should see the "vault-config-kra-status" element containing "Enabled"
    And I should see the "vault-config-wrapping" element containing "aes-128-cbc"
    And I should see the "vault-config-textarea-transport-cert" textarea starting with "-----BEGIN CERTIFICATE-----"
