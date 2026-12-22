Feature: Self-service
  Basic users can edit the permitted fields on their profile, change their
  password and manage their own tokens and vaults. Other profiles and
  administrative pages redirect to their own profile.

  @seed
  Scenario: Create the self-service users
    # (left over by an interrupted run)
    Given the self-service test users "ss-user1" and "ss-user2" do not exist
    And User "ss-user1" "Self" "Service" exists and is using password "Secret123"
    And the password of "ss-user1" is changed from "Secret123" to "NewSecret123"
    And User "ss-user2" "Other" "Person" exists and is using password "Secret123"
    # the global policy allows one change per hour; the password scenario
    # changes the password again right away, and the new password expires
    # within the notification period (4 days)
    And the password policy of group "ss-group" for "ss-user1" has a minimum lifetime of 0 hours and a maximum lifetime of 2 days
    And OTP token "ss-token1" of "ss-user1" exists
    # FreeIPA 4.13.4 refuses vault_add_internal to non-admin users (the
    # framework's managed-permission check, also with `ipa vault-add`): the
    # admin creates the vault in the user's container and makes the user
    # its owner
    And standard vault "ss_vault" of "ss-user1" exists and is owned by the user

  @test
  Scenario: A self-service user lands on the own user page with the self-service menu
    When I log in as "ss-user1" with password "NewSecret123"
    Then I should be sent to the "active-users/ss-user1" page
    And I should see "self-service-user-own-label" element
    And the menu should have the "profile" entry
    And the menu should not have the "active-users" entry
    And the menu should have the "otp-tokens" entry
    And the menu should have the "vaults" entry
    And the menu should not have the "vault-config" entry
    And I should not see "nav-link-hosts" element
    # admin pages do not exist for self-service users
    When I navigate to "hosts" page
    Then I should be sent to the "active-users/ss-user1" page
    And I should see "self-service-user-own-label" element

  @test
  Scenario: A self-service user changes the fields the ACIs allow
    When I log in as "ss-user1" with password "NewSecret123"
    Then I should see "user-tab-settings-textbox-initials" element
    When I type in the "user-tab-settings-textbox-initials" textbox text "SSx"
    And I click on the "user-tab-settings-button-save" button
    Then I should see the "user-tab-settings-button-save" button is disabled
    And the IPA user "ss-user1" should have "Initials" "SSx"

  @test
  Scenario: Directory and other-user links return to the signed-in profile
    When I log in as "ss-user1" with password "NewSecret123"
    Then I should be sent to the "active-users/ss-user1" page
    When I navigate to "active-users/ss-user2" page
    Then I should be sent to the "active-users/ss-user1" page
    And I should see "self-service-user-own-label" element
    When I navigate to "active-users" page
    Then I should be sent to the "active-users/ss-user1" page
    And I should see "self-service-user-own-label" element

  @test
  Scenario: A self-service user adds an own OTP token with the reduced adder
    When I log in as "ss-user1" with password "NewSecret123"
    And I open the self-service user action "add-otp-token"
    Then I should see "add-otp-token-modal" element
    And I should not see "modal-select-owner" element
    And I should not see "modal-textbox-clock-interval" element
    When I type in the "modal-textbox-description" textbox text "ss token"
    And I click on the "modal-button-add" button
    Then I should see "configure-your-token-modal" element
    When I click on the "modal-button-ok" button
    Then the IPA user "ss-user1" should own an OTP token with description "ss token"

  @test
  Scenario: A self-service user manages the own OTP tokens
    When I log in as "ss-user1" with password "NewSecret123"
    Then I should be sent to the "active-users/ss-user1" page
    When I navigate to "otp-tokens" page
    Then I should see the "ss-token1" row
    # reduced adder on the OTP tokens page as well
    When I click on the "otp-tokens-button-add" button
    Then I should see "add-otp-token-modal" element
    And I should not see "modal-select-owner" element
    When I type in the "modal-textbox-description" textbox text "ss list token"
    And I click on the "modal-button-add" button
    Then I should see "configure-your-token-modal" element
    When I click on the "modal-button-ok" button
    Then the IPA user "ss-user1" should own an OTP token with description "ss list token"
    # details: no enable/disable in self-service, editable description
    When I navigate to "otp-tokens/ss-token1" page
    Then I should see "otp-tokens-tab-settings-textbox-description" element
    When I click on the "otp-tokens-tab-settings-kebab" kebab menu
    Then I should see "otp-tokens-tab-settings-kebab-delete" element
    And I should not see "otp-tokens-tab-settings-kebab-enable" element
    And I should not see "otp-tokens-tab-settings-kebab-disable" element
    When I click on the "otp-tokens-tab-settings-kebab" kebab menu
    And I type in the "otp-tokens-tab-settings-textbox-description" textbox text "changed by owner"
    And I click on the "otp-tokens-tab-settings-button-save" button
    Then the OTP token "ss-token1" should have the description "changed by owner"

  @test
  Scenario: A self-service user works with the own vaults
    When I log in as "ss-user1" with password "NewSecret123"
    Then I should be sent to the "active-users/ss-user1" page
    When I navigate to "vaults" page
    Then I should see the "ss_vault" row
    # the adder is limited to the own container (legacy vault.js:632)
    When I click on the "vaults-button-add" button
    Then I should see "add-vault-modal" element
    And I should see the "modal-radio-container-user" radio button is selected
    And the "modal-radio-container-shared" radio button should be disabled
    And the "modal-radio-container-service" radio button should be disabled
    And I should not see "modal-textbox-username" element
    When I click on the "modal-button-cancel" button
    Then I should not see "add-vault-modal" element
    # owners may change the vault
    When I navigate to "vaults/ss_vault" page
    Then I should see "vault-tab-settings-textarea-description" element
    When I type in the "vault-tab-settings-textarea-description" textbox text "changed by owner"
    And I click on the "vault-tab-settings-button-save" button
    Then I should see "save-vault-success" element
    And the vault "ss_vault" of "ss-user1" should have the description "changed by owner"

  # last: changes the password used by the scenarios above
  @test
  Scenario: A self-service user changes the own password
    When I log in as "ss-user1" with password "NewSecret123"
    And I click on the "user-tab-settings-change-password" button
    Then I should see "change-password-modal" element
    When I type in the "change-password-modal-textbox-current-password" textbox text "NewSecret123"
    And I type in the "change-password-modal-textbox-new-password" textbox text "OtherSecret123"
    And I type in the "change-password-modal-textbox-verify-password" textbox text "OtherSecret123"
    And I click on the "change-password-modal-button-change" button
    Then I should not see "change-password-modal" element
    When I log out
    And I log in as "ss-user1" with password "OtherSecret123"
    Then I should be sent to the "active-users/ss-user1" page
    # legacy header notice "Your password expires in N days"
    And I should see "self-service-password-expiry" element

  @cleanup
  Scenario: Delete the self-service users
    Given I delete the vault "ss_vault" and the vault container of "ss-user1"
    And the self-service test users "ss-user1" and "ss-user2" do not exist
    And I delete the password policy group "ss-group"
