Feature: User passkeys and additional user fields
  Passkey mappings of users and stage users, passkey authentication type,
  display name, initials, fax number and car license (legacy user.js)

  @seed
  Scenario: Create the test users
    Given misc-config user "mc_passkey_user" exists
    And misc-config stage user "mc_passkey_stage" exists

  @test
  Scenario: Edit display name, initials, fax, car license and passkey auth type
    Given I am logged in as admin
    And I am on "active-users/mc_passkey_user" page
    Then I should see "user-tab-settings-textbox-displayname" element
    When I type in the "user-tab-settings-textbox-displayname" textbox text "Misc C."
    And I type in the "user-tab-settings-textbox-initials" textbox text "MC"
    And I add "+41 44 555 00 00" to "user-tab-settings-facsimiletelephonenumber" textbox list
    And I add "ZH 4242" to "user-tab-settings-carlicense" textbox list
    And I click on the "user-tab-settings-checkbox-ipauserauthtype-passkey" checkbox
    And I click on the "user-tab-settings-button-save" button
    Then I should see "save-success" alert
    And the IPA command "user-show mc_passkey_user --all --raw" prints "displayName: Misc C."
    And the IPA command "user-show mc_passkey_user --all --raw" prints "initials: MC"
    And the IPA command "user-show mc_passkey_user --all --raw" prints "facsimileTelephoneNumber: +41 44 555 00 00"
    And the IPA command "user-show mc_passkey_user --all --raw" prints "carLicense: ZH 4242"
    And the IPA command "user-show mc_passkey_user --all --raw" prints "ipauserauthtype: passkey"

  @test
  Scenario: Add and remove a passkey of a user
    Given I am logged in as admin
    And I am on "active-users/mc_passkey_user" page
    Then I should see "user-tab-settings-passkeys-empty" element
    When I add the test passkey in "user-tab-settings-passkeys"
    Then I should see "passkey-add-success" alert
    And I should see the test passkey in "user-tab-settings-passkeys"
    And the IPA command "user-show mc_passkey_user --all --raw" prints "ipapasskey: passkey:"

    When I remove the test passkey in "user-tab-settings-passkeys"
    Then I should see "passkey-remove-success" alert
    And I should not see the test passkey in "user-tab-settings-passkeys"

  @test
  Scenario: Add and remove a passkey of a stage user
    Given I am logged in as admin
    And I am on "stage-users/mc_passkey_stage" page
    Then I should see "user-tab-settings-passkeys" element
    When I add the test passkey in "user-tab-settings-passkeys"
    Then I should see "passkey-add-success" alert
    And I should see the test passkey in "user-tab-settings-passkeys"
    And the IPA command "stageuser-show mc_passkey_stage --all --raw" prints "ipapasskey: passkey:"

    When I remove the test passkey in "user-tab-settings-passkeys"
    Then I should see "passkey-remove-success" alert

  @cleanup
  Scenario: Delete the test users
    Given I delete misc-config user "mc_passkey_user"
    And I delete misc-config stage user "mc_passkey_stage"
