Feature: User ID override settings
  Details and editing of a user ID override (legacy idoverrideuser details
  facet): attributes, SSH public keys, certificates and delete

  @seed
  Scenario: Seed: user, ID view and user ID override
    Given User "iro_user1" "Iro" "Userone" exists and is using password "Secret123"
    And view "iro_view1" exists
    And user "iro_user1" has an ID override in view "iro_view1"

  @test
  Scenario: Open a user ID override from the ID view
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users" page
    When I click on the "iro_user1" link in the table
    Then I should be on "id-views/iro_view1/override-users/iro_user1" page
    And I should see "idoverrideuser-tab-settings-anchor" element with text "iro_user1"
    And I should see "idoverrideuser-tab-settings-textbox-uid" element
    And I should see the "idoverrideuser-tab-settings-button-save" button is disabled

  @test
  Scenario: Edit the attributes of a user ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I type in the "idoverrideuser-tab-settings-textbox-uid" textbox text "iro_login"
    And I type in the "idoverrideuser-tab-settings-textbox-gecos" textbox text "Iro Override"
    And I type in the "idoverrideuser-tab-settings-textbox-uidnumber" textbox text "910000001"
    And I type in the "idoverrideuser-tab-settings-textbox-gidnumber" textbox text "910000002"
    And I type in the "idoverrideuser-tab-settings-textbox-loginshell" textbox text "/bin/zsh"
    And I type in the "idoverrideuser-tab-settings-textbox-homedirectory" textbox text "/home/iro_login"
    And I type in the "idoverrideuser-tab-settings-textarea-description" textbox text "edited from the UI"
    And I click on the "idoverrideuser-tab-settings-button-save" button
    Then I should see "idoverrideuser-save-success" alert

    When I click on the "idoverrideuser-tab-settings-button-refresh" button
    Then I should see "iro_login" in the "idoverrideuser-tab-settings-textbox-uid" textbox
    And I should see "Iro Override" in the "idoverrideuser-tab-settings-textbox-gecos" textbox
    And I should see "910000001" in the "idoverrideuser-tab-settings-textbox-uidnumber" textbox
    And I should see "910000002" in the "idoverrideuser-tab-settings-textbox-gidnumber" textbox
    And I should see "/bin/zsh" in the "idoverrideuser-tab-settings-textbox-loginshell" textbox
    And I should see "/home/iro_login" in the "idoverrideuser-tab-settings-textbox-homedirectory" textbox
    And I should see "edited from the UI" in the "idoverrideuser-tab-settings-textarea-description" textbox

  @test
  Scenario: Invalid UID numbers cannot be saved
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I type in the "idoverrideuser-tab-settings-textbox-uidnumber" textbox text "abc"
    Then I should see the "idoverrideuser-tab-settings-button-save" button is disabled
    When I click on the "idoverrideuser-tab-settings-button-revert" button
    Then I should see the "idoverrideuser-tab-settings-button-save" button is disabled

  @test
  Scenario: Add an SSH public key to a user ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I click on the "idoverrideuser-tab-settings-sshkeys-button-add" button
    Then I should see "ssh-public-key-modal" modal
    When I type the test SSH public key into "modal-textbox-ssh-public-key"
    And I click on the "modal-button-set" button
    Then I should not see "ssh-public-key-modal" modal
    And I should see "idoverrideuser-tab-settings-sshkeys-key-0" element
    When I click on the "idoverrideuser-tab-settings-button-save" button
    Then I should see "idoverrideuser-save-success" alert
    And user "iro_user1" in view "iro_view1" has the test SSH public key
    And I should see "idoverrideuser-tab-settings-sshkeys-key-0" element with text "SHA256:"

  @test
  Scenario: Remove the SSH public key of a user ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I click on the "idoverrideuser-tab-settings-sshkeys-button-remove-0" button
    Then I should see "idoverrideuser-tab-settings-sshkeys-empty" element
    When I click on the "idoverrideuser-tab-settings-button-save" button
    Then I should see "idoverrideuser-save-success" alert
    And I should see "idoverrideuser-tab-settings-sshkeys-empty" element

  @test
  Scenario: Add a certificate to a user ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I click on the "idoverrideuser-tab-settings-certificates-button-add" button
    Then I should see "idoverride-add-certificate-modal" modal
    When I type the test certificate into "modal-textbox-certificate"
    And I click on the "modal-button-add" button
    Then I should not see "idoverride-add-certificate-modal" modal
    And I should see "idoverride-add-certificate-success" alert
    And I should see "idoverrideuser-tab-settings-certificates-card-0" element with text "iro-test-user"
    And user "iro_user1" in view "iro_view1" has 1 certificate

  @test
  Scenario: Remove the certificate of a user ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I click on the "idoverrideuser-tab-settings-certificates-kebab-0" button
    And I click on the "idoverrideuser-tab-settings-certificates-remove" button
    Then I should see "idoverride-remove-certificate-modal" modal
    When I click on the "modal-button-confirm" button
    Then I should see "idoverride-remove-certificate-success" alert
    And I should see "idoverrideuser-tab-settings-certificates-empty" element
    And user "iro_user1" in view "iro_view1" has 0 certificates

  @test
  Scenario: Delete a user ID override from its page
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_user1" page
    When I click on the "idoverrideuser-tab-settings-kebab" button
    And I click on the "idoverrideuser-tab-settings-kebab-delete" button
    Then I should see "idoverrideuser-delete-modal" modal
    When I click on the "modal-button-confirm" button
    Then I should see "idoverrideuser-delete-success" alert
    And I should be on "id-views/iro_view1/override-users" page
    And I should not see "iro_user1" entry in the data table

  @test
  Scenario: Unknown user ID override
    Given I am logged in as admin
    And I am on "id-views/iro_view1/override-users/iro_nobody" page
    Then I should see "idoverrideuser-not-found" element
    When I click on the "idoverrideuser-button-back" button
    Then I should be on "id-views/iro_view1/override-users" page

  @cleanup
  Scenario: Cleanup: user and ID view
    Given I remove view "iro_view1"
    And I remove user "iro_user1"
