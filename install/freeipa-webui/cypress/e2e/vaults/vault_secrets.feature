Feature: Vault secrets
  Archive and retrieve vault secrets with browser-side encryption (KRA
  transport wrapping, symmetric and asymmetric vault encryption). Every
  result is cross-checked with the ipa command line client.

  @seed
  Scenario: Create a standard vault
    Given standard vault "ngv_std" exists in container "shared"

  @test
  Scenario: Archive a standard secret in the browser and read it with the CLI
    Given I am logged in as admin
    And I am on "shared-vaults/ngv_std/secret" page

    When I type in the "vault-secret-textarea-data" textbox text "secret from the browser"
    And I click on the "vault-secret-button-archive" button
    Then I should see "vault-archive-confirm-modal" modal

    When I click on the "modal-button-archive" button
    Then I should not see "vault-archive-confirm-modal" modal
    And I should see "vault-archive-success" alert
    And the IPA CLI retrieves "secret from the browser" from vault "ngv_std" in container "shared"

  @test
  Scenario: Retrieve a standard secret archived with the CLI
    Given the IPA CLI archives "secret from the CLI" in vault "ngv_std" in container "shared"
    And I am logged in as admin
    And I am on "shared-vaults/ngv_std/secret" page

    When I click on the "vault-secret-button-retrieve" button
    Then I should see "secret from the CLI" as retrieved secret

  @cleanup
  Scenario: Delete the standard vault
    Given I delete vault "ngv_std" in container "shared"

  @test
  Scenario: Add a symmetric vault and archive a secret in the browser
    Given I am logged in as admin
    And I am on "shared-vaults" page

    When I click on the "vaults-button-add" button
    And I type in the "modal-textbox-vault-name" textbox text "ngv_sym"
    And I click on the "modal-radio-type-symmetric" radio button
    And I type in the "modal-textbox-password" textbox text "VaultPass42"
    And I type in the "modal-textbox-password-verify" textbox text "VaultPass42"
    And I click on the "modal-button-add" button
    Then I should not see "add-vault-modal" modal
    And I should see "add-vault-success" alert
    And the IPA CLI shows vault "ngv_sym" in container "shared" with type "symmetric"
    And the IPA CLI retrieves "" from vault "ngv_sym" in container "shared" with password "VaultPass42"

    When I navigate to "shared-vaults/ngv_sym/secret" page
    And I type in the "vault-secret-textarea-data" textbox text "symmetric secret"
    And I type in the "vault-secret-textbox-archive-password" textbox text "VaultPass42"
    And I click on the "vault-secret-button-archive" button
    And I click on the "modal-button-archive" button
    Then I should see "vault-archive-success" alert
    And the IPA CLI retrieves "symmetric secret" from vault "ngv_sym" in container "shared" with password "VaultPass42"

  @test
  Scenario: A wrong vault password is refused in the browser
    Given I am logged in as admin
    And I am on "shared-vaults/ngv_sym/secret" page

    When I type in the "vault-secret-textbox-retrieve-password" textbox text "WrongPass"
    And I click on the "vault-secret-button-retrieve" button
    Then I should see the "vault-secret-retrieve-error" element containing "Invalid credentials"

    When I type in the "vault-secret-textarea-data" textbox text "must not be stored"
    And I type in the "vault-secret-textbox-archive-password" textbox text "WrongPass"
    And I click on the "vault-secret-button-archive" button
    And I click on the "modal-button-archive" button
    Then I should see the "vault-secret-archive-error" element containing "Invalid credentials"
    And the IPA CLI retrieves "symmetric secret" from vault "ngv_sym" in container "shared" with password "VaultPass42"

  @test
  Scenario: Retrieve a symmetric secret archived with the CLI
    Given the IPA CLI archives "from the CLI with a password" in vault "ngv_sym" in container "shared" with password "VaultPass42"
    And I am logged in as admin
    And I am on "shared-vaults/ngv_sym/secret" page

    When I type in the "vault-secret-textbox-retrieve-password" textbox text "VaultPass42"
    And I click on the "vault-secret-button-retrieve" button
    Then I should see "from the CLI with a password" as retrieved secret

  @test
  Scenario: Change the password of a symmetric vault
    Given I am logged in as admin
    And I am on "shared-vaults/ngv_sym" page

    When I click on the "vault-tab-settings-kebab" kebab menu
    And I click on the "vault-tab-settings-kebab-change-key" menu item
    Then I should see "change-vault-key-modal" modal

    When I type in the "modal-textbox-old-password" textbox text "VaultPass42"
    And I type in the "modal-textbox-new-password" textbox text "NewVaultPass43"
    And I type in the "modal-textbox-new-password-verify" textbox text "NewVaultPass43"
    And I click on the "modal-button-change" button
    Then I should not see "change-vault-key-modal" modal
    And I should see "vault-key-changed" alert
    And the IPA CLI retrieves "from the CLI with a password" from vault "ngv_sym" in container "shared" with password "NewVaultPass43"

  @cleanup
  Scenario: Delete the symmetric vault
    Given I delete vault "ngv_sym" in container "shared"

  @test
  Scenario: Add an asymmetric vault, archive in the browser, retrieve with the key pair
    Given I am logged in as admin
    And I am on "shared-vaults" page

    When I click on the "vaults-button-add" button
    And I type in the "modal-textbox-vault-name" textbox text "ngv_asym"
    And I click on the "modal-radio-type-asymmetric" radio button
    And I load the test public key into "modal-textarea-public-key"
    And I click on the "modal-button-add" button
    Then I should not see "add-vault-modal" modal
    And I should see "add-vault-success" alert
    And the IPA CLI shows vault "ngv_asym" in container "shared" with type "asymmetric"

    When I navigate to "shared-vaults/ngv_asym/secret" page
    And I type in the "vault-secret-textarea-data" textbox text "asymmetric secret"
    And I click on the "vault-secret-button-archive" button
    And I click on the "modal-button-archive" button
    Then I should see "vault-archive-success" alert
    And the IPA CLI retrieves "asymmetric secret" from vault "ngv_asym" in container "shared" with the test private key

    When I load the test private key into "vault-secret-textarea-private-key"
    And I click on the "vault-secret-button-retrieve" button
    Then I should see "asymmetric secret" as retrieved secret

  @cleanup
  Scenario: Delete the asymmetric vault
    Given I delete vault "ngv_asym" in container "shared"
