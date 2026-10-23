Feature: freeipa-ng foundation
  Cross-cutting behaviour of the freeipa-ng web UI: API version, user menu,
  customization, theme, translations, former placeholders and session expiry

  @test
  Scenario: Commands carry the API version reported by the server
    Given I record the JSON-RPC requests
    And I am logged in as admin
    When I navigate to "hosts" page
    Then I should see "hosts-button-refresh" element
    And every recorded JSON-RPC request carries the server API version

  @test
  Scenario: User menu has the entries of the legacy user menu
    Given I am logged in as admin
    When I open the user menu
    Then I should see "toolbar-button-profile" element
    And I should see "toolbar-button-change-password" element
    And I should see "toolbar-button-customization" element
    And I should see "toolbar-button-about" element
    And I should see "toolbar-button-logout" element

  @test
  Scenario: Profile opens the own user page
    Given I am logged in as admin
    And I should be on "active-users" page
    When I open the user menu
    And I click on the "toolbar-button-profile" button
    Then I should be on "active-users/admin" page

  @test
  Scenario: About shows server and API version
    Given I am logged in as admin
    When I open the user menu
    And I click on the "toolbar-button-about" button
    Then I should see "about-modal" element
    And the "about-modal-api-version" element should match "^2\.\d+$"
    And the "about-modal-server-version" element should match "^\d+\.\d+"

  @test
  Scenario: Customization sets the default page size
    Given I am logged in as admin
    When I open the user menu
    And I click on the "toolbar-button-customization" button
    And I clear the "customization-modal-textbox-page-size" textbox
    And I type in the "customization-modal-textbox-page-size" textbox text "20"
    And I click on the "customization-modal-button-save" button
    Then I should see "customization-saved" alert
    And the preferred table page size should be 20

  @test
  Scenario: German translation of the menu
    Given I am logged in as admin
    When I open the user menu
    And I click on the "toolbar-button-customization" button
    And I choose "de" in the "customization-modal-select-language" form select
    And I click on the "customization-modal-button-save" button
    Then the navigation should contain "Identität"
    When I open the user menu
    And I click on the "toolbar-button-customization" button
    And I choose "en" in the "customization-modal-select-language" form select
    And I click on the "customization-modal-button-save" button
    Then the navigation should contain "Identity"

  @test
  Scenario: Dark theme toggle
    Given I am logged in as admin
    When I click on the "toolbar-button-theme" button
    Then the dark theme should be active
    When I click on the "toolbar-button-theme" button
    Then the dark theme should not be active

  # Every legacy menu entry has a real page now (the placeholder mechanism
  # is covered by src/navigation/navigation.test.tsx)
  @test
  Scenario Outline: Pages that were placeholders are implemented: <page>
    Given I am logged in as admin
    When I navigate to "<page>" page
    Then I should see a page title
    And I should not see "placeholder-page" element

    Examples:
      | page                    |
      | certificates            |
      | certificate-profiles    |
      | ca-acls                 |
      | certificate-authorities |
      | vaults                  |
      | vault-config            |
      | topology-suffixes       |
      | servers                 |
      | server-roles            |
      | domain-level            |
      | locations               |
      | hbac-test               |
      | realm-domains           |
      | passkey-configuration   |
      | api-browser             |

  @test
  Scenario: Expired session asks for the password and repeats the request
    Given I am logged in as admin
    And I am on "hosts" page
    And I should see the "hosts-button-refresh" button is enabled
    When my session expires
    And I click on the "hosts-button-refresh" button
    Then I should see "reauth-modal" element
    When I type the admin password in the session dialog
    And I click on the "reauth-modal-button-login" button
    Then I should not see "reauth-modal" element
    And I should be on "hosts" page
    And I should be logged in as "Administrator"

  @seed
  Scenario: Create a self-service user
    Given User "ngselfservice" "Self" "Service" exists and is using password "Secret123"

  @test
  Scenario: Self-service users get the self-service menu and their profile
    When I log in as "ngselfservice" with expired password "Secret123" and new password "NewSecret123"
    Then I should be on "active-users/ngselfservice" page
    And I should be logged in as "Self Service"
    And the navigation should contain the "nav-link-active-users" link
    And the navigation should contain the "nav-link-otp-tokens" link
    And I should not see "nav-link-hosts" element
    When I navigate to "hosts" page
    Then I should be on "active-users/ngselfservice" page

  @cleanup
  Scenario: Delete the self-service user
    Given I delete user "ngselfservice"
