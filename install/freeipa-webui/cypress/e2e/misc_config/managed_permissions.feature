Feature: Managed permission attributes
  Attribute breakdown of managed permissions (legacy aci.js "managed" section)

  @test
  Scenario: A managed permission shows its default attributes
    Given I am logged in as admin
    When I navigate to "permissions/System: Read Service Delegations" page
    Then I should see "permissions-tab-settings-managed-notice" element
    And I should see "permissions-tab-settings-managed-ipapermdefaultattr" element
    And the "permissions-tab-settings-managed-ipapermdefaultattr" element should contain "memberprincipal"
    And the "permissions-tab-settings-managed-ipapermdefaultattr" element should contain "ipaallowedtarget"
    And I should see the "permissions-tab-settings-checkbox-ipapermright-read" checkbox is checked
    And the "permissions-tab-settings-checkbox-ipapermright-read" checkbox should be disabled

  @seed
  Scenario: Create a normal permission
    Given misc-config permission "mc_normal_perm" exists

  @test
  Scenario: A normal permission has no attribute breakdown
    Given I am logged in as admin
    And I am on "permissions/mc_normal_perm" page
    Then I should see "permissions-tab-settings-textbox-ipapermlocation" element
    And I should not see "permissions-tab-settings-managed-notice" element
    And I should not see "permissions-tab-settings-managed-ipapermdefaultattr" element

  @cleanup
  Scenario: Delete the normal permission
    Given I delete misc-config permission "mc_normal_perm"
