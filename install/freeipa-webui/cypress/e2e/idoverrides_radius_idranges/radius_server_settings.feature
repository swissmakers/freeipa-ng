Feature: RADIUS server settings
  Details and editing of a RADIUS proxy server, change of its secret and
  delete (legacy radiusproxy details facet)

  @seed
  Scenario: Seed: RADIUS server
    Given RADIUS server "iro_radius1" exists with server "radius1.ipa.test"

  @test
  Scenario: Open a RADIUS server from the list
    Given I am logged in as admin
    And I am on "radius-servers" page
    When I click on the "iro_radius1" link in the table
    Then I should be on "radius-servers/iro_radius1" page
    And I should see "radius1.ipa.test" in the "radius-server-tab-settings-textbox-ipatokenradiusserver" textbox
    And I should see the "radius-server-tab-settings-textbox-cn" textbox is read-only

  @test
  Scenario: Edit the settings of a RADIUS server
    Given I am logged in as admin
    And I am on "radius-servers/iro_radius1" page
    When I type in the "radius-server-tab-settings-textbox-ipatokenradiusserver" textbox text "radius2.ipa.test:1812"
    And I type in the "radius-server-tab-settings-textbox-ipatokenusermapattribute" textbox text "mail"
    And I type in the "radius-server-tab-settings-textbox-ipatokenradiustimeout" textbox text "7"
    And I type in the "radius-server-tab-settings-textbox-ipatokenradiusretries" textbox text "4"
    And I type in the "radius-server-tab-settings-textarea-description" textbox text "Proxy for tokens"
    And I click on the "radius-server-tab-settings-button-save" button
    Then I should see "radius-server-save-success" alert

    When I click on the "radius-server-tab-settings-button-refresh" button
    Then I should see "radius2.ipa.test:1812" in the "radius-server-tab-settings-textbox-ipatokenradiusserver" textbox
    And I should see "mail" in the "radius-server-tab-settings-textbox-ipatokenusermapattribute" textbox
    And I should see "7" in the "radius-server-tab-settings-textbox-ipatokenradiustimeout" textbox
    And I should see "4" in the "radius-server-tab-settings-textbox-ipatokenradiusretries" textbox
    And I should see "Proxy for tokens" in the "radius-server-tab-settings-textarea-description" textbox

  @test
  Scenario: The server of a RADIUS server is required
    Given I am logged in as admin
    And I am on "radius-servers/iro_radius1" page
    When I clear the "radius-server-tab-settings-textbox-ipatokenradiusserver" textbox
    Then I should see the "radius-server-tab-settings-button-save" button is disabled

  @test
  Scenario: Change the secret of a RADIUS server
    Given I am logged in as admin
    And I am on "radius-servers/iro_radius1" page
    When I click on the "radius-server-tab-settings-kebab" button
    And I click on the "radius-server-tab-settings-kebab-change-secret" button
    Then I should see "radius-server-secret-modal" modal

    When I type in the "modal-textbox-secret" textbox text "NewSecret456"
    And I type in the "modal-textbox-secret-verify" textbox text "Other"
    Then I should see the "modal-button-save" button is disabled

    When I type in the "modal-textbox-secret-verify" textbox text "NewSecret456"
    And I click on the "modal-button-save" button
    Then I should not see "radius-server-secret-modal" modal
    And I should see "radius-server-secret-success" alert
    And RADIUS server "iro_radius1" has secret "NewSecret456"

  @test
  Scenario: Delete a RADIUS server from its page
    Given I am logged in as admin
    And I am on "radius-servers/iro_radius1" page
    When I click on the "radius-server-tab-settings-kebab" button
    And I click on the "radius-server-tab-settings-kebab-delete" button
    Then I should see "radius-server-delete-modal" modal
    When I click on the "modal-button-confirm" button
    Then I should see "radius-server-delete-success" alert
    And I should be on "radius-servers" page

  @cleanup
  Scenario: Cleanup: RADIUS server
    Given I remove RADIUS server "iro_radius1"
