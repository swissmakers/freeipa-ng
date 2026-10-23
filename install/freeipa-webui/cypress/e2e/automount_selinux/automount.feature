Feature: Automount locations, maps and keys
  Locations with their maps (direct and indirect), keys and the file export
  (legacy automount.js, automountlocation_tofiles)

  @test
  Scenario: Add an automount location and open it
    Given I am logged in as admin
    And I am on "automount-locations" page

    When I click on the "automount-locations-button-add" button
    Then I should see "add-automount-location-modal" modal

    When I type in the "modal-textbox-automount-location-name" textbox text "ng_e2e_loc"
    And I click on the "modal-button-add-and-edit" button
    Then I should not see "add-automount-location-modal" modal
    And I should see "add-automount-location-success" alert
    And I should be on "automount-locations/ng_e2e_loc" page
    And I should see "automount-location-tab-maps" tab selected
    And I should see "auto.master" entry in the data table
    And I should see "auto.direct" entry in the data table

  @test
  Scenario: Find the location in the list
    Given I am logged in as admin
    And I am on "automount-locations" page

    When I search for "ng_e2e_loc" in the data table
    Then I should see "ng_e2e_loc" entry in the data table

    When I click on the "ng_e2e_loc" link
    Then I should be on "automount-locations/ng_e2e_loc" page

    When I click on the "automount-location-tab-settings" tab
    Then I should be on "automount-locations/ng_e2e_loc/settings" page
    And I should see "ng_e2e_loc" in the "automount-location-tab-settings-textbox-cn" textbox

  @test
  Scenario: Add a direct map
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc" page

    When I click on the "automount-maps-button-add" button
    Then I should see "add-automount-map-modal" modal
    And I should see the "modal-radio-direct" radio button is selected

    When I type in the "modal-textbox-automountmapname" textbox text "auto.ngdirect"
    And I type in the "modal-textarea-description" textbox text "direct test map"
    And I click on the "modal-button-add" button
    Then I should not see "add-automount-map-modal" modal
    And I should see "add-automount-map-success" alert
    And I should see "auto.ngdirect" entry in the data table

  @test
  Scenario: Add an indirect map with its mount point
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc" page

    When I click on the "automount-maps-button-add" button
    Then I should see "add-automount-map-modal" modal

    When I click on the "modal-radio-indirect" radio button
    And I type in the "modal-textbox-automountmapname" textbox text "auto.nghome"
    And I type in the "modal-textbox-key" textbox text "/nghome"
    And I click on the "modal-button-add-and-edit" button
    Then I should not see "add-automount-map-modal" modal
    And I should see "add-automount-map-success" alert
    And I should be on "automount-locations/ng_e2e_loc/maps/auto.nghome" page
    And I should see "automount-map-tab-keys" tab selected

    # the mount point is a key of auto.master
    When I navigate to "automount-locations/ng_e2e_loc/maps/auto.master" page
    Then I should see "/nghome" entry in the data table

  @test
  Scenario: Add, change and delete an automount key
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc/maps/auto.nghome" page

    When I click on the "automount-keys-button-add" button
    Then I should see "add-automount-key-modal" modal

    When I type in the "modal-textbox-automountkey" textbox text "*"
    And I type in the "modal-textbox-automountinformation" textbox text "-rw nfs.ipa.test:/export/home/&"
    And I click on the "modal-button-add-and-edit" button
    Then I should not see "add-automount-key-modal" modal
    And I should see "add-automount-key-success" alert
    And I should see "*" in the "automount-key-settings-textbox-automountkey" textbox
    And I should see "-rw nfs.ipa.test:/export/home/&" in the "automount-key-settings-textbox-automountinformation" textbox

    When I type in the "automount-key-settings-textbox-automountinformation" textbox text "-ro nfs.ipa.test:/export/home/&"
    And I click on the "automount-key-settings-button-save" button
    Then I should see "save-automount-key-success" alert
    And I should see "-ro nfs.ipa.test:/export/home/&" in the "automount-key-settings-textbox-automountinformation" textbox

    When I click on the "automount-key-settings-button-refresh" button
    Then I should see "-ro nfs.ipa.test:/export/home/&" in the "automount-key-settings-textbox-automountinformation" textbox

    When I click on the "automount-key-settings-kebab" kebab menu
    And I click on the "automount-key-settings-kebab-delete" button
    Then I should see "automount-key-delete-modal" modal

    When I click on the "modal-button-ok" button
    Then I should see "remove-automount-key-success" alert
    And I should be on "automount-locations/ng_e2e_loc/maps/auto.nghome" page
    And I should not see "*" entry in the data table

  @seed
  Scenario: Create keys for the delete and export tests
    Given automount key "/ngshare" with mount information "nfs.ipa.test:/export/share" exists in map "auto.direct" of location "ng_e2e_loc"
    And automount key "/ngdata" with mount information "nfs.ipa.test:/export/data" exists in map "auto.direct" of location "ng_e2e_loc"

  @test
  Scenario: Delete automount keys from the map
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc/maps/auto.direct" page

    When I search for "ngdata" in the data table
    Then I should see "/ngdata" entry in the data table
    And I should not see "/ngshare" entry in the data table

    When I check entry "/ngdata" in the data table
    And I click on the "automount-keys-button-delete" button
    Then I should see "automount-keys-delete-modal" modal

    When I click on the "modal-button-ok" button
    Then I should not see "automount-keys-delete-modal" modal
    And I should see "remove-automount-keys-success" alert
    And I should not see "/ngdata" entry in the data table

  @test
  Scenario: Change the map description
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc/maps/auto.ngdirect/settings" page

    Then I should see "auto.ngdirect" in the "automount-map-tab-settings-textbox-automountmapname" textbox
    And I should see "direct test map" in the "automount-map-tab-settings-textarea-description" textbox

    When I type in the "automount-map-tab-settings-textarea-description" textbox text "changed"
    And I click on the "automount-map-tab-settings-button-revert" button
    Then I should see "direct test map" in the "automount-map-tab-settings-textarea-description" textbox

    When I type in the "automount-map-tab-settings-textarea-description" textbox text "direct map of the e2e test"
    And I click on the "automount-map-tab-settings-button-save" button
    Then I should see "save-automount-map-success" alert
    And I should see "direct map of the e2e test" in the "automount-map-tab-settings-textarea-description" textbox

  @test
  Scenario: Show the location as files
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc/export" page

    Then I should see "automount-location-tab-export" tab selected
    And I should see "/nghome" in the automount file "/etc/auto.master"
    And I should see "/ngshare" in the automount file "/etc/auto.direct"
    # not referenced by auto.master, no keys
    And I should see "(no keys)" in the automount file "/etc/auto.ngdirect"

  @test
  Scenario: Delete automount maps
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc" page

    When I check entry "auto.ngdirect" in the data table
    And I click on the "automount-maps-button-delete" button
    Then I should see "automount-maps-delete-modal" modal

    When I click on the "modal-button-ok" button
    Then I should see "remove-automount-maps-success" alert
    And I should not see "auto.ngdirect" entry in the data table

  @test
  Scenario: Delete the location from its settings
    Given I am logged in as admin
    And I am on "automount-locations/ng_e2e_loc/settings" page

    When I click on the "automount-location-tab-settings-kebab" kebab menu
    And I click on the "automount-location-tab-settings-kebab-delete" button
    Then I should see "automount-location-delete-modal" modal

    When I click on the "modal-button-ok" button
    Then I should see "remove-automount-location-success" alert
    And I should be on "automount-locations" page

    When I search for "ng_e2e_loc" in the data table
    Then I should not see "ng_e2e_loc" entry in the data table

  @cleanup
  Scenario: Delete the automount location
    Given I delete automount location "ng_e2e_loc"
