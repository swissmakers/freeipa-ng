Feature: Topology segments
  Replication segments of a topology suffix (legacy topologysegment
  entity): list, add, settings with the replication attributes,
  re-initialize and delete.
  The test realm has one server: scenarios with segments use a simulated
  three-server topology answered in the browser.

  @test
  Scenario: The single test server has no segments
    Given I am logged in as admin
    When I navigate to "topology-suffixes/domain" page
    Then I should see the "topology-segments-table-empty" element
    And I should see the "topology-segments-button-delete" button is disabled

  @test
  Scenario: A segment needs two different servers
    Given I am logged in as admin
    And I navigate to "topology-suffixes/domain" page
    When I click on the "topology-segments-button-add" button
    Then I should see "add-topology-segment-modal" modal
    And I should see "domain" in the "modal-textbox-suffix" textbox
    When I select "webui1.ipa.test" option in the "modal-select-left-node" selector
    And I click on the "modal-select-right-node-toggle" button
    Then I should see the "modal-select-right-node-none" element
    When I click on the "modal-button-add" button
    Then I should see the validation message "Select the right node."
    When I click on the "modal-button-cancel" button
    Then I should not see "add-topology-segment-modal" modal

  @test
  Scenario: List the segments of a suffix (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    When I navigate to "topology-suffixes/domain" page
    Then I should see "ipa1.ipa.test-to-ipa2.ipa.test" entry in the data table
    And I should see "ipa2.ipa.test-to-ipa3.ipa.test" entry in the data table
    And I should see "Both directions" in the "table-row-ipa1.ipa.test-to-ipa2.ipa.test-iparepltoposegmentdirection" table cell

  @test
  Scenario: Add a segment with replication attributes (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-suffixes/domain" page
    When I click on the "topology-segments-button-add" button
    And I type in the "modal-textbox-segment-name" textbox text "ipa1-ipa3"
    And I select "ipa1.ipa.test" option in the "modal-select-left-node" selector
    And I select "ipa3.ipa.test" option in the "modal-select-right-node" selector
    And I expand the "modal-expandable-replication" section
    And I type in the "modal-textbox-timeout" textbox text "60"
    And I click on the "modal-button-add" button
    Then I should see "add-topology-segment-success" alert
    And I should see "ipa1-ipa3" entry in the data table
    And the "topologysegment_add" command should have been sent with the arguments '["domain","ipa1-ipa3"]'
    And the "topologysegment_add" command should have been sent with the option "iparepltoposegmentleftnode" set to "ipa1.ipa.test"
    And the "topologysegment_add" command should have been sent with the option "iparepltoposegmentrightnode" set to "ipa3.ipa.test"
    And the "topologysegment_add" command should have been sent with the option "nsds5replicatimeout" set to "60"

  @test
  Scenario: Delete a segment (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-suffixes/domain" page
    When I check entry "ipa2.ipa.test-to-ipa3.ipa.test" in the data table
    And I click on the "topology-segments-button-delete" button
    Then I should see "delete-topology-segments-modal" modal
    When I click on the "modal-button-delete" button
    Then I should see "delete-topology-segments-success" alert
    And I should not see "ipa2.ipa.test-to-ipa3.ipa.test" entry in the data table
    And the "topologysegment_del" command should have been sent with the arguments '["domain","ipa2.ipa.test-to-ipa3.ipa.test"]'

  @test
  Scenario: Change the replication attributes of a segment (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    When I navigate to "topology-suffixes/domain/segments/ipa1.ipa.test-to-ipa2.ipa.test" page
    Then I should see "ipa1.ipa.test" in the "topology-segment-tab-settings-textbox-leftnode" textbox
    And I should see "ipa2.ipa.test" in the "topology-segment-tab-settings-textbox-rightnode" textbox
    And I should see "120" in the "topology-segment-tab-settings-textbox-nsds5replicatimeout" textbox
    When I type in the "topology-segment-tab-settings-textbox-nsds5replicatimeout" textbox text "300"
    And I type in the "topology-segment-tab-settings-textbox-nsds5replicastripattrs" textbox text "modifiersName"
    And I click on the "topology-segment-tab-settings-button-save" button
    Then I should see "topology-segment-modified" alert
    And the "topologysegment_mod" command should have been sent with the arguments '["domain","ipa1.ipa.test-to-ipa2.ipa.test"]'
    And the "topologysegment_mod" command should have been sent with the option "nsds5replicatimeout" set to "300"
    And the "topologysegment_mod" command should have been sent with the option "nsds5replicastripattrs" set to "modifiersName"
    And the "topologysegment_mod" command should have been sent without the option "nsds5replicatedattributelist"

  @test
  Scenario: Re-initialize the right node of a segment (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-suffixes/domain/segments/ipa1.ipa.test-to-ipa2.ipa.test" page
    When I click on the "topology-segment-tab-settings-kebab" kebab menu
    And I click on the "topology-segment-tab-settings-kebab-reinitialize" button
    Then I should see "reinitialize-topology-segment-modal" modal
    When I click on the "modal-radio-right-node" radio button
    And I click on the "modal-button-reinitialize" button
    Then I should see "reinitialize-topology-segment-success" alert
    And the "topologysegment_reinitialize" command should have been sent with the arguments '["domain","ipa1.ipa.test-to-ipa2.ipa.test"]'
    And the "topologysegment_reinitialize" command should have been sent with the option "right" set to "true"
    And the "topologysegment_reinitialize" command should have been sent without the option "left"

  @test
  Scenario: Delete a segment from its settings page (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-suffixes/domain/segments/ipa2.ipa.test-to-ipa3.ipa.test" page
    When I click on the "topology-segment-tab-settings-kebab" kebab menu
    And I click on the "topology-segment-tab-settings-kebab-delete" button
    Then I should see "delete-topology-segments-modal" modal
    When I click on the "modal-button-delete" button
    Then I should be on "topology-suffixes/domain" page
    And I should not see "ipa2.ipa.test-to-ipa3.ipa.test" entry in the data table
