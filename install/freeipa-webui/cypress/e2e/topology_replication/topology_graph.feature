Feature: Topology graph
  Graph of the IPA servers and their replication segments (legacy
  topology-graph facet): suffix filter, select, add and delete segments,
  verify the topology.
  The test realm has one server: scenarios with segments use a simulated
  three-server topology answered in the browser.

  @test
  Scenario: The graph shows the test server and the suffixes
    Given I am logged in as admin
    When I navigate to "topology-graph" page
    Then I should see the server "webui1.ipa.test" in the topology graph
    And I should see the suffix "domain" in the topology graph legend
    And I should see the suffix "ca" in the topology graph legend
    And I should see the "topology-graph-segments-table-empty" element
    And I should see the "topology-graph-button-delete" button is disabled

  @test
  Scenario: Filter the graph by suffix
    Given I am logged in as admin
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-filter-ca" button
    Then I should see the "topology-graph-filter-ca" toggle button is pressed
    And the page URL should contain "suffix=ca"
    And I should see the suffix "ca" in the topology graph legend
    And I should not see the suffix "domain" in the topology graph legend
    When I click on the "topology-graph-filter-all" button
    Then I should see the suffix "domain" in the topology graph legend

  @test
  Scenario: Verify the topology of all suffixes
    Given I am logged in as admin
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-button-verify" button
    Then I should see "verify-topology-modal" modal
    And the topology of suffix "domain" should be verified as "in-order"
    And the topology of suffix "ca" should be verified as "in-order"

  @test
  Scenario: Refresh the graph
    Given I am logged in as admin
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-button-refresh" button
    Then I should see the server "webui1.ipa.test" in the topology graph

  @test
  Scenario: The add dialog offers the servers of the chosen suffix
    Given I am logged in as admin
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-button-add" button
    Then I should see "add-topology-segment-modal" modal
    When I select "domain" option in the "modal-select-suffix" selector
    And I select "webui1.ipa.test" option in the "modal-select-left-node" selector
    And I click on the "modal-select-right-node-toggle" button
    Then I should see the "modal-select-right-node-none" element

  @test
  Scenario: Domain and CA segments between the same servers are separate edges (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    When I navigate to "topology-graph" page
    Then I should see the server "ipa1.ipa.test" in the topology graph
    And I should see the server "ipa3.ipa.test" in the topology graph
    And I should see the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "domain" in the graph
    And I should see the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "ca" in the graph
    And I should see the topology segment "ipa2.ipa.test-to-ipa3.ipa.test" of suffix "domain" in the graph

  @test
  Scenario: The suffix filter hides the segments of other suffixes (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-filter-domain" button
    Then I should see the "topology-graph-filter-domain" toggle button is pressed
    And I should see the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "domain" in the graph
    And I should not see the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "ca" in the graph

  @test
  Scenario: Select and delete a segment in the graph (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-graph" page
    When I click on the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "ca" in the graph
    Then the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "ca" should be selected in the graph
    And I should see the "topology-graph-button-delete" button is enabled
    When I click on the "topology-graph-button-delete" button
    Then I should see "delete-topology-segments-modal" modal
    When I click on the "modal-button-delete" button
    Then I should see "delete-topology-segments-success" alert
    And I should not see the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "ca" in the graph
    And I should see the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "domain" in the graph
    And the "topologysegment_del" command should have been sent with the arguments '["ca","ipa1.ipa.test-to-ipa2.ipa.test"]'

  @test
  Scenario: Select a segment in the segment table (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-graph" page
    When I select the topology segment "ipa2.ipa.test-to-ipa3.ipa.test" of suffix "domain" in the segment table
    Then the topology segment "ipa2.ipa.test-to-ipa3.ipa.test" of suffix "domain" should be selected in the graph
    And I should see the "topology-graph-button-delete" button is enabled

  @test
  Scenario: Add a segment from the graph (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-filter-ca" button
    Then I should see the "topology-graph-filter-ca" toggle button is pressed
    When I click on the "topology-graph-button-add" button
    Then I should see "ca" option in the "modal-select-suffix" selector
    When I select "ipa1.ipa.test" option in the "modal-select-left-node" selector
    And I select "ipa3.ipa.test" option in the "modal-select-right-node" selector
    And I click on the "modal-button-add" button
    Then I should see "add-topology-segment-success" alert
    And I should see the topology segment "ipa1.ipa.test-to-ipa3.ipa.test" of suffix "ca" in the graph
    And the topology segment "ipa1.ipa.test-to-ipa3.ipa.test" of suffix "ca" should be selected in the graph
    And the "topologysegment_add" command should have been sent with the arguments '["ca"]'

  @test
  Scenario: Add a segment by connecting two servers in the graph (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-graph" page
    When I drag a connector from the server "ipa1.ipa.test" to the server "ipa3.ipa.test" in the graph
    And I choose the suffix "domain" for the new segment
    Then I should see "add-topology-segment-modal" modal
    And I should see "domain" option in the "modal-select-suffix" selector
    And I should see "ipa1.ipa.test" option in the "modal-select-left-node" selector
    And I should see "ipa3.ipa.test" option in the "modal-select-right-node" selector
    When I click on the "modal-button-add" button
    Then I should see "add-topology-segment-success" alert
    And I should see the topology segment "ipa1.ipa.test-to-ipa3.ipa.test" of suffix "domain" in the graph
    And the "topologysegment_add" command should have been sent with the arguments '["domain"]'
    And the "topologysegment_add" command should have been sent with the option "iparepltoposegmentleftnode" set to "ipa1.ipa.test"
    And the "topologysegment_add" command should have been sent with the option "iparepltoposegmentrightnode" set to "ipa3.ipa.test"

  @test
  Scenario: Connecting two servers that share a segment selects it (simulated topology)
    Given I am logged in as admin
    And a simulated topology with three servers
    And I navigate to "topology-graph" page
    When I click on the "topology-graph-filter-ca" button
    Then I should see the "topology-graph-filter-ca" toggle button is pressed
    When I drag a connector from the server "ipa2.ipa.test" to the server "ipa1.ipa.test" in the graph
    Then the topology segment "ipa1.ipa.test-to-ipa2.ipa.test" of suffix "ca" should be selected in the graph
    And I should not see "add-topology-segment-modal" modal
