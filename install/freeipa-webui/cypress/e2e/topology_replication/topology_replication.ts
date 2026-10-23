import {
  Before,
  Given,
  Then,
  When,
} from "@badeball/cypress-cucumber-preprocessor";

/*
 * Steps of the topology-replication features (topology suffixes, segments
 * and the topology graph).
 *
 * The test realm has a single IPA server (webui1), so topology segments
 * cannot be created there: a segment needs two servers that manage the
 * suffix. The "simulated topology" steps answer the topology commands
 * (server_find, topologysuffix_*, topologysegment_*) for three servers in
 * the browser and record them; every other request (login, bootstrap,
 * metadata) goes to the real server. Nothing is changed on the server.
 */

// The topology graph needs several requests and a layout run: allow more
// than the default 4 s when the shared test server is busy
Before(() => {
  Cypress.config("defaultCommandTimeout", 20000);
});

interface RpcCommand {
  method: string;
  params?: [unknown[], Record<string, unknown>];
}

interface RecordedCommand {
  method: string;
  args: unknown[];
  options: Record<string, unknown>;
}

type Entry = Record<string, unknown>;

interface CommandResult {
  result?: unknown;
  error?: { code: number; name: string; message: string };
}

const SIMULATED_SERVERS = ["ipa1.ipa.test", "ipa2.ipa.test", "ipa3.ipa.test"];

const SIMULATED_SUFFIXES: Entry[] = [
  { cn: ["ca"], iparepltopoconfroot: ["o=ipaca"] },
  { cn: ["domain"], iparepltopoconfroot: ["dc=ipa,dc=test"] },
];

const segmentEntry = (left: string, right: string, extra: Entry = {}) => ({
  cn: [`${left}-to-${right}`],
  iparepltoposegmentleftnode: [left],
  iparepltoposegmentrightnode: [right],
  iparepltoposegmentdirection: ["both"],
  ...extra,
});

let recorded: RecordedCommand[] = [];

const findOutput = (entries: Entry[]) => ({
  result: entries,
  count: entries.length,
  truncated: false,
  summary: `${entries.length} entries matched`,
});

const notFound = (what: string): CommandResult => ({
  error: { code: 4001, name: "NotFound", message: `${what}: not found` },
});

const simulatedTopology = () => {
  const segments: Record<string, Entry[]> = {
    domain: [
      segmentEntry("ipa1.ipa.test", "ipa2.ipa.test", {
        nsds5replicatimeout: ["120"],
      }),
      segmentEntry("ipa2.ipa.test", "ipa3.ipa.test"),
    ],
    ca: [segmentEntry("ipa1.ipa.test", "ipa2.ipa.test")],
  };
  const cnOf = (entry: Entry) => (entry.cn as string[])[0];
  const findSegment = (suffix: string, cn: string) =>
    (segments[suffix] ?? []).find((s) => cnOf(s) === cn);

  const handlers: Record<
    string,
    (args: unknown[], options: Record<string, unknown>) => CommandResult
  > = {
    server_find: () => ({
      result: findOutput(
        SIMULATED_SERVERS.map((cn) => ({
          cn: [cn],
          iparepltopomanagedsuffix_topologysuffix: ["domain", "ca"],
        }))
      ),
    }),
    topologysuffix_find: () => ({ result: findOutput(SIMULATED_SUFFIXES) }),
    topologysuffix_show: ([cn]) => {
      const entry = SIMULATED_SUFFIXES.find((s) => cnOf(s) === cn);
      if (!entry) return notFound(String(cn));
      return {
        result: {
          result: {
            ...entry,
            attributelevelrights: {
              cn: "rscwo",
              iparepltopoconfroot: "rscwo",
              objectclass: "rscwo",
            },
          },
          value: cn,
          summary: null,
        },
      };
    },
    topologysuffix_mod: ([cn], options) => ({
      result: {
        result: {
          cn: [cn],
          iparepltopoconfroot: [options.iparepltopoconfroot],
        },
        value: cn,
        summary: `Modified topology suffix "${cn}"`,
      },
    }),
    topologysuffix_verify: () => ({
      result: {
        result: {
          in_order: true,
          connect_errors: [],
          max_agmts: 4,
          max_agmts_errors: [],
        },
      },
    }),
    topologysegment_find: ([suffix]) => ({
      result: findOutput(segments[String(suffix)] ?? []),
    }),
    topologysegment_show: ([suffix, cn]) => {
      const entry = findSegment(String(suffix), String(cn));
      if (!entry) return notFound(String(cn));
      return {
        result: {
          result: {
            ...entry,
            attributelevelrights: {
              nsds5replicatimeout: "rscwo",
              nsds5replicastripattrs: "rscwo",
              nsds5replicatedattributelist: "rscwo",
              nsds5replicatedattributelisttotal: "rscwo",
              objectclass: "rscwo",
            },
          },
          value: cn,
          summary: null,
        },
      };
    },
    topologysegment_add: ([suffix, name], options) => {
      const left = String(options.iparepltoposegmentleftnode);
      const right = String(options.iparepltoposegmentrightnode);
      const entry = {
        ...segmentEntry(left, right),
        cn: [name ? String(name) : `${left}-to-${right}`],
      };
      segments[String(suffix)].push(entry);
      return {
        result: {
          result: entry,
          value: cnOf(entry),
          summary: `Added segment "${cnOf(entry)}"`,
        },
      };
    },
    topologysegment_mod: ([suffix, cn], options) => {
      const entry = findSegment(String(suffix), String(cn));
      if (!entry) return notFound(String(cn));
      Object.entries(options).forEach(([key, value]) => {
        if (key !== "version") {
          entry[key] = value === "" ? undefined : [String(value)];
        }
      });
      return {
        result: {
          result: entry,
          value: cn,
          summary: `Modified segment "${cn}"`,
        },
      };
    },
    topologysegment_del: ([suffix, cn]) => {
      segments[String(suffix)] = (segments[String(suffix)] ?? []).filter(
        (s) => cnOf(s) !== cn
      );
      return {
        result: {
          result: { failed: [] },
          value: [cn],
          summary: `Deleted segment "${cn}"`,
        },
      };
    },
    topologysegment_reinitialize: ([, cn]) => ({
      result: {
        result: true,
        value: `Replication refresh for segment: "${cn}" requested.`,
        summary: `Replication refresh for segment: "${cn}" requested.`,
      },
    }),
  };
  return handlers;
};

Given("a simulated topology with three servers", () => {
  recorded = [];
  const handlers = simulatedTopology();
  // The application reloads when principal or server version change:
  // answer with those of the real server (asked once with "ping")
  const identity = { principal: "", version: "" };
  cy.request({
    method: "POST",
    url: "/ipa/session/json",
    headers: { Referer: `${Cypress.config("baseUrl")}ipa` },
    body: { method: "ping", params: [[], {}] },
  }).then((response) => {
    identity.principal = response.body.principal;
    identity.version = response.body.version;
  });

  cy.intercept({ method: "POST", url: "**/ipa/session/json" }, (req) => {
    const body = req.body as RpcCommand;
    const isBatch = body.method === "batch";
    const commands = (
      isBatch ? (body.params?.[0] ?? []) : [body]
    ) as RpcCommand[];
    const names = commands.map((c) => c.method.replace(/\/\d+$/, ""));
    if (commands.length === 0 || !names.every((name) => name in handlers)) {
      // not a topology command: the real server answers
      return;
    }

    const results = commands.map((command, idx) => {
      const [args = [], options = {}] = command.params ?? [[], {}];
      recorded.push({ method: names[idx], args, options });
      return handlers[names[idx]](args, options);
    });
    const envelope = (payload: unknown, error: unknown = null) => ({
      result: payload,
      error,
      id: null,
      principal: identity.principal,
      version: identity.version,
    });
    if (!isBatch) {
      const [out] = results;
      req.reply(
        out.error
          ? envelope(null, { ...out.error, data: {} })
          : envelope(out.result)
      );
      return;
    }
    req.reply(
      envelope({
        count: results.length,
        results: results.map((out) =>
          out.error
            ? {
                error: out.error.message,
                error_code: out.error.code,
                error_name: out.error.name,
                error_kw: {},
              }
            : { ...(out.result as Entry), error: null }
        ),
      })
    );
  });
});

const lastCommand = (method: string) => {
  const calls = recorded.filter((c) => c.method === method);
  expect(calls.length, `${method} sent`).to.be.greaterThan(0);
  return calls[calls.length - 1];
};

Then(
  "the {string} command should have been sent with the arguments {string}",
  (method: string, args: string) => {
    cy.wrap(null).should(() => {
      expect(lastCommand(method).args).to.deep.equal(JSON.parse(args));
    });
  }
);

Then(
  "the {string} command should have been sent with the option {string} set to {string}",
  (method: string, option: string, value: string) => {
    cy.wrap(null).should(() => {
      expect(String(lastCommand(method).options[option])).to.equal(value);
    });
  }
);

Then(
  "the {string} command should have been sent without the option {string}",
  (method: string, option: string) => {
    cy.wrap(null).should(() => {
      expect(lastCommand(method).options).not.to.have.property(option);
    });
  }
);

Then("the {string} command should not have been sent", (method: string) => {
  cy.wrap(null).then(() => {
    expect(recorded.filter((c) => c.method === method)).to.have.length(0);
  });
});

// --- Tables, settings, verification ---

Then(
  "I should see {string} in the {string} table cell",
  (text: string, cell: string) => {
    cy.dataCy(cell).should("contain.text", text);
  }
);

When("I open the {string} link", (text: string) => {
  cy.get("main").contains("a", text).click();
});

When(
  "I select the topology segment {string} of suffix {string} in the segment table",
  (cn: string, suffix: string) => {
    cy.dataCy(`topology-graph-segments-table-radio-${suffix}/${cn}`).check();
  }
);

Then(
  "the topology of suffix {string} should be verified as {string}",
  (suffix: string, status: string) => {
    cy.get(`[data-cy='verify-topology-result-${suffix}']`, {
      timeout: 30000,
    }).should("have.attr", "data-status", status);
  }
);

// --- Topology graph ---

Then(
  "I should see the server {string} in the topology graph",
  (server: string) => {
    cy.dataCy(`topology-graph-node-${server}`).should("exist");
  }
);

Then(
  "I should see the topology segment {string} of suffix {string} in the graph",
  (cn: string, suffix: string) => {
    cy.dataCy(`topology-graph-edge-${suffix}-${cn}`).should("exist");
  }
);

Then(
  "I should not see the topology segment {string} of suffix {string} in the graph",
  (cn: string, suffix: string) => {
    cy.dataCy(`topology-graph-edge-${suffix}-${cn}`).should("not.exist");
  }
);

When(
  "I click on the topology segment {string} of suffix {string} in the graph",
  (cn: string, suffix: string) => {
    cy.dataCy(`topology-graph-edge-${suffix}-${cn}`)
      .find("path.pf-topology__edge__background")
      .click({ force: true });
  }
);

Then(
  "the topology segment {string} of suffix {string} should be selected in the graph",
  (cn: string, suffix: string) => {
    cy.dataCy(`topology-graph-edge-${suffix}-${cn}`).should(
      "have.attr",
      "data-selected",
      "true"
    );
  }
);

Then(
  "I should see the suffix {string} in the topology graph legend",
  (suffix: string) => {
    cy.dataCy(`topology-graph-legend-${suffix}`).should("be.visible");
  }
);

Then(
  "I should not see the suffix {string} in the topology graph legend",
  (suffix: string) => {
    cy.dataCy(`topology-graph-legend-${suffix}`).should("not.exist");
  }
);

When("I expand the {string} section", (section: string) => {
  cy.dataCy(section).find("button").first().click();
  cy.dataCy(section)
    .find("button")
    .first()
    .should("have.attr", "aria-expanded", "true");
});

Then("I should see the validation message {string}", (text: string) => {
  cy.contains(text).should("be.visible");
});

Then("the page URL should contain {string}", (text: string) => {
  cy.location("href").should("contain", text);
});

Then("the topology graph layout should be done", () => {
  cy.dataCy("topology-graph-visualization").should(
    "have.attr",
    "data-layout",
    "done"
  );
});

const centerOf = (el: Element) => {
  const rect = el.getBoundingClientRect();
  return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
};

// Legacy "add-agreement": hover a server, drag its connector handle onto
// another server (react-topology create connector, d3 mouse events)
When(
  "I drag a connector from the server {string} to the server {string} in the graph",
  (from: string, to: string) => {
    cy.dataCy("topology-graph-visualization").should(
      "have.attr",
      "data-layout",
      "done"
    );
    cy.dataCy(`topology-graph-node-${from}`)
      .find(".pf-topology__node__background")
      .first()
      .parent()
      .trigger("mouseenter", { force: true });
    cy.get(".pf-topology-default-create-connector").should("exist");
    // react-topology registers the connector as drag source in an effect
    // after it is shown; a mouse down before that pans the graph instead
    // eslint-disable-next-line cypress/no-unnecessary-waiting
    cy.wait(500);
    cy.window().then((win) => {
      cy.get(".pf-topology-default-create-connector")
        .first()
        .then(($handle) => {
          const start = centerOf($handle[0]);
          cy.wrap($handle).trigger("mousedown", {
            button: 0,
            clientX: start.x,
            clientY: start.y,
            view: win,
            force: true,
          });
          cy.dataCy(`topology-graph-node-${to}`)
            .find(".pf-topology__node__background")
            .first()
            .then(($target) => {
              const end = centerOf($target[0]);
              const steps = 5;
              for (let i = 1; i <= steps; i++) {
                cy.wrap(win).trigger("mousemove", {
                  clientX: start.x + ((end.x - start.x) * i) / steps,
                  clientY: start.y + ((end.y - start.y) * i) / steps,
                  view: win,
                  force: true,
                });
              }
              cy.wrap(win).trigger("mouseup", {
                clientX: end.x,
                clientY: end.y,
                view: win,
                force: true,
              });
            });
        });
    });
  }
);

When("I choose the suffix {string} for the new segment", (suffix: string) => {
  cy.contains("[role='menuitem']", suffix).click();
});
