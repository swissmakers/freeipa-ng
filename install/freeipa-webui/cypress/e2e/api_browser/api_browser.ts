import { Given, Then, When } from "@badeball/cypress-cucumber-preprocessor";

interface JsonRpcBody {
  method: string;
  params?: unknown[];
}

// Bodies of POST /ipa/session/json (batch sub-commands flattened)
let commands: JsonRpcBody[] = [];

const flatten = (body: JsonRpcBody): JsonRpcBody[] =>
  body.method === "batch" && Array.isArray(body.params?.[0])
    ? (body.params?.[0] as JsonRpcBody[]).flatMap(flatten)
    : [body];

Given("I record the API browser requests", () => {
  commands = [];
  cy.intercept({ method: "POST", url: "**/ipa/session/json" }, (req) => {
    commands.push(...flatten(req.body as JsonRpcBody));
  });
});

// The IPA introspection commands (API.txt) the browser may use
const INTROSPECTION = [
  "command_find",
  "json_metadata",
  "param_find",
  "output_find",
  "topic_find",
  "class_show",
];

const methodsSent = () => commands.map((c) => c.method.replace(/\/\d+$/, ""));

Then(
  "the API browser should only have used introspection commands for {string}",
  (command: string) => {
    // recorded after the page was loaded: only the page's own requests
    cy.wrap(null).should(() => {
      const methods = methodsSent();
      for (const method of ["json_metadata", "param_find", "output_find"]) {
        expect(methods, method).to.include(method);
      }
      for (const method of methods) {
        expect(INTROSPECTION, `${method} is introspection`).to.include(method);
      }
      const details = commands.find(
        (c) =>
          c.method === "json_metadata" &&
          (c.params?.[1] as { command?: string })?.command === command
      );
      expect(
        details !== undefined,
        `json_metadata --command=${command}`
      ).to.equal(true);
    });
  }
);

Then(
  "the API browser should have asked for the schema of {string}",
  (object: string) => {
    cy.wrap(null).should(() => {
      const classShow = commands.find(
        (c) =>
          c.method.replace(/\/\d+$/, "") === "class_show" &&
          (c.params?.[0] as unknown[])?.[0] === object
      );
      expect(classShow?.params?.[1], `class_show ${object} --all`).to.include({
        all: true,
      });
      for (const method of methodsSent()) {
        expect(INTROSPECTION, `${method} is introspection`).to.include(method);
      }
    });
  }
);

Then("I should see the API browser overview", () => {
  cy.get("[data-cy='api-browser-overview']", { timeout: 20000 }).should(
    "be.visible"
  );
});

Then("the API browser overview should count the commands and objects", () => {
  // json_metadata --object=all and command_find are complete
  for (const card of ["commands", "objects", "topics"]) {
    cy.get(`[data-cy='api-browser-card-${card}']`, { timeout: 20000 }).should(
      ($card) => expect($card.text()).to.match(/\d+ \w+$/)
    );
  }
});

Then("the API browser overview should show the server API version", () => {
  cy.dataCy("api-browser-overview-properties-api-version")
    .invoke("text")
    .should("match", /^2\.\d+$/);
});

Then("the API browser list should be labelled {string}", (label: string) => {
  cy.dataCy("api-browser-list").should("have.attr", "aria-label", label);
});

Then("the API browser title should be {string}", (title: string) => {
  // a page load fetches the command list and the object metadata first
  cy.get("[data-cy='api-browser-title']", { timeout: 20000 }).should(
    "have.text",
    title
  );
});

Then("the API browser doc should contain {string}", (text: string) => {
  cy.dataCy("api-browser-doc").should("contain.text", text);
});

Then("the API browser should show the CLI usage {string}", (text: string) => {
  cy.dataCy("api-browser-cli").should("contain.text", text);
});

Then(
  "the API browser example request should call {string} with the server API version",
  (method: string) => {
    cy.dataCy("api-browser-json-request")
      .find("code")
      .invoke("text")
      .should((text) => {
        const body = JSON.parse(text) as {
          method: string;
          params: [unknown[], { version?: string }];
        };
        expect(body.method).to.equal(method);
        expect(body.params[1].version).to.match(/^2\.\d+$/);
      });
  }
);

Then("I should see the API browser {string} section", (section: string) => {
  cy.dataCy(`api-browser-section-${section}`).scrollIntoView();
  cy.dataCy(`api-browser-section-${section}`).should("be.visible");
});

Then(
  "the API browser param {string} should be flagged {string}",
  (param: string, flag: string) => {
    cy.dataCy(`api-browser-param-${param}-flag-${flag}`).scrollIntoView();
    cy.dataCy(`api-browser-param-${param}-flag-${flag}`).should("be.visible");
  }
);

Then(
  "the API browser param {string} should show {string} as {string}",
  (param: string, field: string, value: string) => {
    cy.dataCy(`api-browser-param-${param}-properties-${field}`).should(
      "contain.text",
      value
    );
  }
);

When("I filter the API browser list with {string}", (text: string) => {
  cy.dataCy("search-api-browser").find("input").clear();
  cy.dataCy("search-api-browser")
    .find("input")
    .type(text, { parseSpecialCharSequences: false });
  cy.dataCy("search-api-browser").find("input").should("have.value", text);
});

Then("the API browser filter should be {string}", (text: string) => {
  cy.dataCy("search-api-browser").find("input").should("have.value", text);
});

Then(
  "the API browser list should contain exactly {string}",
  (names: string) => {
    const expected = names.split(",").map((name) => name.trim());
    cy.dataCy("api-browser-list")
      .find("a .api-browser__code")
      .should(($names) => {
        expect([...$names].map((el) => el.textContent)).to.deep.equal(expected);
      });
  }
);

Then("the API browser list should contain {string}", (name: string) => {
  cy.dataCy("api-browser-list")
    .find("a .api-browser__code")
    .should(($names) => {
      expect([...$names].map((el) => el.textContent)).to.include(name);
    });
});

Then(
  "the API browser object should show {string} as {string}",
  (field: string, value: string) => {
    // class_show is loaded after the object
    cy.get(`[data-cy='api-browser-object-properties-${field}']`, {
      timeout: 20000,
    }).should("have.text", value);
  }
);

When(
  "I open the API browser {string} entry {string}",
  (type: string, name: string) => {
    cy.dataCy(`api-browser-link-${type}-${name}`).click();
  }
);

Then(
  "the API browser should list {string} under {string}",
  (name: string, list: string) => {
    cy.dataCy(`api-browser-${list}`).should("contain.text", name);
  }
);

Then("I should see the API browser not found message", () => {
  cy.get("[data-cy='api-browser-not-found']", { timeout: 20000 }).should(
    "be.visible"
  );
});
