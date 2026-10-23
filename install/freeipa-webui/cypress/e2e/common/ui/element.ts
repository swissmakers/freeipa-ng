import { Then } from "@badeball/cypress-cucumber-preprocessor";

// The pages are loaded lazily and the shared test server can be slow:
// wait up to 30 s, and scroll the element into the page's scroll container
// (elements below the fold are clipped and not "visible" otherwise).
const shouldBeVisible = (element: string) => {
  cy.get(`[data-cy='${element}']`, { timeout: 30000 }).scrollIntoView();
  cy.dataCy(element).should("be.visible");
};

Then("I should see {string} element", shouldBeVisible);

Then("I should see the {string} element", shouldBeVisible);

Then("I should not see {string} element", (element: string) => {
  cy.dataCy(element).should("not.exist");
});
