# Cypress features of the `api-browser` area

- `api_browser.feature` (steps: `api_browser.ts`): the API browser
  (legacy `plugins/api_browser.js`): overview, default command, filter,
  command / object / param / topic details, links between them, the
  output-only attributes of an object's schema, unknown items, and that the
  page only uses the introspection commands (`command_find`,
  `json_metadata`, `param_find`, `output_find`, `topic_find`,
  `class_show`). The scenarios only read; no `@seed` / `@cleanup` needed.

Conventions: `cypress/README.md`, `doc/designs/ng/05-testing.md`.
Run: `developer/ng-e2e.sh cypress/e2e/api_browser`.
