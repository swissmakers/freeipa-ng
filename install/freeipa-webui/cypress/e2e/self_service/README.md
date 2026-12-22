# Self-service browser tests

Run `developer/ng-e2e.sh cypress/e2e/self_service` against a disposable test
server. The suite creates and removes users, groups, tokens and a vault.

The tests cover own-profile navigation, redirects away from other users
and administrative pages, field permissions, passwords, OTP enrollment
and vault access. The test server has no AD trust. The unit tests in
`src/test/areas/self-service/` cover the AD profile.
