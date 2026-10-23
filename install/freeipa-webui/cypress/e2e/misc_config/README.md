# Cypress features of the `misc-config` area

Conventions: `cypress/README.md`, `doc/designs/ng/05-testing.md`.
Run: `developer/ng-e2e.sh cypress/e2e/misc_config`.

| Feature                               | Covers                                                                                                                                                |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `realm_domains.feature`               | Realm domains: list, add with "Force update", DNS check rejection, revert, remove (`realmdomains_show/mod`)                                           |
| `passkey_configuration.feature`       | Passkey configuration: require user verification, revert (`passkeyconfig_show/mod`)                                                                   |
| `user_passkeys_fields.feature`        | User display name, initials, fax, car license, passkey auth type; passkey mappings of users and stage users (`user_*_passkey`, `stageuser_*_passkey`) |
| `managed_permissions.feature`         | Attribute breakdown and read-only fields of managed permissions                                                                                       |
| `dns_forward_zone_permission.feature` | DNS forward zone add/remove permission (`dnsforwardzone_add/remove_permission`)                                                                       |
| `automember_default_group.feature`    | Remove the automember default host group (`automember_default_group_remove`)                                                                          |
| `configuration_fields.feature`        | Maximum hostname length, service key type and size (`config_mod`)                                                                                     |
| `service_delegation.feature`          | Service delegation rules and targets: menu, protected entries, add, members, targets, delete                                                          |

Step definitions: `misc_config.ts` (seeding/cleanup with the `ipa` CLI of the
test server; test object names start with `mc`).
