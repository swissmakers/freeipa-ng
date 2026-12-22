# FreeIPA and freeipa-ng side by side

These screenshots show the classic FreeIPA 4.13.4 interface as shipped on
AlmaLinux 10 and the freeipa-ng Web UI. Both test realms use the same
fictional accounts, English labels and a 1440 × 900 browser window.
Select an image to see it at full size.

| Classic FreeIPA 4.13.4 | freeipa-ng |
| --- | --- |
| [![Classic sign-in form](doc/ng/screenshots/classic-login.png)](doc/ng/screenshots/classic-login.png) | [![Sign-in with password, Kerberos and certificate options](doc/ng/screenshots/ng-login.png)](doc/ng/screenshots/ng-login.png) |
| [![Classic active users table](doc/ng/screenshots/classic-users.png)](doc/ng/screenshots/classic-users.png) | [![Active users with status filters and selectable columns](doc/ng/screenshots/ng-users.png)](doc/ng/screenshots/ng-users.png) |
| [![Classic settings for Maya Keller](doc/ng/screenshots/classic-profile.png)](doc/ng/screenshots/classic-profile.png) | [![Maya Keller’s profile with section navigation and a fixed action bar](doc/ng/screenshots/ng-profile.png)](doc/ng/screenshots/ng-profile.png) |

The freeipa-ng login page separates password, Kerberos and certificate
sign-in. Administrators can filter accounts by status, choose columns and
jump directly to a profile section. The same list is available in
[dark mode](doc/ng/screenshots/ng-users-dark.png).

The directory views above show an administrator's session. Ordinary users
open their own profile in self-service. See [directory privacy](doc/ng/privacy-defaults.md)
and the [migration guide](doc/ng/migration.md).
