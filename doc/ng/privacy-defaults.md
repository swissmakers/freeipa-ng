# Directory privacy defaults

freeipa-ng has a directory privacy mode. With it enabled, ordinary users can
read only their own user entry. Membership in `ipausers` or an unrelated
application group does not grant read access to other users. This is
enforced by LDAP ACIs, so the JSON-RPC API, CLI, and direct LDAP connections
observe the same restrictions. Group membership changes still require
explicit delegated write permissions. Anonymous binds can read the RootDSE
only.

New installations start with the mode enabled. Upgrades of existing
deployments keep their access rules until an administrator enables the mode
with `ipa-directory-privacy-manage enable` (see
[switching an existing deployment](#switching-an-existing-deployment)).

The new UI opens the user's own profile. Directory bookmarks and links to
another user's profile redirect there before requesting that user's data.
A role without privileges no longer selects the management UI. Menu selection
is only presentation; LDAP permissions remain the authorization boundary.
This UI behaviour does not depend on the mode.

## Who can read users and groups

| Identity | With the mode |
|---|---|
| Ordinary user (also in `ipausers`, custom groups or a role without privileges) | Own entry only, including the list of its own groups |
| `admins` group | Everything, unchanged |
| Roles with User Administrators, Group Administrators, Modify Users and Reset passwords or `Directory Readers` (e.g. the default `User Administrator` and `helpdesk` roles) | Users and groups, as before |
| Enrolled hosts (SSSD with the host keytab) | Users, groups, ID overrides and the compat tree, as before |
| System accounts (`uid=…,cn=sysaccounts,cn=etc`) | Users, groups, ID overrides and the compat tree, as before |
| Kerberos service principals (`HTTP/…`, `cifs/…`) | Users, groups, ID overrides and the compat tree, as before |
| Anonymous binds | RootDSE only |

Machines, system accounts and services are configured by administrators, so
LDAP-integrated applications keep working when they bind with one of them;
the mode protects the directory from people browsing it. Their read access is
granted by ACIs in `89-directory-privacy.update`, which cover at least the
attributes of the upstream read permissions.

With the mode enabled, the managed user/group read permissions use
`--bindtype=permission` instead of the upstream anonymous/all-authenticated
defaults. The privileges in the table above receive these reads. Other custom
management roles can be granted the `Directory Readers` privilege explicitly,
alongside their existing write permissions:

```console
ipa role-add-privilege 'Custom User Management' --privileges='Directory Readers'
```

An application that binds as an ordinary user account (`cn=users`), or a
single person who must see the directory, gets the read-only `LDAP Reader`
role:

```console
ipa role-add-member 'LDAP Reader' --users=application-reader
```

These grants do not permit changing group membership or other users. Use TLS
for simple binds and credentials appropriate to the service. No shared reader
password or reader account is created automatically.

The `adtrust agents` system group (the `cifs/` principals of trust agents)
is also a member of `Directory Readers`: Samba's ipasam reads users, groups
and ID overrides, and smbd does not start without them.

Clients enrolled with `ipa-client-install` read with their host keytab, not
anonymously. During enrollment the client notes that anonymous access is
disabled and proceeds; it retrieves the CA certificate with the enrolling
administrator's Kerberos credentials, or over HTTP for one-time-password
enrollment.

SSSD/NSS and Kerberos clients need user/group identities to resolve UIDs and
apply policy. Consequently, ordinary users of an enrolled operating system
may still obtain POSIX identity information through its NSS interfaces. The
server policy restricts their own LDAP and web sessions; it does not make
identity data already supplied to a trusted machine confidential from that
machine. Policy objects such as HBAC/sudo rules or netgroups can also contain
principal-name references. This policy protects user profile entries; it does
not promise that every username is secret throughout the identity system.

Older clients that relied on anonymous LDAP searches, for example of the
compat tree, must bind as a system account, host or service instead.

## Anonymous LDAP

With the mode enabled, `nsslapd-allow-anonymous-access` is `rootdse`. A server
already set to the stricter `off` is left unchanged. Anonymous connections can
discover protocol capabilities through RootDSE but cannot search directory
entries. Authentication itself remains available.

This is an existing Directory Server control, not a new authentication
mechanism. Upstream's permissive defaults support historical directory/client
discovery and public identity lookup. RootDSE-only access is the documented
hardening configuration: [Red Hat, securing LDAP access](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/accessing_identity_management_services/securing-ldap-access).
The [389 Directory Server anonymous-access switch](https://www.port389.org/docs/389ds/FAQ/anonymous-access-switch.html)
documents the distinction between `on`, `off`, and `rootdse`.

## How the mode is stored

The mode is the replicated entry `cn=Directory Privacy,cn=ipa,cn=etc`
(`ipaConfigString: enabled` or `disabled`). A new realm gets it from the
bootstrap LDIF; an upgraded realm has no entry, which means disabled.

`89-directory-privacy.update` installs the `LDAP Reader` role, the
`Directory Readers` privilege and the self/host read ACIs in every realm.
They only add access, so readers can be granted before the mode is enabled.
With the mode enabled, the managed-permission updater binds the affected
`all`/`anonymous` read permissions to the permission, merging the default
reader privileges into their existing members, and the
`update_directory_privacy` updater sets the anonymous access of the local
server. Both are idempotent. Replicas installed later follow the mode.

With the mode enabled, a managed read permission changed back to `all` or
`anonymous` is tightened again by the next upgrade. Use explicit reader roles
or narrowly scoped custom permissions for exceptions, or disable the mode.

## Switching an existing deployment

1. Find the consumers the mode restricts: anonymous searches outside the
   RootDSE and ordinary user accounts that search other users or groups
   (the Directory Server access log shows both). Hosts, system accounts and
   services are not affected.
2. Give those user accounts the `LDAP Reader` role (see above) and move
   anonymous consumers to a system account. Without the mode this changes
   nothing yet.
3. Review custom ACIs, delegations and roles. The mode does not delete
   administrator-created grants; a broad custom grant can intentionally
   authorize access beyond these defaults.
4. On one server, run:

   ```console
   ipa-directory-privacy-manage enable
   ```

   The permission changes replicate. The anonymous access setting is local
   to each Directory Server: run the command on every other server too, or
   upgrade them.
5. Check `ipa-directory-privacy-manage status` on every server and test the
   consumers.

`ipa-directory-privacy-manage disable` restores the upstream bind types and
anonymous access; role and privilege members are kept, so enabling the mode
again restores the grants.

## Verification

`contrib/ng/acceptance/privacy.sh IMAGE` creates an isolated disposable
`REVIEW.TEST` realm and verifies anonymous restrictions, own-user reads,
other-user denial, group-write denial, explicit reader access, own profile and
password changes, own OTP/vault management, enrolled-host identity lookup,
and fresh-server readiness. It runs all IPA and
Kerberos operations inside the test container and removes the realm afterward.
