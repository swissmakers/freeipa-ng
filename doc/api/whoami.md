[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# whoami
Describe currently authenticated identity.

### Arguments
No arguments.

### Options
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|arguments|Output
|command|Output
|has_management_role|Output
|object|Output

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

`has_management_role` reports whether the authenticated entry has transitive
membership in an IPA privilege. The UI uses it to choose management or
self-service navigation. Membership in an unrelated group or an empty role
does not set it. This flag does not authorize an operation: each operation
still enforces its LDAP permissions.

### Notes

### Version differences

API 2.259 adds `has_management_role`.
