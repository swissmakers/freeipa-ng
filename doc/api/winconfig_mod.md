[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# winconfig_mod
Modify the Windows integration configuration.

### Arguments
No arguments.

### Options
* rights : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* rotate_escrow_key : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* rotate_enrollment_key : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* all : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* raw : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* fngwinkdclist : :ref:`Str<Str>`
* fngwinkdcproxyurl : :ref:`Str<Str>`
* fngwinntpservers : :ref:`Str<Str>`
* fngwinenctypes : :ref:`StrEnum<StrEnum>`
 * Values: ('aes256-cts-hmac-sha1-96', 'aes128-cts-hmac-sha1-96')
* fngwinmachinepwdmaxage : :ref:`Int<Int>`
* fngwincheckininterval : :ref:`Int<Int>`
* fngwinhbacenforce : :ref:`Bool<Bool>`
* fngwindefaultlogondomain : :ref:`Str<Str>`
* fngwinmaxlocalaccounts : :ref:`Int<Int>`
* fngwinaccountgracedays : :ref:`Int<Int>`
* fngwinlapsenabled : :ref:`Bool<Bool>`
* fngwinlapsaccountname : :ref:`Str<Str>`
* fngwinlapsmaxage : :ref:`Int<Int>`
* fngwinlapspostrevealrotation : :ref:`Int<Int>`
* fngwinbitlockerescrow : :ref:`Bool<Bool>`
* fngwinescrowmode : :ref:`StrEnum<StrEnum>`
 * Values: ('server', 'offline')
* fngwinescrowkeyid : :ref:`Str<Str>`
* fngwinenrollkeyid : :ref:`Str<Str>`
* fngwintokenmaxlifetime : :ref:`Int<Int>`
* fngwinupdatedns : :ref:`Bool<Bool>`
* fngwinagentminversion : :ref:`Str<Str>`
* fngwinagentupdateversion : :ref:`Str<Str>`
* fngwinagentupdateurl : :ref:`Str<Str>`
* fngwinagentupdatesha256 : :ref:`Str<Str>`
* setattr : :ref:`Str<Str>`
* addattr : :ref:`Str<Str>`
* delattr : :ref:`Str<Str>`
* escrow_public_key : :ref:`Str<Str>`
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|result|Entry
|summary|Output
|value|PrimaryKey

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

### Notes

### Version differences