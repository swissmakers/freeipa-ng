[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# winpolicy_import_bundle
Import Registry.pol, GptTmpl.inf and audit.csv settings into a Windows policy.

### Arguments
|Name|Type|Required
|-|-|-
|cn|:ref:`Str<Str>`|True

### Options
* bundle : :ref:`Bytes<Bytes>` **(Required)**
* replace : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* ignore_unsupported : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* all : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* raw : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* no_members : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* scope : :ref:`StrEnum<StrEnum>`
 * Values: ('machine', 'user')
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|bundle_digest|Output
|items_added|Output
|result|Entry
|summary|Output
|value|PrimaryKey
|warnings|Output

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

### Notes

### Version differences