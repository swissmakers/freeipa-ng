[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# cert_inventory
Count and page visible certificates by expiry and status.

### Arguments
No arguments.

### Options
* all : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* raw : :ref:`Flag<Flag>` **(Required)**
 * Default: False
* view : :ref:`StrEnum<StrEnum>`
 * Values: ('valid', 'expiring', 'expired', 'revoked', 'all')
* sort : :ref:`StrEnum<StrEnum>`
 * Values: ('valid_not_after', 'serial_number', 'subject', 'cacn', 'status')
* descending : :ref:`Flag<Flag>`
 * Default: False
* offset : :ref:`Int<Int>`
* limit : :ref:`Int<Int>`
* subject : :ref:`Str<Str>`
* cacn : :ref:`Str<Str>`
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|count|Output
|counts|Output
|result|ListOfEntries
|truncated|Output

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

### Notes

### Version differences