[//]: # (THE CONTENT BELOW IS GENERATED. DO NOT EDIT.)
# wincheckin
Windows agent check-in (host-authenticated).

### Arguments
No arguments.

### Options
* state : :ref:`StrEnum<StrEnum>` **(Required)**
 * Values: ('enrolling', 'operational', 'degraded', 'unjoined')
* agent_version : :ref:`Str<Str>`
* os_version : :ref:`Str<Str>`
* os_build : :ref:`Str<Str>`
* edition : :ref:`Str<Str>`
* arch : :ref:`StrEnum<StrEnum>`
 * Values: ('x64', 'arm64')
* report : :ref:`ReportDict<ReportDict>`
* have : :ref:`Dict<Dict>`
* laps_envelope : :ref:`OpaqueStr<OpaqueStr>`
* bitlocker_envelopes : :ref:`OpaqueStr<OpaqueStr>`
* version : :ref:`Str<Str>`

### Output
|Name|Type
|-|-
|result|Output

[//]: # (ADD YOUR NOTES BELOW. THESE WILL BE PICKED EVERY TIME THE DOCS ARE REGENERATED. //end)
### Semantics

### Notes

### Version differences