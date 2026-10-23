#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#

from ipalib.text import _

__doc__ = _("""
Windows integration

freeipa-ng manages Windows 10/11 workstations and Windows Server as
Kerberos realm members without Active Directory, NTLM or RC4.  The signed
agent fng-agent enrolls a machine (winjoin), keeps its machine password,
local accounts, local groups and policies in sync (wincheckin) and escrows
LAPS and BitLocker recovery passwords.  freeipa-ng KDCs enforce HBAC for
the services windows-logon, windows-rdp, windows-smb, windows-http and
windows-winrm on every ticket for a Windows host.

Commands are grouped as winconfig (realm settings), winhost (Windows
hosts), winenrolltoken (enrollment tokens), winlocalgroupmap (local group
maps), winpolicy (policies and GPO bundles), winlaps and winbitlocker
(escrowed secrets).
""")
