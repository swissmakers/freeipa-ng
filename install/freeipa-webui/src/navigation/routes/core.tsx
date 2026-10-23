/**
 * Routes of the pages that were complete before the freeipa-ng parity work
 * (users, hosts, services, groups, HBAC, sudo, policies, OTP, DNS, RBAC,
 * trusts, configuration, ...). Owned by the foundation.
 *
 * Every page is lazily loaded (one chunk per page).
 */
import React from "react";
import type { AreaRouteModule } from "../types";

// Pages (lazy)
const ActiveUsers = React.lazy(
  () => import("src/pages/ActiveUsers/ActiveUsers")
);
const ActiveUsersTabs = React.lazy(
  () => import("src/pages/ActiveUsers/ActiveUsersTabs")
);
const StageUsers = React.lazy(() => import("src/pages/StageUsers/StageUsers"));
const StageUsersTabs = React.lazy(
  () => import("src/pages/StageUsers/StageUsersTabs")
);
const PreservedUsers = React.lazy(
  () => import("src/pages/PreservedUsers/PreservedUsers")
);
const PreservedUsersTabs = React.lazy(
  () => import("src/pages/PreservedUsers/PreservedUsersTabs")
);
const Hosts = React.lazy(() => import("src/pages/Hosts/Hosts"));
const HostsTabs = React.lazy(() => import("src/pages/Hosts/HostsTabs"));
const Services = React.lazy(() => import("src/pages/Services/Services"));
const ServicesTabs = React.lazy(
  () => import("src/pages/Services/ServicesTabs")
);
const UserGroups = React.lazy(() => import("src/pages/UserGroups/UserGroups"));
const UserGroupsTabs = React.lazy(
  () => import("src/pages/UserGroups/UserGroupsTabs")
);
const HostGroups = React.lazy(() => import("src/pages/HostGroups/HostGroups"));
const HostGroupsTabs = React.lazy(
  () => import("src/pages/HostGroups/HostGroupsTabs")
);
const Netgroups = React.lazy(() => import("src/pages/Netgroups/Netgroups"));
const NetgroupsTabs = React.lazy(
  () => import("src/pages/Netgroups/NetgroupsTabs")
);
const AutoMemUserRules = React.lazy(
  () => import("src/pages/AutoMemUserRules/AutoMemUserRules")
);
const AutoMemRulesTabs = React.lazy(
  () => import("src/pages/AutoMemUserRules/AutoMemRulesTabs")
);
const AutoMemHostRules = React.lazy(
  () => import("src/pages/AutoMemHostRules/AutoMemHostRules")
);
const HBACRules = React.lazy(() => import("src/pages/HBACRules/HBACRules"));
const HBACRulesTabs = React.lazy(
  () => import("src/pages/HBACRules/HBACRulesTabs")
);
const SubordinateIDs = React.lazy(
  () => import("src/pages/SubordinateIDs/SubordinateIDs")
);
const SubIdsTabs = React.lazy(
  () => import("src/pages/SubordinateIDs/SubIdsTabs")
);
const SubIdsStatistics = React.lazy(
  () => import("src/pages/SubordinateIDs/SubIdsStatistics")
);
const HBACServices = React.lazy(
  () => import("src/pages/HBACServices/HBACServices")
);
const HBACServicesTabs = React.lazy(
  () => import("src/pages/HBACServices/HBACServicesTabs")
);
const HBACServiceGroups = React.lazy(
  () => import("src/pages/HBACServiceGroups/HBACServiceGroups")
);
const HBACServiceGroupsTabs = React.lazy(
  () => import("src/pages/HBACServiceGroups/HBACServiceGroupsTabs")
);
const SudoRules = React.lazy(() => import("src/pages/SudoRules/SudoRules"));
const SudoRulesTabs = React.lazy(
  () => import("src/pages/SudoRules/SudoRulesTabs")
);
const SudoCmds = React.lazy(() => import("src/pages/SudoCmds/SudoCmds"));
const SudoCmdsTabs = React.lazy(
  () => import("src/pages/SudoCmds/SudoCmdsTabs")
);
const SudoCmdGroups = React.lazy(
  () => import("src/pages/SudoCmdGroups/SudoCmdGroups")
);
const SudoCmdGroupsTabs = React.lazy(
  () => import("src/pages/SudoCmdGroups/SudoCmdGroupsTabs")
);
const PasswordPolicies = React.lazy(
  () => import("src/pages/PasswordPolicies/PasswordPolicies")
);
const PasswordPoliciesTabs = React.lazy(
  () => import("src/pages/PasswordPolicies/PasswordPoliciesTabs")
);
const KrbTicketPolicy = React.lazy(
  () => import("src/pages/KrbTicketPolicy/KrbTicketPolicy")
);
const OtpTokens = React.lazy(() => import("src/pages/OtpTokens/OtpTokens"));
const OtpTokensTabs = React.lazy(
  () => import("src/pages/OtpTokens/OtpTokensTabs")
);
const IdpReferences = React.lazy(
  () => import("src/pages/IdPReferences/IdpReferences")
);
const IdpReferencesTabs = React.lazy(
  () => import("src/pages/IdPReferences/IdpReferencesTabs")
);
const CertificateMappingPage = React.lazy(
  () => import("src/pages/CertificateMapping/CertificateMapping")
);
const CertificateMappingTabs = React.lazy(
  () => import("src/pages/CertificateMapping/CertificateMappingTabs")
);
const CertificateMappingGlobalConfig = React.lazy(
  () => import("src/pages/CertificateMapping/CertificateMappingGlobalConfig")
);
const CertificateMappingMatch = React.lazy(
  () => import("src/pages/CertificateMapping/CertificateMappingMatch")
);
const DnsZones = React.lazy(() => import("src/pages/DNSZones/DnsZones"));
const DnsZonesTabs = React.lazy(
  () => import("src/pages/DNSZones/DnsZonesTabs")
);
const DnsResourceRecordsPreSettings = React.lazy(
  () => import("src/pages/DNSZones/DnsResourceRecordsPreSettings")
);
const DnsForwardZones = React.lazy(
  () => import("src/pages/DNSZones/DnsForwardZones")
);
const DnsForwardZonesTabs = React.lazy(
  () => import("src/pages/DNSZones/DnsForwardZonesTabs")
);
const DnsServers = React.lazy(() => import("src/pages/DNSZones/DnsServers"));
const DnsServersTabs = React.lazy(
  () => import("src/pages/DNSZones/DnsServersTabs")
);
const DnsGlobalConfig = React.lazy(
  () => import("src/pages/DNSZones/DnsGlobalConfig")
);
const Trusts = React.lazy(() => import("src/pages/Trusts/Trusts"));
const TrustsTabs = React.lazy(() => import("src/pages/Trusts/TrustsTabs"));
const GlobalTrustConfig = React.lazy(
  () => import("src/pages/Trusts/GlobalTrustConfig")
);
const Roles = React.lazy(() => import("src/pages/Roles/Roles"));
const RolesTabs = React.lazy(() => import("src/pages/Roles/RolesTabs"));
const Privileges = React.lazy(() => import("src/pages/Privileges/Privileges"));
const PrivilegesTabs = React.lazy(
  () => import("src/pages/Privileges/PrivilegesTabs")
);
const Permissions = React.lazy(
  () => import("src/pages/Permissions/Permissions")
);
const PermissionsTabs = React.lazy(
  () => import("src/pages/Permissions/PermissionsTabs")
);
const SelfServicePermissions = React.lazy(
  () => import("src/pages/SelfServicePermissions/SelfServicePermissions")
);
const SelfServicePermissionsTabs = React.lazy(
  () => import("src/pages/SelfServicePermissions/SelfServicePermissionsTabs")
);
const Delegations = React.lazy(
  () => import("src/pages/Delegations/Delegations")
);
const DelegationsTabs = React.lazy(
  () => import("src/pages/Delegations/DelegationsTabs")
);
const SystemAccounts = React.lazy(
  () => import("src/pages/SystemAccounts/SystemAccounts")
);
const SystemAccountTabs = React.lazy(
  () => import("src/pages/SystemAccounts/SystemAccountTabs")
);
const Configuration = React.lazy(
  () => import("src/pages/Configuration/Configuration")
);

const core: AreaRouteModule = {
  area: "core",
  defaultProfiles: ["admin"],
  routes: [
    {
      path: "active-users",
      profiles: ["admin", "self-service"],
      children: [
        { path: "", element: <ActiveUsers /> },
        {
          path: ":uid",
          children: [
            { path: "", element: <ActiveUsersTabs memberof="" /> },
            {
              path: "memberof_group",
              element: <ActiveUsersTabs memberof="group" />,
            },
            {
              path: "memberof_netgroup",
              element: <ActiveUsersTabs memberof="netgroup" />,
            },
            {
              path: "memberof_role",
              element: <ActiveUsersTabs memberof="role" />,
            },
            {
              path: "memberof_hbacrule",
              element: <ActiveUsersTabs memberof="hbacrule" />,
            },
            {
              path: "memberof_sudorule",
              element: <ActiveUsersTabs memberof="sudorule" />,
            },
            {
              path: "memberof_subid",
              element: <ActiveUsersTabs memberof="subid" />,
            },
          ],
        },
      ],
    },
    {
      path: "stage-users",
      children: [
        { path: "", element: <StageUsers /> },
        {
          path: ":uid",
          children: [{ path: "", element: <StageUsersTabs /> }],
        },
      ],
    },
    {
      path: "preserved-users",
      children: [
        { path: "", element: <PreservedUsers /> },
        {
          path: ":uid",
          children: [{ path: "", element: <PreservedUsersTabs /> }],
        },
      ],
    },
    {
      path: "hosts",
      children: [
        { path: "", element: <Hosts /> },
        {
          path: ":fqdn",
          children: [
            { path: "", element: <HostsTabs section="settings" /> },
            {
              path: "memberof_hostgroup",
              element: <HostsTabs section="memberof_hostgroup" />,
            },
            {
              path: "memberof_netgroup",
              element: <HostsTabs section="memberof_netgroup" />,
            },
            {
              path: "memberof_role",
              element: <HostsTabs section="memberof_role" />,
            },
            {
              path: "memberof_hbacrule",
              element: <HostsTabs section="memberof_hbacrule" />,
            },
            {
              path: "memberof_sudorule",
              element: <HostsTabs section="memberof_sudorule" />,
            },
            {
              path: "managedby_host",
              element: <HostsTabs section="managedby" />,
            },
          ],
        },
      ],
    },
    {
      path: "services",
      children: [
        { path: "", element: <Services /> },
        {
          path: ":id",
          children: [
            { path: "", element: <ServicesTabs section="settings" /> },
            {
              path: "memberof_role",
              element: <ServicesTabs section="memberof" />,
            },
            {
              path: "managedby_host",
              element: <ServicesTabs section="managedby" />,
            },
          ],
        },
      ],
    },
    {
      path: "user-groups",
      children: [
        { path: "", element: <UserGroups /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <UserGroupsTabs section="settings" /> },
            {
              path: "member_user",
              element: <UserGroupsTabs section="member_user" />,
            },
            {
              path: "member_group",
              element: <UserGroupsTabs section="member_group" />,
            },
            {
              path: "member_service",
              element: <UserGroupsTabs section="member_service" />,
            },
            {
              path: "member_external",
              element: <UserGroupsTabs section="member_external" />,
            },
            // ID override members (idoverrides-radius-idranges area implements
            // the tab in src/pages/UserGroups/UserGroupsMembers.tsx)
            {
              path: "member_idoverrideuser",
              element: <UserGroupsTabs section="member_idoverrideuser" />,
            },
            {
              path: "memberof_usergroup",
              element: <UserGroupsTabs section="memberof_usergroup" />,
            },
            {
              path: "memberof_netgroup",
              element: <UserGroupsTabs section="memberof_netgroup" />,
            },
            {
              path: "memberof_role",
              element: <UserGroupsTabs section="memberof_role" />,
            },
            {
              path: "memberof_hbacrule",
              element: <UserGroupsTabs section="memberof_hbacrule" />,
            },
            {
              path: "memberof_sudorule",
              element: <UserGroupsTabs section="memberof_sudorule" />,
            },
            {
              path: "manager_user",
              element: <UserGroupsTabs section="manager_user" />,
            },
            {
              path: "manager_usergroup",
              element: <UserGroupsTabs section="manager_usergroup" />,
            },
          ],
        },
      ],
    },
    {
      path: "host-groups",
      children: [
        { path: "", element: <HostGroups /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <HostGroupsTabs section="settings" /> },
            {
              path: "member_host",
              element: <HostGroupsTabs section="member_host" />,
            },
            {
              path: "member_hostgroup",
              element: <HostGroupsTabs section="member_hostgroup" />,
            },
            {
              path: "memberof_hostgroup",
              element: <HostGroupsTabs section="memberof_hostgroup" />,
            },
            {
              path: "memberof_netgroup",
              element: <HostGroupsTabs section="memberof_netgroup" />,
            },
            {
              path: "memberof_hbacrule",
              element: <HostGroupsTabs section="memberof_hbacrule" />,
            },
            {
              path: "memberof_sudorule",
              element: <HostGroupsTabs section="memberof_sudorule" />,
            },
            {
              path: "manager_user",
              element: <HostGroupsTabs section="manager_user" />,
            },
            {
              path: "manager_usergroup",
              element: <HostGroupsTabs section="manager_usergroup" />,
            },
          ],
        },
      ],
    },
    {
      path: "netgroups",
      children: [
        { path: "", element: <Netgroups /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <NetgroupsTabs section="settings" /> },
            {
              path: "member_user",
              element: <NetgroupsTabs section="member_user" />,
            },
            {
              path: "member_group",
              element: <NetgroupsTabs section="member_group" />,
            },
            {
              path: "member_host",
              element: <NetgroupsTabs section="member_host" />,
            },
            {
              path: "member_hostgroup",
              element: <NetgroupsTabs section="member_hostgroup" />,
            },
            {
              path: "member_netgroup",
              element: <NetgroupsTabs section="member_netgroup" />,
            },
            {
              path: "memberof_netgroup",
              element: <NetgroupsTabs section="memberof_netgroup" />,
            },
          ],
        },
      ],
    },
    {
      path: "user-group-rules",
      children: [
        { path: "", element: <AutoMemUserRules /> },
        {
          path: ":cn",
          children: [
            {
              path: "",
              element: (
                <AutoMemRulesTabs section="settings" automemberType="group" />
              ),
            },
          ],
        },
      ],
    },
    {
      path: "host-group-rules",
      children: [
        { path: "", element: <AutoMemHostRules /> },
        {
          path: ":cn",
          children: [
            {
              path: "",
              element: (
                <AutoMemRulesTabs
                  section="settings"
                  automemberType="hostgroup"
                />
              ),
            },
          ],
        },
      ],
    },
    {
      path: "hbac-rules",
      children: [
        { path: "", element: <HBACRules /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <HBACRulesTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "subordinate-ids",
      children: [
        { path: "", element: <SubordinateIDs /> },
        {
          path: ":ipauniqueid",
          children: [{ path: "", element: <SubIdsTabs section="settings" /> }],
        },
      ],
    },
    {
      path: "subordinate-id-statistics",
      children: [{ path: "", element: <SubIdsStatistics /> }],
    },
    {
      path: "hbac-services",
      children: [
        { path: "", element: <HBACServices /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <HBACServicesTabs section="settings" /> },
            {
              path: "memberof_hbacsvcgroup",
              element: <HBACServicesTabs section="memberof_hbacsvcgroup" />,
            },
          ],
        },
      ],
    },
    {
      path: "hbac-service-groups",
      children: [
        { path: "", element: <HBACServiceGroups /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <HBACServiceGroupsTabs section="settings" /> },
            {
              path: "member_hbacsvc",
              element: <HBACServiceGroupsTabs section="member_hbacsvc" />,
            },
          ],
        },
      ],
    },
    {
      path: "sudo-rules",
      children: [
        { path: "", element: <SudoRules /> },
        { path: ":cn", element: <SudoRulesTabs section="settings" /> },
      ],
    },
    {
      path: "sudo-commands",
      children: [
        { path: "", element: <SudoCmds /> },
        {
          path: ":sudocmd",
          children: [
            { path: "", element: <SudoCmdsTabs section="settings" /> },
            {
              path: "memberof_sudocmdgroup",
              element: <SudoCmdsTabs section="memberof_sudocmdgroup" />,
            },
          ],
        },
      ],
    },
    {
      path: "sudo-command-groups",
      children: [
        { path: "", element: <SudoCmdGroups /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <SudoCmdGroupsTabs section="settings" /> },
            {
              path: "member_sudocmd",
              element: <SudoCmdGroupsTabs section="member_sudocmd" />,
            },
          ],
        },
      ],
    },
    {
      path: "password-policies",
      children: [
        { path: "", element: <PasswordPolicies /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <PasswordPoliciesTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "kerberos-ticket-policy",
      children: [{ path: "", element: <KrbTicketPolicy /> }],
    },
    {
      path: "otp-tokens",
      profiles: ["admin", "self-service"],
      children: [
        { path: "", element: <OtpTokens /> },
        {
          path: ":ipatokenuniqueid",
          children: [
            { path: "", element: <OtpTokensTabs section="settings" /> },
            {
              path: "managedby_user",
              element: <OtpTokensTabs section="managedby_user" />,
            },
          ],
        },
      ],
    },
    {
      path: "identity-provider-references",
      children: [
        { path: "", element: <IdpReferences /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <IdpReferencesTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "cert-id-mapping-rules",
      children: [
        { path: "", element: <CertificateMappingPage /> },
        {
          path: ":cn",
          children: [
            {
              path: "",
              element: <CertificateMappingTabs section="settings" />,
            },
          ],
        },
      ],
    },
    {
      path: "cert-id-mapping-global-config",
      children: [{ path: "", element: <CertificateMappingGlobalConfig /> }],
    },
    {
      path: "cert-id-mapping-match",
      children: [{ path: "", element: <CertificateMappingMatch /> }],
    },
    {
      path: "dns-zones",
      feature: "dns",
      children: [
        { path: "", element: <DnsZones /> },
        {
          path: ":idnsname",
          children: [
            { path: "", element: <DnsZonesTabs section="settings" /> },
            {
              path: "dns-records",
              children: [
                { path: "", element: <DnsZonesTabs section="dns-records" /> },
                {
                  path: ":recordName",
                  element: <DnsResourceRecordsPreSettings />,
                },
              ],
            },
          ],
        },
      ],
    },
    {
      path: "dns-forward-zones",
      feature: "dns",
      children: [
        { path: "", element: <DnsForwardZones /> },
        {
          path: ":idnsname",
          children: [
            { path: "", element: <DnsForwardZonesTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "dns-servers",
      feature: "dns",
      children: [
        { path: "", element: <DnsServers /> },
        {
          path: ":idnsserverid",
          children: [
            { path: "", element: <DnsServersTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "dns-global-config",
      feature: "dns",
      children: [{ path: "", element: <DnsGlobalConfig /> }],
    },
    {
      path: "trusts",
      feature: "trust",
      children: [
        { path: "", element: <Trusts /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <TrustsTabs section="settings" /> },
            {
              path: "trusted-domains",
              children: [
                { path: "", element: <TrustsTabs section="trusted-domains" /> },
              ],
            },
          ],
        },
      ],
    },
    {
      path: "trusts-config",
      feature: "trust",
      children: [{ path: "", element: <GlobalTrustConfig /> }],
    },
    {
      path: "roles",
      children: [
        { path: "", element: <Roles /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <RolesTabs section="settings" /> },
            {
              path: "member_user",
              element: <RolesTabs section="member_user" />,
            },
            {
              path: "member_group",
              element: <RolesTabs section="member_group" />,
            },
            {
              path: "member_host",
              element: <RolesTabs section="member_host" />,
            },
            {
              path: "member_hostgroup",
              element: <RolesTabs section="member_hostgroup" />,
            },
            {
              path: "member_service",
              element: <RolesTabs section="member_service" />,
            },
            {
              path: "member_idoverrideuser",
              element: <RolesTabs section="member_idoverrideuser" />,
            },
            {
              path: "member_sysaccount",
              element: <RolesTabs section="member_sysaccount" />,
            },
            { path: "privileges", element: <RolesTabs section="privileges" /> },
          ],
        },
      ],
    },
    {
      path: "privileges",
      children: [
        { path: "", element: <Privileges /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <PrivilegesTabs section="settings" /> },
            {
              path: "permissions",
              element: <PrivilegesTabs section="permissions" />,
            },
            {
              path: "member_role",
              element: <PrivilegesTabs section="member_role" />,
            },
          ],
        },
      ],
    },
    {
      path: "permissions",
      children: [
        { path: "", element: <Permissions /> },
        {
          path: ":cn",
          children: [
            { path: "", element: <PermissionsTabs section="settings" /> },
            {
              path: "privileges",
              element: <PermissionsTabs section="privileges" />,
            },
          ],
        },
      ],
    },
    {
      path: "selfservice-permissions",
      children: [
        { path: "", element: <SelfServicePermissions /> },
        {
          path: ":aciname",
          children: [
            {
              path: "",
              element: <SelfServicePermissionsTabs section="settings" />,
            },
          ],
        },
      ],
    },
    {
      path: "delegations",
      children: [
        { path: "", element: <Delegations /> },
        {
          path: ":aciname",
          children: [
            { path: "", element: <DelegationsTabs section="settings" /> },
          ],
        },
      ],
    },
    {
      path: "system-accounts",
      children: [
        { path: "", element: <SystemAccounts /> },
        {
          path: ":uid",
          children: [
            { path: "", element: <SystemAccountTabs section="settings" /> },
            {
              path: "member_role",
              element: <SystemAccountTabs section="member_role" />,
            },
          ],
        },
      ],
    },
    { path: "configuration", element: <Configuration /> },
  ],
};

export default core;
