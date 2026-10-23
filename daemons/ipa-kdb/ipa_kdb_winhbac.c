/*
 * Copyright (C) 2026  FreeIPA Contributors see COPYING for license
 */

/*
 * freeipa-ng: HBAC enforcement at the KDC for Windows hosts, and Kerberos key
 * hygiene for Windows host entries (doc/ng/windows-design.md sec. 11).
 *
 * A Windows host is an IPA host entry with the auxiliary objectclass
 * fngWindowsHost.  Every ticket whose target is such an entry (AS, TGS,
 * S4U2Proxy, RBCD) is checked against the enabled HBAC allow rules for the
 * five Windows HBAC services.  The evaluator is a small built-in
 * implementation (DW-5) of the subset of HBAC that SSSD applies: users, hosts
 * and services with their categories; sourceHost, externalHost and
 * accessTime are ignored.  Its behaviour is pinned by the normative vectors
 * in Appendix A of the design, which the server side (pyhbac) shares.
 *
 * Layout:
 *   1. pure helpers (service mapping, mode parsing, DN canonicalization,
 *      evaluator, rule cache, decisions, key filter)
 *   2. LDAP access (rule cache load, lastUSN probe, memberOf lookups)
 *   3. the check called from the kdcpolicy and delegation hooks
 */

#include <errno.h>
#include <syslog.h>
#include <strings.h>
#include <unicase.h>
#include <uninorm.h>

#include "ipa_kdb.h"

/* ------------------------------------------------------------------------
 * 1. Pure helpers
 * ------------------------------------------------------------------------ */

static const char *const winhbac_svc_names[IPADB_WINHBAC_SVC_COUNT] = {
    [IPADB_WINHBAC_SVC_LOGON] = "windows-logon",
    [IPADB_WINHBAC_SVC_RDP] = "windows-rdp",
    [IPADB_WINHBAC_SVC_SMB] = "windows-smb",
    [IPADB_WINHBAC_SVC_HTTP] = "windows-http",
    [IPADB_WINHBAC_SVC_WINRM] = "windows-winrm",
};

/* First component of the requested principal -> HBAC service (sec. 11.3) */
static const struct {
    const char *name;
    enum ipadb_winhbac_svc svc;
} winhbac_krb_services[] = {
    { "host", IPADB_WINHBAC_SVC_LOGON },
    { "RestrictedKrbHost", IPADB_WINHBAC_SVC_LOGON },
    { "TERMSRV", IPADB_WINHBAC_SVC_RDP },
    { "cifs", IPADB_WINHBAC_SVC_SMB },
    { "HTTP", IPADB_WINHBAC_SVC_HTTP },
    { "WSMAN", IPADB_WINHBAC_SVC_WINRM },
    { NULL, IPADB_WINHBAC_SVC_NONE }
};

const char *ipadb_winhbac_service_name(enum ipadb_winhbac_svc svc)
{
    if (svc <= IPADB_WINHBAC_SVC_NONE || svc >= IPADB_WINHBAC_SVC_COUNT) {
        return NULL;
    }
    return winhbac_svc_names[svc];
}

enum ipadb_winhbac_svc ipadb_winhbac_service_by_name(const char *hbac_name)
{
    int i;

    if (hbac_name == NULL) {
        return IPADB_WINHBAC_SVC_NONE;
    }
    for (i = 0; i < IPADB_WINHBAC_SVC_COUNT; i++) {
        if (strcasecmp(hbac_name, winhbac_svc_names[i]) == 0) {
            return (enum ipadb_winhbac_svc)i;
        }
    }
    return IPADB_WINHBAC_SVC_NONE;
}

enum ipadb_winhbac_svc ipadb_winhbac_map_service(const char *krb_service,
                                                 size_t len)
{
    size_t i;

    if (krb_service == NULL || len == 0 ||
        memchr(krb_service, '\0', len) != NULL) {
        return IPADB_WINHBAC_SVC_NONE;
    }

    for (i = 0; winhbac_krb_services[i].name != NULL; i++) {
        if (strlen(winhbac_krb_services[i].name) == len &&
            strncasecmp(winhbac_krb_services[i].name, krb_service, len) == 0) {
            return winhbac_krb_services[i].svc;
        }
    }
    return IPADB_WINHBAC_SVC_NONE;
}

enum ipadb_winhbac_svc ipadb_winhbac_map_principal(krb5_context kcontext,
                                                   krb5_const_principal princ)
{
    const krb5_data *comp;

    /* Only service principals (service/host) name a Windows service. */
    if (princ == NULL || krb5_princ_size(kcontext, princ) < 2) {
        return IPADB_WINHBAC_SVC_NONE;
    }
    comp = krb5_princ_component(kcontext, princ, 0);
    if (comp == NULL) {
        return IPADB_WINHBAC_SVC_NONE;
    }
    return ipadb_winhbac_map_service(comp->data, comp->length);
}

/* fngWinHbacEnforce: only an explicit FALSE selects audit mode (sec. 11.6). */
enum ipadb_winhbac_mode ipadb_winhbac_parse_mode(const char *value)
{
    if (value != NULL && strcasecmp(value, "FALSE") == 0) {
        return IPADB_WINHBAC_AUDIT;
    }
    return IPADB_WINHBAC_ENFORCE;
}

bool ipadb_winhbac_is_s4u2self(krb5_pa_data *const *padata)
{
    size_t i;

    for (i = 0; padata != NULL && padata[i] != NULL; i++) {
        if (padata[i]->pa_type == KRB5_PADATA_FOR_USER ||
            padata[i]->pa_type == KRB5_PADATA_S4U_X509_USER) {
            return true;
        }
    }
    return false;
}

/* S4U2Self issues a ticket to the requester itself, so it is not checked.
 * The KDC already requires the requested server to be the header ticket
 * client; we additionally only skip when that is visibly the case, so that
 * an S4U padata on an unrelated request cannot be used to skip the check. */
bool ipadb_winhbac_skip_s4u2self(krb5_context kcontext,
                                 const krb5_kdc_req *request,
                                 krb5_const_principal header_client,
                                 const krb5_db_entry *server)
{
    if (request == NULL || header_client == NULL ||
        !ipadb_winhbac_is_s4u2self(request->padata)) {
        return false;
    }

    if (request->server != NULL &&
        krb5_principal_compare(kcontext, header_client, request->server)) {
        return true;
    }
    if (server != NULL && server->princ != NULL &&
        krb5_principal_compare(kcontext, header_client, server->princ)) {
        return true;
    }
    return false;
}

/* Canonical DN for comparisons: RFC 4514 form produced by the OpenLDAP DN
 * parser, then Unicode lower case (NFC).  All IPA naming attributes (uid,
 * cn, fqdn, ipaUniqueID) are case-insensitive.  A value that does not parse
 * as a DN is case-folded as-is; it can then only match an identical string. */
krb5_error_code ipadb_winhbac_dn_canon(const char *dn, char **out)
{
    char *norm = NULL;
    const char *src;
    uint8_t *folded;
    size_t len = 0;
    char *res;
    char *p;

    *out = NULL;
    if (dn == NULL) {
        return EINVAL;
    }

    if (ldap_dn_normalize(dn, LDAP_DN_FORMAT_LDAP, &norm,
                          LDAP_DN_FORMAT_LDAPV3 | LDAP_DN_PRETTY)
            == LDAP_SUCCESS && norm != NULL) {
        src = norm;
    } else {
        src = dn;
    }

    folded = u8_tolower((const uint8_t *)src, strlen(src), NULL, UNINORM_NFC,
                        NULL, &len);
    if (folded != NULL) {
        res = malloc(len + 1);
        if (res != NULL) {
            memcpy(res, folded, len);
            res[len] = '\0';
        }
        free(folded);
    } else {
        /* not valid UTF-8: ASCII case folding only */
        res = strdup(src);
        for (p = res; p != NULL && *p != '\0'; p++) {
            *p = tolower((unsigned char)*p);
        }
    }

    ldap_memfree(norm);
    if (res == NULL) {
        return ENOMEM;
    }
    *out = res;
    return 0;
}

void ipadb_winhbac_free_list(char **list)
{
    size_t i;

    for (i = 0; list != NULL && list[i] != NULL; i++) {
        free(list[i]);
    }
    free(list);
}

krb5_error_code ipadb_winhbac_canon_list(char *const *in, char ***out)
{
    char **list;
    size_t n, i;
    krb5_error_code kerr;

    *out = NULL;
    for (n = 0; in != NULL && in[n] != NULL; n++) /* count */ ;
    if (n == 0) {
        return 0;
    }

    list = calloc(n + 1, sizeof(char *));
    if (list == NULL) {
        return ENOMEM;
    }
    for (i = 0; i < n; i++) {
        kerr = ipadb_winhbac_dn_canon(in[i], &list[i]);
        if (kerr) {
            ipadb_winhbac_free_list(list);
            return kerr;
        }
    }
    *out = list;
    return 0;
}

static bool winhbac_list_has(char *const *list, const char *dn)
{
    size_t i;

    if (list == NULL || dn == NULL) {
        return false;
    }
    for (i = 0; list[i] != NULL; i++) {
        if (strcmp(list[i], dn) == 0) {
            return true;
        }
    }
    return false;
}

/* members intersects {dn} + memberof */
static bool winhbac_intersects(char *const *members, const char *dn,
                               char *const *memberof)
{
    size_t i;

    if (members == NULL) {
        return false;
    }
    if (winhbac_list_has(members, dn)) {
        return true;
    }
    for (i = 0; memberof != NULL && memberof[i] != NULL; i++) {
        if (winhbac_list_has(members, memberof[i])) {
            return true;
        }
    }
    return false;
}

static bool winhbac_service_matches(const struct ipadb_winhbac_rule *rule,
                                    const char *svc_dn, char **svc_memberof)
{
    return rule->service_all ||
           (svc_dn != NULL &&
            winhbac_intersects(rule->services, svc_dn, svc_memberof));
}

bool ipadb_winhbac_eval(const struct ipadb_winhbac_rule *rules, size_t nrules,
                        bool foreign_client, const char *user_dn,
                        char **user_memberof,
                        const char *host_dn, char **host_memberof,
                        const char *svc_dn, char **svc_memberof,
                        const char **matched)
{
    const struct ipadb_winhbac_rule *rule;
    size_t i;

    if (matched != NULL) {
        *matched = NULL;
    }

    for (i = 0; rules != NULL && i < nrules; i++) {
        rule = &rules[i];

        if (!rule->user_all &&
            (foreign_client ||
             !winhbac_intersects(rule->users, user_dn, user_memberof))) {
            continue;
        }
        if (!rule->host_all &&
            !winhbac_intersects(rule->hosts, host_dn, host_memberof)) {
            continue;
        }
        if (!winhbac_service_matches(rule, svc_dn, svc_memberof)) {
            continue;
        }

        if (matched != NULL) {
            *matched = rule->name;
        }
        return true;
    }

    return false;
}

bool ipadb_winhbac_may_match(const struct ipadb_winhbac_rule *rules,
                             size_t nrules, bool foreign_client,
                             const char *svc_dn, char **svc_memberof)
{
    const struct ipadb_winhbac_rule *rule;
    size_t i;

    for (i = 0; rules != NULL && i < nrules; i++) {
        rule = &rules[i];

        if (!winhbac_service_matches(rule, svc_dn, svc_memberof)) {
            continue;
        }
        if (!rule->user_all &&
            (foreign_client || rule->users == NULL ||
             rule->users[0] == NULL)) {
            continue;
        }
        if (!rule->host_all &&
            (rule->hosts == NULL || rule->hosts[0] == NULL)) {
            continue;
        }
        return true;
    }

    return false;
}

static void winhbac_rule_free(struct ipadb_winhbac_rule *rule)
{
    free(rule->name);
    ipadb_winhbac_free_list(rule->users);
    ipadb_winhbac_free_list(rule->hosts);
    ipadb_winhbac_free_list(rule->services);
    memset(rule, 0, sizeof(*rule));
}

struct ipadb_winhbac_cache *ipadb_winhbac_cache_new(void)
{
    return calloc(1, sizeof(struct ipadb_winhbac_cache));
}

void ipadb_winhbac_cache_free(struct ipadb_winhbac_cache *cache)
{
    size_t i;

    if (cache == NULL) {
        return;
    }
    for (i = 0; i < cache->nrules; i++) {
        winhbac_rule_free(&cache->rules[i]);
    }
    free(cache->rules);
    for (i = 0; i < IPADB_WINHBAC_SVC_COUNT; i++) {
        free(cache->services[i].dn);
        ipadb_winhbac_free_list(cache->services[i].memberof);
    }
    free(cache->usn);
    free(cache);
}

krb5_error_code
ipadb_winhbac_cache_set_service(struct ipadb_winhbac_cache *cache,
                                enum ipadb_winhbac_svc svc, const char *dn,
                                char *const *memberof)
{
    struct ipadb_winhbac_service *s;
    char *cdn = NULL;
    char **cmo = NULL;
    krb5_error_code kerr;

    if (cache == NULL || dn == NULL ||
        svc <= IPADB_WINHBAC_SVC_NONE || svc >= IPADB_WINHBAC_SVC_COUNT) {
        return EINVAL;
    }

    kerr = ipadb_winhbac_dn_canon(dn, &cdn);
    if (kerr) {
        return kerr;
    }
    kerr = ipadb_winhbac_canon_list(memberof, &cmo);
    if (kerr) {
        free(cdn);
        return kerr;
    }

    s = &cache->services[svc];
    free(s->dn);
    ipadb_winhbac_free_list(s->memberof);
    s->dn = cdn;
    s->memberof = cmo;
    return 0;
}

/* Is dn (canonical) one of the Windows services or one of their groups? */
static bool winhbac_is_windows_service(const struct ipadb_winhbac_cache *cache,
                                       const char *dn)
{
    size_t i;

    for (i = 0; i < IPADB_WINHBAC_SVC_COUNT; i++) {
        if (cache->services[i].dn != NULL &&
            strcmp(cache->services[i].dn, dn) == 0) {
            return true;
        }
        if (winhbac_list_has(cache->services[i].memberof, dn)) {
            return true;
        }
    }
    return false;
}

static bool winhbac_is_all(const char *category)
{
    return category != NULL && strcasecmp(category, "all") == 0;
}

/* Services must be set before rules are added (the rule filter of sec. 11.5
 * keeps only rules that can apply to a Windows service). */
krb5_error_code
ipadb_winhbac_cache_add_rule(struct ipadb_winhbac_cache *cache,
                             const struct ipadb_winhbac_rule_attrs *attrs,
                             bool *added)
{
    struct ipadb_winhbac_rule rule = { 0 };
    struct ipadb_winhbac_rule *tmp;
    bool relevant = false;
    krb5_error_code kerr;
    size_t i;

    if (added != NULL) {
        *added = false;
    }
    if (cache == NULL || attrs == NULL) {
        return EINVAL;
    }

    /* Disabled and non-allow rules never grant access (A6, A15). The LDAP
     * filter already excludes them; this is defence in depth. */
    if (attrs->enabled == NULL || strcasecmp(attrs->enabled, "TRUE") != 0) {
        return 0;
    }
    if (attrs->access_type == NULL ||
        strcasecmp(attrs->access_type, "allow") != 0) {
        return 0;
    }

    rule.user_all = winhbac_is_all(attrs->user_category);
    rule.host_all = winhbac_is_all(attrs->host_category);
    rule.service_all = winhbac_is_all(attrs->service_category);

    if (!rule.service_all) {
        kerr = ipadb_winhbac_canon_list(attrs->member_service, &rule.services);
        if (kerr) {
            goto fail;
        }
        for (i = 0; rule.services != NULL && rule.services[i] != NULL; i++) {
            if (winhbac_is_windows_service(cache, rule.services[i])) {
                relevant = true;
                break;
            }
        }
        if (!relevant) {
            /* cannot apply to any Windows service */
            winhbac_rule_free(&rule);
            return 0;
        }
    }

    if (!rule.user_all) {
        kerr = ipadb_winhbac_canon_list(attrs->member_user, &rule.users);
        if (kerr) {
            goto fail;
        }
    }
    if (!rule.host_all) {
        kerr = ipadb_winhbac_canon_list(attrs->member_host, &rule.hosts);
        if (kerr) {
            goto fail;
        }
    }

    rule.name = strdup(attrs->name != NULL ? attrs->name : "-");
    if (rule.name == NULL) {
        kerr = ENOMEM;
        goto fail;
    }

    if (cache->nrules == cache->rules_alloc) {
        size_t n = cache->rules_alloc ? cache->rules_alloc * 2 : 16;

        tmp = realloc(cache->rules, n * sizeof(*tmp));
        if (tmp == NULL) {
            kerr = ENOMEM;
            goto fail;
        }
        cache->rules = tmp;
        cache->rules_alloc = n;
    }
    cache->rules[cache->nrules++] = rule;

    if (added != NULL) {
        *added = true;
    }
    return 0;

fail:
    winhbac_rule_free(&rule);
    return kerr;
}

enum ipadb_winhbac_refresh
ipadb_winhbac_refresh_needed(const struct ipadb_winhbac_cache *cache,
                             time_t now)
{
    if (cache == NULL) {
        return IPADB_WINHBAC_REFRESH_LOAD;
    }
    /* clock went backwards: do not trust the timestamps */
    if (now < cache->validated || now < cache->loaded) {
        return IPADB_WINHBAC_REFRESH_LOAD;
    }
    if (now - cache->validated < IPADB_WINHBAC_CACHE_TIME) {
        return IPADB_WINHBAC_REFRESH_NONE;
    }
    if (cache->usn == NULL ||
        now - cache->loaded >= IPADB_WINHBAC_FULL_RELOAD) {
        return IPADB_WINHBAC_REFRESH_LOAD;
    }
    return IPADB_WINHBAC_REFRESH_PROBE;
}

bool ipadb_winhbac_usn_current(const struct ipadb_winhbac_cache *cache,
                               const char *usn)
{
    return cache != NULL && cache->usn != NULL && usn != NULL &&
           strcmp(cache->usn, usn) == 0;
}

bool ipadb_winhbac_cache_usable(const struct ipadb_winhbac_cache *cache,
                                time_t now)
{
    time_t age;

    if (cache == NULL) {
        return false;
    }
    age = now - cache->validated;
    if (age < 0) {
        age = -age;
    }
    return age <= IPADB_WINHBAC_MAX_STALE;
}

enum ipadb_winhbac_client
ipadb_winhbac_classify_entry(krb5_error_code lookup_err,
                             const krb5_db_entry *entry)
{
    const struct ipadb_e_data *ied;

    if (lookup_err == KRB5_KDB_NOENTRY) {
        return IPADB_WINHBAC_CLIENT_UNKNOWN;
    }
    if (lookup_err != 0) {
        return IPADB_WINHBAC_CLIENT_ERROR;
    }
    if (entry == NULL) {
        return IPADB_WINHBAC_CLIENT_UNKNOWN;
    }
    ied = (const struct ipadb_e_data *)entry->e_data;
    if (ied == NULL || ied->magic != IPA_E_DATA_MAGIC ||
        ied->entry_dn == NULL) {
        /* not a principal of this realm's directory (e.g. a referral) */
        return IPADB_WINHBAC_CLIENT_UNKNOWN;
    }
    return ied->is_user_object ? IPADB_WINHBAC_CLIENT_USER
                               : IPADB_WINHBAC_CLIENT_NONUSER;
}

krb5_error_code ipadb_winhbac_decision(enum ipadb_winhbac_result result,
                                       enum ipadb_winhbac_mode mode,
                                       bool delegation, const char **status)
{
    krb5_error_code deny_code;
    const char *deny_status;

    if (status != NULL) {
        *status = NULL;
    }

    switch (result) {
    case IPADB_WINHBAC_RESULT_ALLOW:
    case IPADB_WINHBAC_RESULT_BYPASS:
        return 0;
    case IPADB_WINHBAC_RESULT_DENY:
        deny_status = IPADB_WINHBAC_STATUS_DENIED;
        break;
    case IPADB_WINHBAC_RESULT_UNKNOWN_CLIENT:
        deny_status = IPADB_WINHBAC_STATUS_UNKNOWN_CLIENT;
        break;
    case IPADB_WINHBAC_RESULT_ERROR:
    default:
        deny_status = IPADB_WINHBAC_STATUS_ERROR;
        break;
    }

    if (mode == IPADB_WINHBAC_AUDIT) {
        return 0;
    }

    deny_code = delegation ? KRB5KDC_ERR_BADOPTION : KRB5KDC_ERR_POLICY;
    if (status != NULL) {
        *status = deny_status;
    }
    return deny_code;
}

static bool winhbac_enctype_allowed(krb5_int16 enctype)
{
    return enctype == ENCTYPE_AES256_CTS_HMAC_SHA1_96 ||
           enctype == ENCTYPE_AES128_CTS_HMAC_SHA1_96;
}

int ipadb_windows_filter_keys(krb5_key_data *keys, int n_keys,
                              krb5_enctype *dropped, int max_dropped,
                              int *n_dropped)
{
    krb5_enctype etype;
    int i, j, k, kept = 0, nd = 0;
    bool seen;

    for (i = 0; keys != NULL && i < n_keys; i++) {
        etype = keys[i].key_data_type[0];

        if (winhbac_enctype_allowed(keys[i].key_data_type[0])) {
            if (kept != i) {
                keys[kept] = keys[i];
            }
            kept++;
            continue;
        }

        seen = false;
        for (k = 0; k < nd; k++) {
            if (dropped[k] == etype) {
                seen = true;
                break;
            }
        }
        if (!seen && dropped != NULL && nd < max_dropped) {
            dropped[nd++] = etype;
        }

        for (j = 0; j < 2; j++) {
            if (keys[i].key_data_contents[j] != NULL &&
                keys[i].key_data_length[j] != 0) {
                memset(keys[i].key_data_contents[j], 0,
                       keys[i].key_data_length[j]);
            }
            free(keys[i].key_data_contents[j]);
            keys[i].key_data_contents[j] = NULL;
        }
    }

    /* the tail now holds moved or freed slots */
    for (i = kept; keys != NULL && i < n_keys; i++) {
        memset(&keys[i], 0, sizeof(keys[i]));
    }

    if (n_dropped != NULL) {
        *n_dropped = nd;
    }
    return kept;
}

bool ipadb_is_windows_host_entry(const krb5_db_entry *entry)
{
    const struct ipadb_e_data *ied;

    if (entry == NULL || entry->e_data == NULL) {
        return false;
    }
    ied = (const struct ipadb_e_data *)entry->e_data;
    return ied->magic == IPA_E_DATA_MAGIC && ied->is_windows_host;
}

/* ------------------------------------------------------------------------
 * 2. LDAP access
 * ------------------------------------------------------------------------ */

#define WINHBAC_SVC_FILTER "(&(objectClass=ipaHBACService)" \
                             "(|(cn=windows-logon)(cn=windows-rdp)" \
                               "(cn=windows-smb)(cn=windows-http)" \
                               "(cn=windows-winrm)))"

#define WINHBAC_RULE_FILTER "(&(objectClass=ipaHBACRule)" \
                              "(ipaEnabledFlag=TRUE)" \
                              "(accessRuleType=allow))"

static char *winhbac_svc_attrs[] = {
    "cn",
    "memberOf",
    NULL
};

static char *winhbac_rule_attrs[] = {
    "cn",
    "ipaUniqueID",
    "ipaEnabledFlag",
    "accessRuleType",
    "userCategory",
    "hostCategory",
    "serviceCategory",
    "memberUser",
    "memberHost",
    "memberService",
    NULL
};

/* fngWinHbacEnforce from cn=windows,cn=etc.  A missing entry or attribute
 * means ENFORCE.  Errors are not fatal for the global configuration; they
 * select ENFORCE (fail closed for Windows hosts only). */
krb5_error_code ipadb_load_winhbac_mode(struct ipadb_context *ipactx,
                                        enum ipadb_winhbac_mode *mode)
{
    char *attrs[] = { "fngWinHbacEnforce", NULL };
    LDAPMessage *res = NULL;
    LDAPMessage *first;
    char *base = NULL;
    char *value = NULL;
    krb5_error_code kerr;
    int ret;

    *mode = IPADB_WINHBAC_ENFORCE;

    ret = asprintf(&base, "cn=windows,cn=etc,%s", ipactx->base);
    if (ret == -1) {
        return ENOMEM;
    }

    kerr = ipadb_simple_search(ipactx, base, LDAP_SCOPE_BASE,
                               "(objectClass=*)", attrs, &res);
    if (kerr == KRB5_KDB_NOENTRY) {
        kerr = 0;
        goto done;
    }
    if (kerr) {
        krb5_klog_syslog(LOG_WARNING, "IPA winhbac: cannot read %s, "
                         "Windows HBAC mode is enforce", base);
        kerr = 0;
        goto done;
    }

    first = ipactx->lcontext ? ldap_first_entry(ipactx->lcontext, res) : NULL;
    if (first == NULL) {
        goto done;
    }

    ret = ipadb_ldap_attr_to_str(ipactx->lcontext, first,
                                 "fngWinHbacEnforce", &value);
    if (ret == 0) {
        *mode = ipadb_winhbac_parse_mode(value);
    } else if (ret != ENOENT) {
        kerr = ret;
    }

done:
    free(value);
    ldap_msgfree(res);
    free(base);
    return kerr;
}

/* A fingerprint of the directory's lastUSN (rootDSE; nsslapd-entryusn-global
 * is on in IPA).  Any write to the local backend changes it, so an unchanged
 * value proves the HBAC rules are unchanged.  *usn is NULL if the server does
 * not publish it. */
static krb5_error_code winhbac_fetch_usn(struct ipadb_context *ipactx,
                                         char **usn)
{
    char *attrs[] = { "lastusn", NULL };
    char rootdse[] = "";
    LDAPMessage *res = NULL;
    LDAPMessage *first;
    BerElement *ber = NULL;
    struct berval **vals;
    char *attr;
    char *fp = NULL;
    char *tmp;
    krb5_error_code kerr;
    int ret;
    int i;

    *usn = NULL;

    kerr = ipadb_simple_search(ipactx, rootdse, LDAP_SCOPE_BASE,
                               "(objectClass=*)", attrs, &res);
    if (kerr) {
        goto done;
    }
    first = ldap_first_entry(ipactx->lcontext, res);
    if (first == NULL) {
        goto done;
    }

    for (attr = ldap_first_attribute(ipactx->lcontext, first, &ber);
         attr != NULL;
         attr = ldap_next_attribute(ipactx->lcontext, first, ber)) {
        if (strncasecmp(attr, "lastusn", 7) == 0) {
            vals = ldap_get_values_len(ipactx->lcontext, first, attr);
            for (i = 0; vals != NULL && vals[i] != NULL; i++) {
                ret = asprintf(&tmp, "%s%s=%.*s;", fp ? fp : "", attr,
                               (int)vals[i]->bv_len, vals[i]->bv_val);
                if (ret == -1) {
                    kerr = ENOMEM;
                    ldap_value_free_len(vals);
                    ldap_memfree(attr);
                    goto done;
                }
                free(fp);
                fp = tmp;
            }
            ldap_value_free_len(vals);
        }
        ldap_memfree(attr);
    }

    *usn = fp;
    fp = NULL;

done:
    if (ber != NULL) {
        ber_free(ber, 0);
    }
    free(fp);
    ldap_msgfree(res);
    return kerr;
}

static krb5_error_code winhbac_load_services(struct ipadb_context *ipactx,
                                             struct ipadb_winhbac_cache *cache)
{
    LDAPMessage *res = NULL;
    LDAPMessage *le;
    enum ipadb_winhbac_svc svc;
    char *base = NULL;
    char *cn = NULL;
    char *dn = NULL;
    char **memberof = NULL;
    krb5_error_code kerr;
    int ret;
    int i;

    ret = asprintf(&base, "cn=hbacservices,cn=hbac,%s", ipactx->base);
    if (ret == -1) {
        return ENOMEM;
    }

    kerr = ipadb_simple_search(ipactx, base, LDAP_SCOPE_ONELEVEL,
                               WINHBAC_SVC_FILTER, winhbac_svc_attrs, &res);
    if (kerr == KRB5_KDB_NOENTRY) {
        kerr = 0;
    } else if (kerr) {
        goto done;
    } else {
        for (le = ldap_first_entry(ipactx->lcontext, res); le != NULL;
             le = ldap_next_entry(ipactx->lcontext, le)) {
            ret = ipadb_ldap_attr_to_str(ipactx->lcontext, le, "cn", &cn);
            if (ret != 0) {
                if (ret == ENOENT) {
                    continue;
                }
                kerr = ret;
                goto done;
            }
            svc = ipadb_winhbac_service_by_name(cn);
            free(cn);
            cn = NULL;
            if (svc == IPADB_WINHBAC_SVC_NONE) {
                continue;
            }

            dn = ldap_get_dn(ipactx->lcontext, le);
            if (dn == NULL) {
                kerr = ENOMEM;
                goto done;
            }
            ret = ipadb_ldap_attr_to_strlist(ipactx->lcontext, le,
                                             "memberOf", &memberof);
            if (ret != 0 && ret != ENOENT) {
                kerr = ret;
                goto done;
            }

            kerr = ipadb_winhbac_cache_set_service(cache, svc, dn, memberof);
            ldap_memfree(dn);
            dn = NULL;
            ipadb_winhbac_free_list(memberof);
            memberof = NULL;
            if (kerr) {
                goto done;
            }
        }
    }

    /* A service that does not exist (yet) keeps its would-be DN, so that
     * requests map uniformly; no rule can reference it. */
    for (i = 0; i < IPADB_WINHBAC_SVC_COUNT; i++) {
        if (cache->services[i].dn != NULL) {
            continue;
        }
        ret = asprintf(&dn, "cn=%s,%s", winhbac_svc_names[i], base);
        if (ret == -1) {
            dn = NULL;
            kerr = ENOMEM;
            goto done;
        }
        kerr = ipadb_winhbac_cache_set_service(cache, i, dn, NULL);
        free(dn);
        dn = NULL;
        if (kerr) {
            goto done;
        }
    }

done:
    free(cn);
    if (dn != NULL) {
        ldap_memfree(dn);
    }
    ipadb_winhbac_free_list(memberof);
    ldap_msgfree(res);
    free(base);
    return kerr;
}

static void winhbac_rule_attrs_free(struct ipadb_winhbac_rule_attrs *a)
{
    free((char *)a->name);
    free((char *)a->enabled);
    free((char *)a->access_type);
    free((char *)a->user_category);
    free((char *)a->host_category);
    free((char *)a->service_category);
    ipadb_winhbac_free_list(a->member_user);
    ipadb_winhbac_free_list(a->member_host);
    ipadb_winhbac_free_list(a->member_service);
    memset(a, 0, sizeof(*a));
}

static krb5_error_code winhbac_get_str(LDAP *lc, LDAPMessage *le,
                                       char *attr, const char **out)
{
    char *val = NULL;
    int ret;

    *out = NULL;
    ret = ipadb_ldap_attr_to_str(lc, le, attr, &val);
    if (ret == ENOENT) {
        return 0;
    }
    if (ret == 0) {
        *out = val;
    }
    return ret;
}

static krb5_error_code winhbac_get_list(LDAP *lc, LDAPMessage *le,
                                        char *attr, char ***out)
{
    int ret;

    *out = NULL;
    ret = ipadb_ldap_attr_to_strlist(lc, le, attr, out);
    return ret == ENOENT ? 0 : ret;
}

static krb5_error_code winhbac_load_rules(struct ipadb_context *ipactx,
                                          struct ipadb_winhbac_cache *cache)
{
    struct ipadb_winhbac_rule_attrs a = { 0 };
    LDAPMessage *res = NULL;
    LDAPMessage *le;
    LDAP *lc;
    char *base = NULL;
    const char *uid = NULL;
    krb5_error_code kerr;
    int ret;

    ret = asprintf(&base, "cn=hbac,%s", ipactx->base);
    if (ret == -1) {
        return ENOMEM;
    }

    kerr = ipadb_simple_search(ipactx, base, LDAP_SCOPE_SUBTREE,
                               WINHBAC_RULE_FILTER, winhbac_rule_attrs, &res);
    if (kerr == KRB5_KDB_NOENTRY) {
        kerr = 0;
        goto done;
    }
    if (kerr) {
        goto done;
    }

    lc = ipactx->lcontext;
    for (le = ldap_first_entry(lc, res); le != NULL;
         le = ldap_next_entry(lc, le)) {

        kerr = winhbac_get_str(lc, le, "cn", &a.name);
        if (!kerr && a.name == NULL) {
            kerr = winhbac_get_str(lc, le, "ipaUniqueID", &uid);
            a.name = uid;
            uid = NULL;
        }
        if (!kerr)
            kerr = winhbac_get_str(lc, le, "ipaEnabledFlag", &a.enabled);
        if (!kerr)
            kerr = winhbac_get_str(lc, le, "accessRuleType", &a.access_type);
        if (!kerr)
            kerr = winhbac_get_str(lc, le, "userCategory", &a.user_category);
        if (!kerr)
            kerr = winhbac_get_str(lc, le, "hostCategory", &a.host_category);
        if (!kerr)
            kerr = winhbac_get_str(lc, le, "serviceCategory",
                                   &a.service_category);
        if (!kerr)
            kerr = winhbac_get_list(lc, le, "memberUser", &a.member_user);
        if (!kerr)
            kerr = winhbac_get_list(lc, le, "memberHost", &a.member_host);
        if (!kerr)
            kerr = winhbac_get_list(lc, le, "memberService",
                                    &a.member_service);
        if (!kerr)
            kerr = ipadb_winhbac_cache_add_rule(cache, &a, NULL);

        winhbac_rule_attrs_free(&a);
        if (kerr) {
            goto done;
        }
    }

done:
    winhbac_rule_attrs_free(&a);
    ldap_msgfree(res);
    free(base);
    return kerr;
}

static krb5_error_code winhbac_load(struct ipadb_context *ipactx, time_t now,
                                    char *usn,
                                    struct ipadb_winhbac_cache **out)
{
    struct ipadb_winhbac_cache *cache;
    krb5_error_code kerr;

    *out = NULL;

    cache = ipadb_winhbac_cache_new();
    if (cache == NULL) {
        free(usn);
        return ENOMEM;
    }
    /* The fingerprint is taken before the rules are read, so a change made
     * while loading triggers another load at the next check. */
    cache->usn = usn;

    kerr = winhbac_load_services(ipactx, cache);
    if (kerr) {
        goto done;
    }
    kerr = winhbac_load_rules(ipactx, cache);
    if (kerr) {
        goto done;
    }

    cache->loaded = now;
    cache->validated = now;
    *out = cache;
    cache = NULL;

done:
    ipadb_winhbac_cache_free(cache);
    return kerr;
}

static krb5_error_code winhbac_get_cache(struct ipadb_context *ipactx,
                                         time_t now,
                                         struct ipadb_winhbac_cache **out)
{
    struct ipadb_winhbac_cache *cache = ipactx->winhbac;
    struct ipadb_winhbac_cache *fresh = NULL;
    enum ipadb_winhbac_refresh action;
    char *usn = NULL;
    krb5_error_code kerr;

    *out = NULL;

    action = ipadb_winhbac_refresh_needed(cache, now);
    if (action == IPADB_WINHBAC_REFRESH_NONE) {
        *out = cache;
        return 0;
    }

    kerr = winhbac_fetch_usn(ipactx, &usn);
    if (kerr) {
        goto fail;
    }

    if (action == IPADB_WINHBAC_REFRESH_PROBE &&
        ipadb_winhbac_usn_current(cache, usn)) {
        free(usn);
        cache->validated = now;
        *out = cache;
        return 0;
    }

    kerr = winhbac_load(ipactx, now, usn, &fresh);
    if (kerr) {
        goto fail;
    }

    krb5_klog_syslog(LOG_DEBUG, "IPA winhbac: loaded %zu HBAC rules that "
                     "apply to Windows services", fresh->nrules);
    ipadb_winhbac_cache_free(ipactx->winhbac);
    ipactx->winhbac = fresh;
    *out = fresh;
    return 0;

fail:
    if (ipadb_winhbac_cache_usable(cache, now)) {
        krb5_klog_syslog(LOG_WARNING, "IPA winhbac: cannot refresh the HBAC "
                         "rule cache (%d), using rules validated %ld s ago",
                         kerr, (long)(now - cache->validated));
        *out = cache;
        return 0;
    }
    return kerr ? kerr : KRB5_KDB_SERVER_INTERNAL_ERR;
}

/* memberOf of dn, canonicalized.  A vanished entry has no memberships. */
static krb5_error_code winhbac_fetch_memberof(struct ipadb_context *ipactx,
                                              const char *dn, char ***out)
{
    char *attrs[] = { "memberOf", NULL };
    LDAPMessage *res = NULL;
    LDAPMessage *first;
    char **raw = NULL;
    krb5_error_code kerr;
    int ret;

    *out = NULL;

    kerr = ipadb_simple_search(ipactx, (char *)dn, LDAP_SCOPE_BASE,
                               "(objectClass=*)", attrs, &res);
    if (kerr == KRB5_KDB_NOENTRY) {
        kerr = 0;
        goto done;
    }
    if (kerr) {
        goto done;
    }

    first = ldap_first_entry(ipactx->lcontext, res);
    if (first == NULL) {
        goto done;
    }
    ret = ipadb_ldap_attr_to_strlist(ipactx->lcontext, first, "memberOf",
                                     &raw);
    if (ret == ENOENT) {
        goto done;
    }
    if (ret) {
        kerr = ret;
        goto done;
    }
    kerr = ipadb_winhbac_canon_list(raw, out);

done:
    ipadb_winhbac_free_list(raw);
    ldap_msgfree(res);
    return kerr;
}

/* ------------------------------------------------------------------------
 * 3. The check
 * ------------------------------------------------------------------------ */

static char *winhbac_unparse(krb5_context kcontext, krb5_const_principal p)
{
    char *name = NULL;

    if (p == NULL || krb5_unparse_name(kcontext, p, &name) != 0) {
        return NULL;
    }
    return name;
}

static void winhbac_log(krb5_context kcontext,
                        enum ipadb_winhbac_result result,
                        enum ipadb_winhbac_mode mode,
                        const char *client, const char *server,
                        const char *host, enum ipadb_winhbac_svc svc,
                        const char *rule, const char *reason,
                        krb5_error_code kerr)
{
    const char *mode_s = (mode == IPADB_WINHBAC_AUDIT) ? "audit" : "enforce";
    const char *svc_s = ipadb_winhbac_service_name(svc);
    const char *errmsg = NULL;

    if (client == NULL) client = "-";
    if (server == NULL) server = "-";
    if (host == NULL) host = "-";
    if (svc_s == NULL) svc_s = "-";
    if (rule == NULL) rule = "-";

    switch (result) {
    case IPADB_WINHBAC_RESULT_ALLOW:
        krb5_klog_syslog(LOG_INFO, "IPA winhbac: allow client=%s server=%s "
                         "host=%s service=%s rule=%s mode=%s",
                         client, server, host, svc_s, rule, mode_s);
        break;
    case IPADB_WINHBAC_RESULT_BYPASS:
        krb5_klog_syslog(LOG_DEBUG, "IPA winhbac: bypass client=%s "
                         "server=%s host=%s service=%s mode=%s (not a user)",
                         client, server, host, svc_s, mode_s);
        break;
    case IPADB_WINHBAC_RESULT_DENY:
    case IPADB_WINHBAC_RESULT_UNKNOWN_CLIENT:
        krb5_klog_syslog(LOG_NOTICE, "IPA winhbac: %s client=%s server=%s "
                         "host=%s service=%s rule=- mode=%s%s",
                         mode == IPADB_WINHBAC_AUDIT ? "would-deny" : "deny",
                         client, server, host, svc_s, mode_s,
                         result == IPADB_WINHBAC_RESULT_UNKNOWN_CLIENT ?
                             " (unknown client)" : "");
        break;
    case IPADB_WINHBAC_RESULT_ERROR:
    default:
        if (kerr != 0) {
            errmsg = krb5_get_error_message(kcontext, kerr);
        }
        krb5_klog_syslog(LOG_ERR, "IPA winhbac: error client=%s server=%s "
                         "host=%s service=%s mode=%s (%s%s%s)",
                         client, server, host, svc_s, mode_s,
                         reason ? reason : "internal error",
                         errmsg ? ": " : "", errmsg ? errmsg : "");
        if (errmsg != NULL) {
            krb5_free_error_message(kcontext, errmsg);
        }
        break;
    }
}

static bool winhbac_is_anonymous(krb5_context kcontext,
                                 krb5_const_principal p)
{
    return krb5_principal_compare_any_realm(kcontext, p,
                                            krb5_anonymous_principal());
}

krb5_error_code ipadb_winhbac_check(krb5_context kcontext,
                                    enum ipadb_winhbac_hook hook,
                                    krb5_const_principal client,
                                    const krb5_db_entry *client_entry,
                                    krb5_const_principal requested,
                                    const krb5_db_entry *server,
                                    const char **status)
{
    struct ipadb_context *ipactx;
    const struct ipadb_global_config *cfg;
    const struct ipadb_e_data *sied;
    const struct ipadb_e_data *cied = NULL;
    const struct ipadb_winhbac_service *s = NULL;
    struct ipadb_winhbac_cache *cache = NULL;
    enum ipadb_winhbac_mode mode = IPADB_WINHBAC_ENFORCE;
    enum ipadb_winhbac_result result = IPADB_WINHBAC_RESULT_ERROR;
    enum ipadb_winhbac_client cls;
    enum ipadb_winhbac_svc svc;
    krb5_db_entry *fetched = NULL;
    const krb5_db_entry *centry;
    const char *matched = NULL;
    const char *reason = NULL;
    const char *dummy;
    char *client_name = NULL;
    char *server_name = NULL;
    char *host_name = NULL;
    char *user_dn = NULL;
    char *host_dn = NULL;
    char **user_mo = NULL;
    char **host_mo = NULL;
    bool foreign = false;
    bool delegation;
    krb5_error_code kerr = 0;
    krb5_error_code ret;

    if (status == NULL) {
        status = &dummy;
    }
    *status = NULL;

    if (!ipadb_is_windows_host_entry(server)) {
        return 0;
    }
    sied = (const struct ipadb_e_data *)server->e_data;
    delegation = (hook == IPADB_WINHBAC_HOOK_S4U2PROXY ||
                  hook == IPADB_WINHBAC_HOOK_RBCD);

    /* RBCD passes no requested name; the target entry's principal is its
     * canonical name (host/...), not the SPN that was asked for, so only
     * serviceCategory=all rules can match there. */
    svc = ipadb_winhbac_map_principal(kcontext, requested);

    client_name = winhbac_unparse(kcontext, client);
    server_name = winhbac_unparse(kcontext,
                                  requested ? requested : server->princ);
    host_name = winhbac_unparse(kcontext, server->princ);

    ipactx = ipadb_get_context(kcontext);
    if (ipactx == NULL) {
        kerr = KRB5_KDB_DBNOTINITED;
        reason = "KDB not initialized";
        goto decide;
    }

    cfg = ipadb_get_global_config(ipactx);
    if (cfg == NULL) {
        kerr = KRB5_KDB_SERVER_INTERNAL_ERR;
        reason = "global configuration unavailable";
        goto decide;
    }
    mode = cfg->winhbac_mode;

    /* Client classification (sec. 11.4) */
    if (client == NULL) {
        kerr = KRB5_KDB_SERVER_INTERNAL_ERR;
        reason = "no client principal";
        goto decide;
    }

    if (winhbac_is_anonymous(kcontext, client) ||
        !krb5_realm_compare(kcontext, client, ipactx->local_tgs)) {
        cls = IPADB_WINHBAC_CLIENT_FOREIGN;
        foreign = true;
    } else {
        centry = client_entry;
        ret = 0;
        if (centry == NULL || centry->e_data == NULL ||
            ((const struct ipadb_e_data *)centry->e_data)->magic
                != IPA_E_DATA_MAGIC) {
            ret = ipadb_get_principal(kcontext, client, 0, &fetched);
            centry = fetched;
        }
        cls = ipadb_winhbac_classify_entry(ret, centry);
        if (cls == IPADB_WINHBAC_CLIENT_ERROR) {
            kerr = ret;
            reason = "client lookup failed";
            goto decide;
        }
        if (cls == IPADB_WINHBAC_CLIENT_UNKNOWN) {
            result = IPADB_WINHBAC_RESULT_UNKNOWN_CLIENT;
            goto decide;
        }
        if (cls == IPADB_WINHBAC_CLIENT_NONUSER) {
            result = IPADB_WINHBAC_RESULT_BYPASS;
            goto decide;
        }
        cied = (const struct ipadb_e_data *)centry->e_data;
        kerr = ipadb_winhbac_dn_canon(cied->entry_dn, &user_dn);
        if (kerr) {
            reason = "client DN";
            goto decide;
        }
    }

    kerr = winhbac_get_cache(ipactx, time(NULL), &cache);
    if (kerr) {
        reason = "cannot load HBAC rules";
        goto decide;
    }

    if (svc != IPADB_WINHBAC_SVC_NONE) {
        s = &cache->services[svc];
    }

    if (!ipadb_winhbac_may_match(cache->rules, cache->nrules, foreign,
                                 s ? s->dn : NULL, s ? s->memberof : NULL)) {
        result = IPADB_WINHBAC_RESULT_DENY;
        goto decide;
    }

    kerr = ipadb_winhbac_dn_canon(sied->entry_dn, &host_dn);
    if (kerr) {
        reason = "host DN";
        goto decide;
    }

    /* Membership only adds matches, so a match on the direct DNs and the
     * categories is final and saves the per-request searches. */
    if (ipadb_winhbac_eval(cache->rules, cache->nrules, foreign,
                           user_dn, NULL, host_dn, NULL,
                           s ? s->dn : NULL, s ? s->memberof : NULL,
                           &matched)) {
        result = IPADB_WINHBAC_RESULT_ALLOW;
        goto decide;
    }

    if (!foreign) {
        kerr = winhbac_fetch_memberof(ipactx, cied->entry_dn, &user_mo);
        if (kerr) {
            reason = "cannot read client group membership";
            goto decide;
        }
    }
    kerr = winhbac_fetch_memberof(ipactx, sied->entry_dn, &host_mo);
    if (kerr) {
        reason = "cannot read host group membership";
        goto decide;
    }

    if (ipadb_winhbac_eval(cache->rules, cache->nrules, foreign,
                           user_dn, user_mo, host_dn, host_mo,
                           s ? s->dn : NULL, s ? s->memberof : NULL,
                           &matched)) {
        result = IPADB_WINHBAC_RESULT_ALLOW;
    } else {
        result = IPADB_WINHBAC_RESULT_DENY;
    }

decide:
    if (kerr) {
        result = IPADB_WINHBAC_RESULT_ERROR;
    }
    winhbac_log(kcontext, result, mode, client_name, server_name, host_name,
                svc, matched, reason, kerr);
    ret = ipadb_winhbac_decision(result, mode, delegation, status);

    ipadb_winhbac_free_list(user_mo);
    ipadb_winhbac_free_list(host_mo);
    free(user_dn);
    free(host_dn);
    krb5_free_unparsed_name(kcontext, client_name);
    krb5_free_unparsed_name(kcontext, server_name);
    krb5_free_unparsed_name(kcontext, host_name);
    ipadb_free_principal(kcontext, fetched);
    return ret;
}
