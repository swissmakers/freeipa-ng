/*
 * Copyright (C) 2026  FreeIPA Contributors see COPYING for license
 */

/*
 * freeipa-ng: tests for the Windows HBAC branch and the key hygiene of the
 * KDB driver (doc/ng/windows-design.md sec. 11, sec. 16.4 and the normative
 * HBAC vectors of Appendix A).
 *
 * The pure helpers are tested directly.  The KDC glue is tested with a fake
 * KDB context that has no LDAP connection: every decision that the code can
 * make without a per-request search (allow by direct DN or category, deny
 * when no rule can match, bypass, skips) must succeed, and every decision
 * that would need LDAP must fail closed.
 */

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <syslog.h>
#include <setjmp.h>
#include <cmocka.h>

#include "ipa_kdb.h"

#ifdef IPA_KDB_TEST_KDCPOLICY
#include <krb5/kdcpolicy_plugin.h>

krb5_error_code kdcpolicy_ipakdb_initvt(krb5_context context,
                                        int maj_ver, int min_ver,
                                        krb5_plugin_vtable vtable);
#endif

/* The last log line, for asserting the decision log format (sec. 11.7). */
static char last_log[2048];
static int last_log_level = -1;

int krb5_klog_syslog(int l, const char *format, ...)
{
    va_list ap;

    va_start(ap, format);
    vsnprintf(last_log, sizeof(last_log), format, ap);
    va_end(ap);
    last_log_level = l;

    fprintf(stderr, "%s\n", last_log);
    return 0;
}

static void reset_log(void)
{
    last_log[0] = '\0';
    last_log_level = -1;
}

#define REALM "EXAMPLE.COM"
#define BASE "dc=example,dc=com"

#define U_DN "uid=jdoe,cn=users,cn=accounts," BASE
#define U_DN_UPPER "UID=JDOE,CN=USERS,CN=ACCOUNTS,DC=EXAMPLE,DC=COM"
#define STAFF_DN "cn=staff,cn=groups,cn=accounts," BASE
#define ENG_DN "cn=eng,cn=groups,cn=accounts," BASE
#define OTHER_DN "cn=other,cn=groups,cn=accounts," BASE
#define H_DN "fqdn=ws1.example.com,cn=computers,cn=accounts," BASE
#define LINUX_DN "fqdn=linux1.example.com,cn=computers,cn=accounts," BASE
#define WKS_DN "cn=wks,cn=hostgroups,cn=accounts," BASE
#define SERVERS_DN "cn=servers,cn=hostgroups,cn=accounts," BASE
#define SVC_DN(x) "cn=windows-" x ",cn=hbacservices,cn=hbac," BASE
#define SSHD_DN "cn=sshd,cn=hbacservices,cn=hbac," BASE
#define SG_DN "cn=windows,cn=hbacservicegroups,cn=hbac," BASE

#define WS1_HOST "host/ws1.example.com@" REALM
#define WS1_CIFS "cifs/ws1.example.com@" REALM
#define JDOE "jdoe@" REALM
#define BOB_FOREIGN "bob@AD.EXAMPLE"
#define LINUX1_HOST "host/linux1.example.com@" REALM

/* jdoe is in eng, which is nested in staff; memberOf lists both. */
static const char *user_memberof[] = { STAFF_DN, ENG_DN, NULL };
static const char *host_memberof[] = { WKS_DN, NULL };

/* ------------------------------------------------------------------------
 * Fixtures
 * ------------------------------------------------------------------------ */

static struct ipadb_winhbac_cache *new_cache(void)
{
    static const char *sg[] = { SG_DN, NULL };
    static const char *svc_dns[IPADB_WINHBAC_SVC_COUNT] = {
        SVC_DN("logon"), SVC_DN("rdp"), SVC_DN("smb"), SVC_DN("http"),
        SVC_DN("winrm"),
    };
    struct ipadb_winhbac_cache *cache;
    int i;

    cache = ipadb_winhbac_cache_new();
    assert_non_null(cache);
    for (i = 0; i < IPADB_WINHBAC_SVC_COUNT; i++) {
        assert_int_equal(ipadb_winhbac_cache_set_service(cache, i, svc_dns[i],
                                                         (char **)sg), 0);
    }
    return cache;
}

struct rule_spec {
    const char *name;
    const char *enabled;
    const char *type;
    const char *ucat;
    const char *hcat;
    const char *scat;
    const char *users[4];
    const char *hosts[4];
    const char *svcs[4];
};

static bool add_rule(struct ipadb_winhbac_cache *cache,
                     const struct rule_spec *r)
{
    struct ipadb_winhbac_rule_attrs a = {
        .name = r->name,
        .enabled = r->enabled,
        .access_type = r->type,
        .user_category = r->ucat,
        .host_category = r->hcat,
        .service_category = r->scat,
        .member_user = r->users[0] ? (char **)r->users : NULL,
        .member_host = r->hosts[0] ? (char **)r->hosts : NULL,
        .member_service = r->svcs[0] ? (char **)r->svcs : NULL,
    };
    bool added = false;

    assert_int_equal(ipadb_winhbac_cache_add_rule(cache, &a, &added), 0);
    return added;
}

/* Evaluate like ipadb_winhbac_check() does: canonical DNs, service data from
 * the cache.  Also checks two invariants the check relies on: the prefilter
 * never rejects an allowed request, and a match without memberships is a
 * match with memberships. */
static bool eval_request(struct ipadb_winhbac_cache *cache, bool foreign,
                         const char *user_dn, const char **umo,
                         const char *host_dn, const char **hmo,
                         enum ipadb_winhbac_svc svc, const char **matched)
{
    char *cu = NULL, *ch = NULL;
    char **cumo = NULL, **chmo = NULL;
    const struct ipadb_winhbac_service *s = NULL;
    const char *m1 = NULL;
    bool direct, full;

    if (user_dn != NULL) {
        assert_int_equal(ipadb_winhbac_dn_canon(user_dn, &cu), 0);
    }
    assert_int_equal(ipadb_winhbac_dn_canon(host_dn, &ch), 0);
    assert_int_equal(ipadb_winhbac_canon_list((char **)umo, &cumo), 0);
    assert_int_equal(ipadb_winhbac_canon_list((char **)hmo, &chmo), 0);

    if (svc != IPADB_WINHBAC_SVC_NONE) {
        s = &cache->services[svc];
    }

    direct = ipadb_winhbac_eval(cache->rules, cache->nrules, foreign,
                                cu, NULL, ch, NULL,
                                s ? s->dn : NULL, s ? s->memberof : NULL, &m1);
    full = ipadb_winhbac_eval(cache->rules, cache->nrules, foreign,
                              cu, cumo, ch, chmo,
                              s ? s->dn : NULL, s ? s->memberof : NULL,
                              matched);
    if (direct) {
        assert_true(full);
    }
    if (full) {
        assert_true(ipadb_winhbac_may_match(cache->rules, cache->nrules,
                                            foreign, s ? s->dn : NULL,
                                            s ? s->memberof : NULL));
    }

    free(cu);
    free(ch);
    ipadb_winhbac_free_list(cumo);
    ipadb_winhbac_free_list(chmo);
    return full;
}

static krb5_db_entry *fake_entry(krb5_context k, const char *princ,
                                 const char *dn, bool user, bool windows)
{
    struct ipadb_e_data *ied;
    krb5_db_entry *e;

    e = calloc(1, sizeof(*e));
    assert_non_null(e);
    assert_int_equal(krb5_parse_name(k, princ, &e->princ), 0);

    ied = calloc(1, sizeof(*ied));
    assert_non_null(ied);
    ied->magic = IPA_E_DATA_MAGIC;
    ied->entry_dn = strdup(dn);
    assert_non_null(ied->entry_dn);
    ied->is_user_object = user;
    ied->ipa_user = user;
    ied->is_windows_host = windows;
    ied->user_auth = IPADB_USER_AUTH_NONE;
    e->e_data = (krb5_octet *)ied;
    return e;
}

static void free_fake_entry(krb5_context k, krb5_db_entry *e)
{
    struct ipadb_e_data *ied;
    krb5_tl_data *td, *next;

    if (e == NULL) {
        return;
    }
    ied = (struct ipadb_e_data *)e->e_data;
    if (ied != NULL) {
        free(ied->entry_dn);
        free(ied);
    }
    for (td = e->tl_data; td != NULL; td = next) {
        next = td->tl_data_next;
        free(td->tl_data_contents);
        free(td);
    }
    krb5_free_principal(k, e->princ);
    free(e);
}

struct glue {
    krb5_context k;
    struct ipadb_context *ipactx;
    krb5_db_entry *ws1;         /* Windows host */
    krb5_db_entry *linux1;      /* ordinary host */
    krb5_db_entry *jdoe;        /* user */
    krb5_principal cifs_ws1;
    krb5_principal host_ws1;
    krb5_principal jdoe_p;
    krb5_principal bob;
};

static int glue_setup(void **state)
{
    struct glue *g;

    g = calloc(1, sizeof(*g));
    assert_non_null(g);

    assert_int_equal(krb5_init_context(&g->k), 0);
    assert_int_equal(krb5_set_default_realm(g->k, REALM), 0);
    assert_int_equal(krb5_db_setup_lib_handle(g->k), 0);

    g->ipactx = calloc(1, sizeof(struct ipadb_context));
    assert_non_null(g->ipactx);
    g->ipactx->magic = IPA_CONTEXT_MAGIC;
    g->ipactx->kcontext = g->k;
    assert_int_equal(krb5_get_default_realm(g->k, &g->ipactx->realm), 0);
    g->ipactx->base = strdup(BASE);
    assert_non_null(g->ipactx->base);
    assert_int_equal(krb5_build_principal(g->k, &g->ipactx->local_tgs,
                                          strlen(REALM), REALM,
                                          KRB5_TGS_NAME, REALM, NULL), 0);
    /* never reload the global configuration from (absent) LDAP */
    g->ipactx->config.last_update = time(NULL) + 3600;
    g->ipactx->config.winhbac_mode = IPADB_WINHBAC_ENFORCE;

    g->ipactx->winhbac = new_cache();
    g->ipactx->winhbac->loaded = time(NULL);
    g->ipactx->winhbac->validated = time(NULL);
    g->ipactx->winhbac->usn = strdup("lastusn=1;");

    assert_int_equal(krb5_db_set_context(g->k, g->ipactx), 0);

    g->ws1 = fake_entry(g->k, WS1_HOST, H_DN, false, true);
    g->linux1 = fake_entry(g->k, LINUX1_HOST, LINUX_DN, false, false);
    g->jdoe = fake_entry(g->k, JDOE, U_DN, true, false);
    assert_int_equal(krb5_parse_name(g->k, WS1_CIFS, &g->cifs_ws1), 0);
    assert_int_equal(krb5_parse_name(g->k, WS1_HOST, &g->host_ws1), 0);
    assert_int_equal(krb5_parse_name(g->k, JDOE, &g->jdoe_p), 0);
    assert_int_equal(krb5_parse_name(g->k, BOB_FOREIGN, &g->bob), 0);

    reset_log();
    *state = g;
    return 0;
}

static int glue_teardown(void **state)
{
    struct glue *g = *state;

    free_fake_entry(g->k, g->ws1);
    free_fake_entry(g->k, g->linux1);
    free_fake_entry(g->k, g->jdoe);
    krb5_free_principal(g->k, g->cifs_ws1);
    krb5_free_principal(g->k, g->host_ws1);
    krb5_free_principal(g->k, g->jdoe_p);
    krb5_free_principal(g->k, g->bob);

    ipadb_winhbac_cache_free(g->ipactx->winhbac);
    krb5_free_principal(g->k, g->ipactx->local_tgs);
    krb5_free_default_realm(g->k, g->ipactx->realm);
    free(g->ipactx->base);
    free(g->ipactx);

    /* the db2 module must not see our context in its fini */
    krb5_db_set_context(g->k, NULL);
    krb5_db_fini(g->k);
    krb5_free_context(g->k);
    free(g);
    return 0;
}

/* ------------------------------------------------------------------------
 * Evaluator: Appendix A vectors
 * ------------------------------------------------------------------------ */

#define ALLOW_ALL { "allow_all", "TRUE", "allow", "all", "all", "all", \
                    { NULL }, { NULL }, { NULL } }

struct vector {
    const char *id;
    int nrules;
    struct rule_spec rules[2];
    bool foreign;
    enum ipadb_winhbac_svc svc;
    bool expected;
    const char *expected_rule;
};

static const struct vector vectors[] = {
    { "A1", 0, { { NULL } }, false, IPADB_WINHBAC_SVC_LOGON, false, NULL },
    { "A2", 1, { ALLOW_ALL }, false, IPADB_WINHBAC_SVC_LOGON, true,
      "allow_all" },
    { "A3", 1, { { "r3", "TRUE", "allow", NULL, NULL, NULL,
                   { U_DN }, { H_DN }, { SVC_DN("rdp") } } },
      false, IPADB_WINHBAC_SVC_RDP, true, "r3" },
    { "A4", 1, { { "r3", "TRUE", "allow", NULL, NULL, NULL,
                   { U_DN }, { H_DN }, { SVC_DN("rdp") } } },
      false, IPADB_WINHBAC_SVC_LOGON, false, NULL },
    { "A5", 1, { { "r5", "TRUE", "allow", NULL, NULL, NULL,
                   { STAFF_DN }, { WKS_DN }, { SG_DN } } },
      false, IPADB_WINHBAC_SVC_SMB, true, "r5" },
    { "A6", 1, { { "r5", "FALSE", "allow", NULL, NULL, NULL,
                   { STAFF_DN }, { WKS_DN }, { SG_DN } } },
      false, IPADB_WINHBAC_SVC_SMB, false, NULL },
    { "A7", 1, { { "r7", "TRUE", "allow", NULL, "all", "all",
                   { OTHER_DN }, { NULL }, { NULL } } },
      false, IPADB_WINHBAC_SVC_LOGON, false, NULL },
    { "A8", 1, { { "r8", "TRUE", "allow", "all", NULL, "all",
                   { NULL }, { SERVERS_DN }, { NULL } } },
      false, IPADB_WINHBAC_SVC_LOGON, false, NULL },
    { "A9", 1, { { "r9", "TRUE", "allow", NULL, "all", NULL,
                   { U_DN }, { NULL }, { SVC_DN("logon") } } },
      false, IPADB_WINHBAC_SVC_NONE, false, NULL },
    { "A10", 1, { { "r10", "TRUE", "allow", NULL, "all", "all",
                    { U_DN }, { NULL }, { NULL } } },
      false, IPADB_WINHBAC_SVC_NONE, true, "r10" },
    { "A11", 1, { ALLOW_ALL }, true, IPADB_WINHBAC_SVC_SMB, true,
      "allow_all" },
    { "A12", 1, { { "r12", "TRUE", "allow", NULL, "all", "all",
                    { U_DN }, { NULL }, { NULL } } },
      true, IPADB_WINHBAC_SVC_SMB, false, NULL },
    { "A14", 1, { { "r14", "TRUE", "allow", NULL, NULL, "all",
                    { U_DN_UPPER }, { H_DN }, { NULL } } },
      false, IPADB_WINHBAC_SVC_LOGON, true, "r14" },
    { "A15", 1, { { "r15", "TRUE", "deny", NULL, NULL, "all",
                    { U_DN }, { H_DN }, { NULL } } },
      false, IPADB_WINHBAC_SVC_LOGON, false, NULL },
    /* sourceHost is not an input of the evaluator: the rule of A16 is the
     * rule without it */
    { "A16", 1, { { "r16", "TRUE", "allow", NULL, NULL, NULL,
                    { U_DN }, { H_DN }, { SVC_DN("logon") } } },
      false, IPADB_WINHBAC_SVC_LOGON, true, "r16" },
    /* first matching rule wins; a non-matching one before it is skipped */
    { "first-match", 2, { { "r-rdp", "TRUE", "allow", NULL, NULL, NULL,
                            { U_DN }, { H_DN }, { SVC_DN("rdp") } },
                          { "r-grp", "TRUE", "allow", NULL, NULL, NULL,
                            { ENG_DN }, { WKS_DN }, { SVC_DN("smb") } } },
      false, IPADB_WINHBAC_SVC_SMB, true, "r-grp" },
};

static void test_eval_vectors(void **state)
{
    size_t v;
    int r;

    (void)state;

    for (v = 0; v < sizeof(vectors) / sizeof(vectors[0]); v++) {
        const struct vector *vec = &vectors[v];
        struct ipadb_winhbac_cache *cache = new_cache();
        const char *matched = (const char *)0x1;
        bool res;

        for (r = 0; r < vec->nrules; r++) {
            add_rule(cache, &vec->rules[r]);
        }

        res = eval_request(cache, vec->foreign,
                           vec->foreign ? NULL : U_DN,
                           vec->foreign ? NULL : user_memberof,
                           H_DN, host_memberof, vec->svc, &matched);
        if (res != vec->expected) {
            fail_msg("vector %s: expected %s", vec->id,
                     vec->expected ? "allow" : "deny");
        }
        if (vec->expected_rule != NULL) {
            assert_non_null(matched);
            assert_string_equal(matched, vec->expected_rule);
        } else {
            assert_null(matched);
        }
        ipadb_winhbac_cache_free(cache);
    }
}

/* A6, A15 and non-Windows rules are dropped when the cache is built. */
static void test_rule_filter(void **state)
{
    struct ipadb_winhbac_cache *cache = new_cache();
    struct rule_spec r;

    (void)state;

    r = (struct rule_spec){ "disabled", "FALSE", "allow", "all", "all", "all" };
    assert_false(add_rule(cache, &r));
    r = (struct rule_spec){ "noflag", NULL, "allow", "all", "all", "all" };
    assert_false(add_rule(cache, &r));
    r = (struct rule_spec){ "lower", "true", "allow", "all", "all", "all" };
    assert_true(add_rule(cache, &r));
    r = (struct rule_spec){ "deny", "TRUE", "deny", "all", "all", "all" };
    assert_false(add_rule(cache, &r));
    r = (struct rule_spec){ "notype", "TRUE", NULL, "all", "all", "all" };
    assert_false(add_rule(cache, &r));
    r = (struct rule_spec){ "sshd", "TRUE", "allow", "all", "all", NULL,
                            { NULL }, { NULL }, { SSHD_DN } };
    assert_false(add_rule(cache, &r));
    r = (struct rule_spec){ "sshd+grp", "TRUE", "allow", "all", "all", NULL,
                            { NULL }, { NULL }, { SSHD_DN, SG_DN } };
    assert_true(add_rule(cache, &r));
    r = (struct rule_spec){ "nosvc", "TRUE", "allow", "all", "all", NULL };
    assert_false(add_rule(cache, &r));
    r = (struct rule_spec){ "svc-case", "TRUE", "allow", "all", "all", NULL,
                            { NULL }, { NULL },
                            { "CN=Windows-SMB,CN=HBACServices,CN=HBAC,"
                              "DC=Example,DC=Com" } };
    assert_true(add_rule(cache, &r));
    r = (struct rule_spec){ NULL, "TRUE", "allow", "ALL", "All", "all" };
    assert_true(add_rule(cache, &r));

    assert_int_equal(cache->nrules, 4);
    assert_string_equal(cache->rules[0].name, "lower");
    assert_string_equal(cache->rules[1].name, "sshd+grp");
    assert_string_equal(cache->rules[2].name, "svc-case");
    assert_string_equal(cache->rules[3].name, "-");
    assert_true(cache->rules[3].user_all);
    assert_true(cache->rules[3].host_all);
    assert_true(cache->rules[3].service_all);

    ipadb_winhbac_cache_free(cache);
}

/* The prefilter decides "no rule can match" without memberships. */
static void test_may_match(void **state)
{
    struct ipadb_winhbac_cache *cache = new_cache();
    const struct ipadb_winhbac_service *smb;
    struct rule_spec r;

    (void)state;

    smb = &cache->services[IPADB_WINHBAC_SVC_SMB];
    assert_false(ipadb_winhbac_may_match(cache->rules, cache->nrules, false,
                                         smb->dn, smb->memberof));

    r = (struct rule_spec){ "rdp-only", "TRUE", "allow", "all", "all", NULL,
                            { NULL }, { NULL }, { SVC_DN("rdp") } };
    assert_true(add_rule(cache, &r));
    assert_false(ipadb_winhbac_may_match(cache->rules, cache->nrules, false,
                                         smb->dn, smb->memberof));

    r = (struct rule_spec){ "users", "TRUE", "allow", NULL, "all", NULL,
                            { STAFF_DN }, { NULL }, { SG_DN } };
    assert_true(add_rule(cache, &r));
    assert_true(ipadb_winhbac_may_match(cache->rules, cache->nrules, false,
                                        smb->dn, smb->memberof));
    /* a foreign client can only match userCategory=all */
    assert_false(ipadb_winhbac_may_match(cache->rules, cache->nrules, true,
                                         smb->dn, smb->memberof));
    /* unmapped service: only serviceCategory=all */
    assert_false(ipadb_winhbac_may_match(cache->rules, cache->nrules, false,
                                         NULL, NULL));

    ipadb_winhbac_cache_free(cache);
}

/* ------------------------------------------------------------------------
 * Service mapping (sec. 11.3)
 * ------------------------------------------------------------------------ */

static void test_service_mapping(void **state)
{
    static const struct {
        const char *princ;
        enum ipadb_winhbac_svc svc;
    } cases[] = {
        { "host/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_LOGON },
        { "HOST/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_LOGON },
        { "RestrictedKrbHost/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_LOGON },
        { "restrictedkrbhost/WS1@" REALM, IPADB_WINHBAC_SVC_LOGON },
        { "TERMSRV/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_RDP },
        { "termsrv/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_RDP },
        { "cifs/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_SMB },
        { "CIFS/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_SMB },
        { "HTTP/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_HTTP },
        { "http/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_HTTP },
        { "WSMAN/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_WINRM },
        { "MSSQLSvc/ws1.example.com:1433@" REALM, IPADB_WINHBAC_SVC_NONE },
        { "hostx/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_NONE },
        { "hos/ws1.example.com@" REALM, IPADB_WINHBAC_SVC_NONE },
        { "host@" REALM, IPADB_WINHBAC_SVC_NONE },
        { "cifs/a/b@" REALM, IPADB_WINHBAC_SVC_SMB },
    };
    krb5_context k;
    krb5_principal p;
    size_t i;

    (void)state;

    assert_int_equal(krb5_init_context(&k), 0);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        assert_int_equal(krb5_parse_name(k, cases[i].princ, &p), 0);
        if (ipadb_winhbac_map_principal(k, p) != cases[i].svc) {
            fail_msg("%s: wrong service", cases[i].princ);
        }
        krb5_free_principal(k, p);
    }
    assert_int_equal(ipadb_winhbac_map_principal(k, NULL),
                     IPADB_WINHBAC_SVC_NONE);
    krb5_free_context(k);

    assert_int_equal(ipadb_winhbac_map_service("host\0", 5),
                     IPADB_WINHBAC_SVC_NONE);
    assert_int_equal(ipadb_winhbac_map_service("cifs", 4),
                     IPADB_WINHBAC_SVC_SMB);
    assert_int_equal(ipadb_winhbac_map_service("cifs", 3),
                     IPADB_WINHBAC_SVC_NONE);
    assert_int_equal(ipadb_winhbac_map_service(NULL, 0),
                     IPADB_WINHBAC_SVC_NONE);

    assert_string_equal(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_LOGON),
                        "windows-logon");
    assert_string_equal(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_RDP),
                        "windows-rdp");
    assert_string_equal(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_SMB),
                        "windows-smb");
    assert_string_equal(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_HTTP),
                        "windows-http");
    assert_string_equal(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_WINRM),
                        "windows-winrm");
    assert_null(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_NONE));
    assert_null(ipadb_winhbac_service_name(IPADB_WINHBAC_SVC_COUNT));
    assert_int_equal(ipadb_winhbac_service_by_name("WINDOWS-SMB"),
                     IPADB_WINHBAC_SVC_SMB);
    assert_int_equal(ipadb_winhbac_service_by_name("sshd"),
                     IPADB_WINHBAC_SVC_NONE);
    assert_int_equal(ipadb_winhbac_service_by_name(NULL),
                     IPADB_WINHBAC_SVC_NONE);
}

/* ------------------------------------------------------------------------
 * Key filter (sec. 11.8)
 * ------------------------------------------------------------------------ */

static krb5_key_data *make_keys(const krb5_int16 *etypes, int n)
{
    krb5_key_data *keys;
    int i;

    keys = calloc(n, sizeof(*keys));
    assert_non_null(keys);
    for (i = 0; i < n; i++) {
        keys[i].key_data_ver = 2;
        keys[i].key_data_kvno = 3;
        keys[i].key_data_type[0] = etypes[i];
        keys[i].key_data_type[1] = KRB5_KDB_SALTTYPE_NORMAL;
        keys[i].key_data_length[0] = 32;
        keys[i].key_data_contents[0] = malloc(32);
        assert_non_null(keys[i].key_data_contents[0]);
        memset(keys[i].key_data_contents[0], etypes[i], 32);
        keys[i].key_data_length[1] = 4;
        keys[i].key_data_contents[1] = malloc(4);
        assert_non_null(keys[i].key_data_contents[1]);
        memset(keys[i].key_data_contents[1], 's', 4);
    }
    return keys;
}

static void test_key_filter(void **state)
{
    static const krb5_int16 mixed[] = {
        ENCTYPE_AES256_CTS_HMAC_SHA1_96, ENCTYPE_ARCFOUR_HMAC,
        ENCTYPE_AES128_CTS_HMAC_SHA1_96, ENCTYPE_AES256_CTS_HMAC_SHA384_192,
        ENCTYPE_ARCFOUR_HMAC, ENCTYPE_AES128_CTS_HMAC_SHA256_128,
    };
    static const krb5_int16 aes_only[] = {
        ENCTYPE_AES256_CTS_HMAC_SHA1_96, ENCTYPE_AES128_CTS_HMAC_SHA1_96,
    };
    static const krb5_int16 none_left[] = {
        ENCTYPE_ARCFOUR_HMAC, ENCTYPE_DES3_CBC_SHA1,
    };
    krb5_enctype dropped[8];
    krb5_key_data *keys;
    int n_dropped = -1;
    int kept;
    int i;

    (void)state;

    /* mixed: aes-sha1 kept in order, others wiped and reported once */
    keys = make_keys(mixed, 6);
    kept = ipadb_windows_filter_keys(keys, 6, dropped, 8, &n_dropped);
    assert_int_equal(kept, 2);
    assert_int_equal(keys[0].key_data_type[0], ENCTYPE_AES256_CTS_HMAC_SHA1_96);
    assert_int_equal(keys[1].key_data_type[0], ENCTYPE_AES128_CTS_HMAC_SHA1_96);
    assert_int_equal(((unsigned char *)keys[1].key_data_contents[0])[0],
                     ENCTYPE_AES128_CTS_HMAC_SHA1_96);
    assert_int_equal(n_dropped, 3);
    assert_int_equal(dropped[0], ENCTYPE_ARCFOUR_HMAC);
    assert_int_equal(dropped[1], ENCTYPE_AES256_CTS_HMAC_SHA384_192);
    assert_int_equal(dropped[2], ENCTYPE_AES128_CTS_HMAC_SHA256_128);
    for (i = kept; i < 6; i++) {
        assert_null(keys[i].key_data_contents[0]);
        assert_null(keys[i].key_data_contents[1]);
        assert_int_equal(keys[i].key_data_type[0], 0);
    }
    ipa_krb5_free_key_data(keys, kept);

    /* aes-sha1 only: unchanged */
    keys = make_keys(aes_only, 2);
    kept = ipadb_windows_filter_keys(keys, 2, dropped, 8, &n_dropped);
    assert_int_equal(kept, 2);
    assert_int_equal(n_dropped, 0);
    assert_int_equal(keys[0].key_data_type[0], ENCTYPE_AES256_CTS_HMAC_SHA1_96);
    assert_int_equal(keys[1].key_data_type[0], ENCTYPE_AES128_CTS_HMAC_SHA1_96);
    assert_non_null(keys[0].key_data_contents[0]);
    ipa_krb5_free_key_data(keys, kept);

    /* none left */
    keys = make_keys(none_left, 2);
    kept = ipadb_windows_filter_keys(keys, 2, NULL, 0, NULL);
    assert_int_equal(kept, 0);
    assert_null(keys[0].key_data_contents[0]);
    assert_null(keys[1].key_data_contents[0]);
    ipa_krb5_free_key_data(keys, kept);

    /* bounded report */
    keys = make_keys(mixed, 6);
    kept = ipadb_windows_filter_keys(keys, 6, dropped, 1, &n_dropped);
    assert_int_equal(kept, 2);
    assert_int_equal(n_dropped, 1);
    ipa_krb5_free_key_data(keys, kept);

    assert_int_equal(ipadb_windows_filter_keys(NULL, 0, dropped, 8,
                                               &n_dropped), 0);
}

/* ------------------------------------------------------------------------
 * Mode decision (sec. 11.7)
 * ------------------------------------------------------------------------ */

static void test_mode_decision(void **state)
{
    static const struct {
        enum ipadb_winhbac_result result;
        enum ipadb_winhbac_mode mode;
        bool delegation;
        krb5_error_code code;
        const char *status;
    } cases[] = {
        { IPADB_WINHBAC_RESULT_ALLOW, IPADB_WINHBAC_ENFORCE, false, 0, NULL },
        { IPADB_WINHBAC_RESULT_ALLOW, IPADB_WINHBAC_AUDIT, false, 0, NULL },
        { IPADB_WINHBAC_RESULT_BYPASS, IPADB_WINHBAC_ENFORCE, false, 0, NULL },
        { IPADB_WINHBAC_RESULT_BYPASS, IPADB_WINHBAC_AUDIT, true, 0, NULL },
        { IPADB_WINHBAC_RESULT_DENY, IPADB_WINHBAC_ENFORCE, false,
          KRB5KDC_ERR_POLICY, IPADB_WINHBAC_STATUS_DENIED },
        { IPADB_WINHBAC_RESULT_DENY, IPADB_WINHBAC_AUDIT, false, 0, NULL },
        { IPADB_WINHBAC_RESULT_DENY, IPADB_WINHBAC_ENFORCE, true,
          KRB5KDC_ERR_BADOPTION, IPADB_WINHBAC_STATUS_DENIED },
        { IPADB_WINHBAC_RESULT_DENY, IPADB_WINHBAC_AUDIT, true, 0, NULL },
        { IPADB_WINHBAC_RESULT_UNKNOWN_CLIENT, IPADB_WINHBAC_ENFORCE, false,
          KRB5KDC_ERR_POLICY, IPADB_WINHBAC_STATUS_UNKNOWN_CLIENT },
        { IPADB_WINHBAC_RESULT_UNKNOWN_CLIENT, IPADB_WINHBAC_AUDIT, false,
          0, NULL },
        { IPADB_WINHBAC_RESULT_ERROR, IPADB_WINHBAC_ENFORCE, false,
          KRB5KDC_ERR_POLICY, IPADB_WINHBAC_STATUS_ERROR },
        { IPADB_WINHBAC_RESULT_ERROR, IPADB_WINHBAC_AUDIT, false, 0, NULL },
        { IPADB_WINHBAC_RESULT_ERROR, IPADB_WINHBAC_ENFORCE, true,
          KRB5KDC_ERR_BADOPTION, IPADB_WINHBAC_STATUS_ERROR },
    };
    const char *status;
    size_t i;

    (void)state;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        status = "garbage";
        assert_int_equal(ipadb_winhbac_decision(cases[i].result,
                                                cases[i].mode,
                                                cases[i].delegation,
                                                &status),
                         cases[i].code);
        if (cases[i].status == NULL) {
            assert_null(status);
        } else {
            assert_string_equal(status, cases[i].status);
        }
    }
    /* status is optional */
    assert_int_equal(ipadb_winhbac_decision(IPADB_WINHBAC_RESULT_DENY,
                                            IPADB_WINHBAC_ENFORCE, false,
                                            NULL),
                     KRB5KDC_ERR_POLICY);
}

/* ------------------------------------------------------------------------
 * S4U detection (sec. 11.1)
 * ------------------------------------------------------------------------ */

static void test_s4u2self_detection(void **state)
{
    krb5_pa_data tgs = { .pa_type = KRB5_PADATA_AP_REQ };
    krb5_pa_data for_user = { .pa_type = KRB5_PADATA_FOR_USER };
    krb5_pa_data x509 = { .pa_type = KRB5_PADATA_S4U_X509_USER };
    krb5_pa_data *none[] = { NULL };
    krb5_pa_data *only_tgs[] = { &tgs, NULL };
    krb5_pa_data *with_for_user[] = { &tgs, &for_user, NULL };
    krb5_pa_data *with_x509[] = { &x509, &tgs, NULL };
    krb5_kdc_req req = { 0 };
    krb5_context k;
    krb5_principal host_ws1, cifs_ws1, jdoe;
    krb5_db_entry *ws1;

    (void)state;

    assert_false(ipadb_winhbac_is_s4u2self(NULL));
    assert_false(ipadb_winhbac_is_s4u2self(none));
    assert_false(ipadb_winhbac_is_s4u2self(only_tgs));
    assert_true(ipadb_winhbac_is_s4u2self(with_for_user));
    assert_true(ipadb_winhbac_is_s4u2self(with_x509));

    assert_int_equal(krb5_init_context(&k), 0);
    assert_int_equal(krb5_parse_name(k, WS1_HOST, &host_ws1), 0);
    assert_int_equal(krb5_parse_name(k, WS1_CIFS, &cifs_ws1), 0);
    assert_int_equal(krb5_parse_name(k, JDOE, &jdoe), 0);
    ws1 = fake_entry(k, WS1_HOST, H_DN, false, true);

    /* the host asks for a ticket to itself */
    req.server = host_ws1;
    req.padata = with_for_user;
    assert_true(ipadb_winhbac_skip_s4u2self(k, &req, host_ws1, ws1));
    /* ... under one of its aliases */
    req.server = cifs_ws1;
    assert_true(ipadb_winhbac_skip_s4u2self(k, &req, host_ws1, ws1));
    /* S4U padata on a user's request for the host is not a skip */
    assert_false(ipadb_winhbac_skip_s4u2self(k, &req, jdoe, ws1));
    /* no S4U padata */
    req.padata = only_tgs;
    assert_false(ipadb_winhbac_skip_s4u2self(k, &req, host_ws1, ws1));
    assert_false(ipadb_winhbac_skip_s4u2self(k, NULL, host_ws1, ws1));
    req.padata = with_x509;
    assert_false(ipadb_winhbac_skip_s4u2self(k, &req, NULL, ws1));

    free_fake_entry(k, ws1);
    krb5_free_principal(k, host_ws1);
    krb5_free_principal(k, cifs_ws1);
    krb5_free_principal(k, jdoe);
    krb5_free_context(k);
}

/* ------------------------------------------------------------------------
 * DN canonicalization (sec. 11.4)
 * ------------------------------------------------------------------------ */

static void assert_dn_equal(const char *a, const char *b, bool equal)
{
    char *ca = NULL, *cb = NULL;

    assert_int_equal(ipadb_winhbac_dn_canon(a, &ca), 0);
    assert_int_equal(ipadb_winhbac_dn_canon(b, &cb), 0);
    if ((strcmp(ca, cb) == 0) != equal) {
        fail_msg("'%s' (%s) vs '%s' (%s): expected %s", a, ca, b, cb,
                 equal ? "equal" : "different");
    }
    free(ca);
    free(cb);
}

static void test_dn_canon(void **state)
{
    char *out = (char *)0x1;
    char **list = (char **)0x1;

    (void)state;

    assert_dn_equal(U_DN, U_DN_UPPER, true);
    assert_dn_equal("uid=jdoe,cn=users,dc=example,dc=com",
                    "uid=jdoe, cn=users, dc=example, dc=com", true);
    assert_dn_equal("cn=a\\,b,dc=example,dc=com",
                    "cn=a\\2Cb,dc=example,dc=com", true);
    assert_dn_equal("cn=a\\2cb,dc=example,dc=com",
                    "CN=A\\,B,DC=EXAMPLE,DC=COM", true);
    assert_dn_equal("cn=\xc3\x84rger,dc=example,dc=com",
                    "CN=\xc3\xa4rger,DC=EXAMPLE,DC=COM", true);
    assert_dn_equal(U_DN, "uid=jdoe2,cn=users,cn=accounts," BASE, false);
    assert_dn_equal("cn=a+sn=b,dc=example,dc=com",
                    "cn=a,sn=b,dc=example,dc=com", false);

    /* not a DN: case-folded verbatim */
    assert_int_equal(ipadb_winhbac_dn_canon("Not A DN", &out), 0);
    assert_string_equal(out, "not a dn");
    free(out);

    assert_int_equal(ipadb_winhbac_dn_canon(NULL, &out), EINVAL);
    assert_null(out);

    assert_int_equal(ipadb_winhbac_canon_list(NULL, &list), 0);
    assert_null(list);
}

/* ------------------------------------------------------------------------
 * Config boolean (sec. 11.6)
 * ------------------------------------------------------------------------ */

static void test_config_bool(void **state)
{
    (void)state;

    assert_int_equal(ipadb_winhbac_parse_mode(NULL), IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode("TRUE"), IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode("true"), IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode("FALSE"), IPADB_WINHBAC_AUDIT);
    assert_int_equal(ipadb_winhbac_parse_mode("False"), IPADB_WINHBAC_AUDIT);
    assert_int_equal(ipadb_winhbac_parse_mode(""), IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode("0"), IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode("no"), IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode("FALSEX"),
                     IPADB_WINHBAC_ENFORCE);
    assert_int_equal(ipadb_winhbac_parse_mode(" FALSE"),
                     IPADB_WINHBAC_ENFORCE);
}

/* ------------------------------------------------------------------------
 * Cache refresh policy (sec. 11.5): TTL, lastUSN probe, stale fallback
 * ------------------------------------------------------------------------ */

static void test_cache_refresh_policy(void **state)
{
    struct ipadb_winhbac_cache *c;
    time_t now = 1000000;

    (void)state;

    assert_int_equal(ipadb_winhbac_refresh_needed(NULL, now),
                     IPADB_WINHBAC_REFRESH_LOAD);

    c = ipadb_winhbac_cache_new();
    assert_non_null(c);
    c->usn = strdup("lastusn=42;");

    c->loaded = c->validated = now - 10;
    assert_int_equal(ipadb_winhbac_refresh_needed(c, now),
                     IPADB_WINHBAC_REFRESH_NONE);

    c->loaded = c->validated = now - IPADB_WINHBAC_CACHE_TIME;
    assert_int_equal(ipadb_winhbac_refresh_needed(c, now),
                     IPADB_WINHBAC_REFRESH_PROBE);

    /* a successful probe extends validity, not the load time */
    c->loaded = now - 300;
    c->validated = now - 5;
    assert_int_equal(ipadb_winhbac_refresh_needed(c, now),
                     IPADB_WINHBAC_REFRESH_NONE);

    /* forced full reload */
    c->loaded = now - IPADB_WINHBAC_FULL_RELOAD;
    c->validated = now - IPADB_WINHBAC_CACHE_TIME;
    assert_int_equal(ipadb_winhbac_refresh_needed(c, now),
                     IPADB_WINHBAC_REFRESH_LOAD);

    /* clock went backwards */
    c->loaded = c->validated = now + 30;
    assert_int_equal(ipadb_winhbac_refresh_needed(c, now),
                     IPADB_WINHBAC_REFRESH_LOAD);

    assert_true(ipadb_winhbac_usn_current(c, "lastusn=42;"));
    assert_false(ipadb_winhbac_usn_current(c, "lastusn=43;"));
    assert_false(ipadb_winhbac_usn_current(c, NULL));
    assert_false(ipadb_winhbac_usn_current(NULL, "lastusn=42;"));

    /* without a USN every stale check is a full load */
    free(c->usn);
    c->usn = NULL;
    c->loaded = c->validated = now - IPADB_WINHBAC_CACHE_TIME;
    assert_int_equal(ipadb_winhbac_refresh_needed(c, now),
                     IPADB_WINHBAC_REFRESH_LOAD);
    assert_false(ipadb_winhbac_usn_current(c, NULL));

    c->validated = now - IPADB_WINHBAC_MAX_STALE;
    assert_true(ipadb_winhbac_cache_usable(c, now));
    c->validated = now - IPADB_WINHBAC_MAX_STALE - 1;
    assert_false(ipadb_winhbac_cache_usable(c, now));
    assert_false(ipadb_winhbac_cache_usable(NULL, now));

    ipadb_winhbac_cache_free(c);
}

/* ------------------------------------------------------------------------
 * Classification and Windows host detection (sec. 11.2, sec. 11.4)
 * ------------------------------------------------------------------------ */

static void test_classify(void **state)
{
    krb5_context k;
    krb5_db_entry *user, *host, *bare;
    struct ipadb_e_data *ied;

    (void)state;

    assert_int_equal(krb5_init_context(&k), 0);
    user = fake_entry(k, JDOE, U_DN, true, false);
    host = fake_entry(k, LINUX1_HOST, LINUX_DN, false, false);
    bare = calloc(1, sizeof(*bare));
    assert_non_null(bare);

    assert_int_equal(ipadb_winhbac_classify_entry(KRB5_KDB_NOENTRY, NULL),
                     IPADB_WINHBAC_CLIENT_UNKNOWN);
    assert_int_equal(ipadb_winhbac_classify_entry(KRB5_KDB_SERVER_INTERNAL_ERR,
                                                  NULL),
                     IPADB_WINHBAC_CLIENT_ERROR);
    assert_int_equal(ipadb_winhbac_classify_entry(0, NULL),
                     IPADB_WINHBAC_CLIENT_UNKNOWN);
    assert_int_equal(ipadb_winhbac_classify_entry(0, bare),
                     IPADB_WINHBAC_CLIENT_UNKNOWN);
    assert_int_equal(ipadb_winhbac_classify_entry(0, user),
                     IPADB_WINHBAC_CLIENT_USER);
    assert_int_equal(ipadb_winhbac_classify_entry(0, host),
                     IPADB_WINHBAC_CLIENT_NONUSER);

    assert_false(ipadb_is_windows_host_entry(NULL));
    assert_false(ipadb_is_windows_host_entry(bare));
    assert_false(ipadb_is_windows_host_entry(host));
    ied = (struct ipadb_e_data *)host->e_data;
    ied->is_windows_host = true;
    assert_true(ipadb_is_windows_host_entry(host));
    ied->magic = 0;
    assert_false(ipadb_is_windows_host_entry(host));
    ied->magic = IPA_E_DATA_MAGIC;

    free_fake_entry(k, user);
    free_fake_entry(k, host);
    free(bare);
    krb5_free_context(k);
}

/* ------------------------------------------------------------------------
 * The check (KDC glue) with a fake KDB context and no LDAP
 * ------------------------------------------------------------------------ */

/* Non-Windows targets never reach LDAP or even the KDB context. */
static void test_check_non_windows_passthrough(void **state)
{
    krb5_context k;
    krb5_db_entry *linux1;
    krb5_principal client, server;
    const char *status = "garbage";

    (void)state;

    assert_int_equal(krb5_init_context(&k), 0);
    linux1 = fake_entry(k, LINUX1_HOST, LINUX_DN, false, false);
    assert_int_equal(krb5_parse_name(k, JDOE, &client), 0);
    assert_int_equal(krb5_parse_name(k, "cifs/linux1.example.com@" REALM,
                                     &server), 0);
    reset_log();

    assert_int_equal(ipadb_winhbac_check(k, IPADB_WINHBAC_HOOK_TGS, client,
                                         NULL, server, linux1, &status), 0);
    assert_null(status);
    assert_int_equal(ipadb_winhbac_check(k, IPADB_WINHBAC_HOOK_AS, client,
                                         NULL, server, NULL, &status), 0);
    assert_int_equal(ipadb_winhbac_check(k, IPADB_WINHBAC_HOOK_RBCD, client,
                                         NULL, NULL, linux1, NULL), 0);
    assert_string_equal(last_log, "");

    free_fake_entry(k, linux1);
    krb5_free_principal(k, client);
    krb5_free_principal(k, server);
    krb5_free_context(k);
}

/* A Windows target with no usable KDB context fails closed. */
static void test_check_no_context_fails_closed(void **state)
{
    krb5_context k;
    krb5_db_entry *ws1;
    krb5_principal client, server;
    const char *status = NULL;

    (void)state;

    /* a KDB library handle (as in the KDC) but no ipadb context */
    assert_int_equal(krb5_init_context(&k), 0);
    assert_int_equal(krb5_set_default_realm(k, REALM), 0);
    assert_int_equal(krb5_db_setup_lib_handle(k), 0);
    ws1 = fake_entry(k, WS1_HOST, H_DN, false, true);
    assert_int_equal(krb5_parse_name(k, JDOE, &client), 0);
    assert_int_equal(krb5_parse_name(k, WS1_CIFS, &server), 0);
    reset_log();

    assert_null(ipadb_get_context(k));
    assert_int_equal(ipadb_winhbac_check(k, IPADB_WINHBAC_HOOK_TGS, client,
                                         NULL, server, ws1, &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_ERROR);
    assert_int_equal(last_log_level, LOG_ERR);
    assert_non_null(strstr(last_log, "IPA winhbac: error client=" JDOE));
    assert_int_equal(ipadb_winhbac_check(k, IPADB_WINHBAC_HOOK_S4U2PROXY,
                                         client, NULL, server, ws1, NULL),
                     KRB5KDC_ERR_BADOPTION);

    free_fake_entry(k, ws1);
    krb5_free_principal(k, client);
    krb5_free_principal(k, server);
    krb5_db_fini(k);
    krb5_free_context(k);
}

static void glue_add_rule(struct glue *g, const struct rule_spec *r)
{
    assert_true(add_rule(g->ipactx->winhbac, r));
}

/* allow by direct DN membership, no LDAP needed (A3 shape) */
static void test_check_allow(void **state)
{
    struct glue *g = *state;
    const char *status = "garbage";
    struct rule_spec r = { "r-smb", "TRUE", "allow", NULL, NULL, NULL,
                           { U_DN }, { H_DN }, { SVC_DN("smb") } };

    glue_add_rule(g, &r);

    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->jdoe_p, g->jdoe, g->cifs_ws1,
                                         g->ws1, &status), 0);
    assert_null(status);
    assert_int_equal(last_log_level, LOG_INFO);
    assert_string_equal(last_log,
                        "IPA winhbac: allow client=" JDOE
                        " server=" WS1_CIFS " host=" WS1_HOST
                        " service=windows-smb rule=r-smb mode=enforce");

    /* the same rule does not cover logon (A4); the prefilter decides */
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->jdoe_p, g->jdoe, g->host_ws1,
                                         g->ws1, &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_DENIED);
}

/* no rules: deny in enforce mode, would-deny in audit mode (A1) */
static void test_check_no_rules(void **state)
{
    struct glue *g = *state;
    const char *status = NULL;

    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->jdoe_p, g->jdoe, g->cifs_ws1,
                                         g->ws1, &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_DENIED);
    assert_int_equal(last_log_level, LOG_NOTICE);
    assert_string_equal(last_log,
                        "IPA winhbac: deny client=" JDOE
                        " server=" WS1_CIFS " host=" WS1_HOST
                        " service=windows-smb rule=- mode=enforce");

    g->ipactx->config.winhbac_mode = IPADB_WINHBAC_AUDIT;
    status = "garbage";
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->jdoe_p, g->jdoe, g->cifs_ws1,
                                         g->ws1, &status), 0);
    assert_null(status);
    assert_string_equal(last_log,
                        "IPA winhbac: would-deny client=" JDOE
                        " server=" WS1_CIFS " host=" WS1_HOST
                        " service=windows-smb rule=- mode=audit");
}

/* host and service principals bypass (A13) */
static void test_check_nonuser_bypass(void **state)
{
    struct glue *g = *state;
    const char *status = "garbage";

    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->linux1->princ, g->linux1,
                                         g->cifs_ws1, g->ws1, &status), 0);
    assert_null(status);
    assert_int_equal(last_log_level, LOG_DEBUG);
    assert_non_null(strstr(last_log, "IPA winhbac: bypass client="
                                     LINUX1_HOST));
}

/* a decision that needs memberOf without LDAP fails closed */
static void test_check_lookup_error(void **state)
{
    struct glue *g = *state;
    const char *status = NULL;
    struct rule_spec r = { "r5", "TRUE", "allow", NULL, NULL, NULL,
                           { STAFF_DN }, { WKS_DN }, { SG_DN } };

    glue_add_rule(g, &r);

    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->jdoe_p, g->jdoe, g->cifs_ws1,
                                         g->ws1, &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_ERROR);
    assert_int_equal(last_log_level, LOG_ERR);
    assert_non_null(strstr(last_log, "IPA winhbac: error client=" JDOE));
    assert_non_null(strstr(last_log, "mode=enforce (cannot read client "
                                     "group membership"));

    g->ipactx->config.winhbac_mode = IPADB_WINHBAC_AUDIT;
    status = "garbage";
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->jdoe_p, g->jdoe, g->cifs_ws1,
                                         g->ws1, &status), 0);
    assert_null(status);

    /* a local client that must be looked up (TGS) cannot be: fail closed */
    g->ipactx->config.winhbac_mode = IPADB_WINHBAC_ENFORCE;
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         g->jdoe_p, NULL, g->cifs_ws1,
                                         g->ws1, &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_ERROR);
}

/* foreign clients: only userCategory=all (A11, A12); anonymous likewise */
static void test_check_foreign(void **state)
{
    struct glue *g = *state;
    const char *status = NULL;
    krb5_principal anon = NULL;
    struct rule_spec all = ALLOW_ALL;
    struct rule_spec users = { "r12", "TRUE", "allow", NULL, "all", "all",
                               { U_DN }, { NULL }, { NULL } };

    glue_add_rule(g, &users);
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         g->bob, NULL, g->cifs_ws1, g->ws1,
                                         &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_DENIED);

    assert_int_equal(krb5_copy_principal(g->k, krb5_anonymous_principal(),
                                         &anon), 0);
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         anon, NULL, g->cifs_ws1, g->ws1,
                                         &status),
                     KRB5KDC_ERR_POLICY);
    /* the anonymous principal in the local realm is not a bypass */
    assert_int_equal(krb5_set_principal_realm(g->k, anon, REALM), 0);
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         anon, NULL, g->cifs_ws1, g->ws1,
                                         &status),
                     KRB5KDC_ERR_POLICY);

    glue_add_rule(g, &all);
    status = "garbage";
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         g->bob, NULL, g->cifs_ws1, g->ws1,
                                         &status), 0);
    assert_null(status);
    assert_non_null(strstr(last_log, "rule=allow_all"));
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         anon, NULL, g->cifs_ws1, g->ws1,
                                         &status), 0);

    krb5_free_principal(g->k, anon);
}

/* stale cache: kept for IPADB_WINHBAC_MAX_STALE when LDAP is unavailable,
 * then the check fails closed */
static void test_check_cache_refresh(void **state)
{
    struct glue *g = *state;
    struct ipadb_winhbac_cache *cache = g->ipactx->winhbac;
    const char *status = NULL;
    struct rule_spec all = ALLOW_ALL;
    time_t now = time(NULL);

    glue_add_rule(g, &all);

    cache->loaded = cache->validated = now - 2 * IPADB_WINHBAC_CACHE_TIME;
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         g->bob, NULL, g->cifs_ws1, g->ws1,
                                         &status), 0);
    assert_null(status);
    /* the stale cache was kept, and not marked as validated */
    assert_ptr_equal(g->ipactx->winhbac, cache);
    assert_true(cache->validated <= now - 2 * IPADB_WINHBAC_CACHE_TIME);

    cache->loaded = cache->validated = now - IPADB_WINHBAC_MAX_STALE - 100;
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         g->bob, NULL, g->cifs_ws1, g->ws1,
                                         &status),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_ERROR);
    assert_non_null(strstr(last_log, "cannot load HBAC rules"));
    assert_ptr_equal(g->ipactx->winhbac, cache);

    /* no cache at all and no LDAP */
    ipadb_winhbac_cache_free(g->ipactx->winhbac);
    g->ipactx->winhbac = NULL;
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_TGS,
                                         g->bob, NULL, g->cifs_ws1, g->ws1,
                                         &status),
                     KRB5KDC_ERR_POLICY);
    assert_null(g->ipactx->winhbac);

    /* a non-user client never loads the cache (zero overhead) */
    assert_int_equal(ipadb_winhbac_check(g->k, IPADB_WINHBAC_HOOK_AS,
                                         g->linux1->princ, g->linux1,
                                         g->cifs_ws1, g->ws1, &status), 0);
    assert_null(g->ipactx->winhbac);
}

/* RBCD: the hook runs after the ACL allows; the requested SPN is unknown
 * there, so only serviceCategory=all rules match */
static void test_check_rbcd(void **state)
{
    struct glue *g = *state;
    krb5_principal web = NULL;
    char **acl_list;
    struct rule_spec smb = { "users-smb", "TRUE", "allow", "all", "all", NULL,
                             { NULL }, { NULL }, { SVC_DN("smb") } };
    struct rule_spec all = ALLOW_ALL;

    assert_int_equal(krb5_parse_name(g->k, "HTTP/web.example.com@" REALM,
                                     &web), 0);

    /* no RBCD ACL on the target: not handled here, no HBAC either */
    assert_int_equal(ipadb_allowed_to_delegate_from(g->k, g->bob, web, NULL,
                                                    g->ws1),
                     KRB5_PLUGIN_OP_NOTSUPP);

    acl_list = calloc(2, sizeof(char *));
    assert_non_null(acl_list);
    acl_list[0] = strdup("HTTP/web.example.com@" REALM);
    assert_non_null(acl_list[0]);
    assert_int_equal(ipadb_set_tl_data(g->ws1,
                                       KRB5_TL_CONSTRAINED_DELEGATION_ACL,
                                       sizeof(acl_list),
                                       (const krb5_octet *)&acl_list), 0);
    assert_int_equal(ipadb_set_tl_data(g->linux1,
                                       KRB5_TL_CONSTRAINED_DELEGATION_ACL,
                                       sizeof(acl_list),
                                       (const krb5_octet *)&acl_list), 0);

    /* ACL allows, non-Windows target: unchanged behaviour */
    assert_int_equal(ipadb_allowed_to_delegate_from(g->k, g->bob, web, NULL,
                                                    g->linux1), 0);

    /* ACL allows, Windows target, no rules */
    assert_int_equal(ipadb_allowed_to_delegate_from(g->k, g->bob, web, NULL,
                                                    g->ws1),
                     KRB5KDC_ERR_BADOPTION);
    assert_non_null(strstr(last_log, "IPA winhbac: deny client="
                                     BOB_FOREIGN));
    assert_non_null(strstr(last_log, "service=-"));

    /* a per-service rule does not match: the SPN is unknown in this hook */
    glue_add_rule(g, &smb);
    assert_int_equal(ipadb_allowed_to_delegate_from(g->k, g->bob, web, NULL,
                                                    g->ws1),
                     KRB5KDC_ERR_BADOPTION);

    glue_add_rule(g, &all);
    assert_int_equal(ipadb_allowed_to_delegate_from(g->k, g->bob, web, NULL,
                                                    g->ws1), 0);

    free(acl_list[0]);
    free(acl_list);
    krb5_free_principal(g->k, web);
}

#ifdef IPA_KDB_TEST_KDCPOLICY
static krb5_kdcpolicy_vtable get_vt(struct krb5_kdcpolicy_vtable_st *vt)
{
    memset(vt, 0, sizeof(*vt));
    assert_int_equal(kdcpolicy_ipakdb_initvt(NULL, 1, 0,
                                             (krb5_plugin_vtable)vt), 0);
    return vt;
}

/* the kdcpolicy TGS hook: keyed on the requested server entry, skips
 * S4U2Proxy and S4U2Self, runs before the header-ticket early return */
static void test_kdcpolicy_tgs(void **state)
{
    struct glue *g = *state;
    struct krb5_kdcpolicy_vtable_st vts;
    krb5_kdcpolicy_vtable vt = get_vt(&vts);
    krb5_pa_data for_user = { .pa_type = KRB5_PADATA_FOR_USER };
    krb5_pa_data *s4u_padata[] = { &for_user, NULL };
    krb5_enc_tkt_part enc = { 0 };
    krb5_ticket tkt = { 0 };
    krb5_kdc_req req = { 0 };
    krb5_deltat life = 0, rlife = 0;
    const char *status = NULL;
    struct rule_spec all = ALLOW_ALL;

    req.server = g->cifs_ws1;
    enc.client = g->bob;
    tkt.enc_part2 = &enc;
    /* header ticket is the service ticket itself (renewal): not a TGS */
    tkt.server = g->cifs_ws1;

    /* non-Windows server: untouched */
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->linux1, &tkt, NULL,
                                   &status, &life, &rlife), 0);
    assert_null(status);

    /* Windows server, no rules: denied although the header ticket is not
     * a TGT (the existing is_tgs early return must not bypass) */
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->ws1, &tkt, NULL,
                                   &status, &life, &rlife),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_DENIED);

    /* S4U2Proxy is left to the delegation hooks */
    req.kdc_options = KDC_OPT_CNAME_IN_ADDL_TKT;
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->ws1, &tkt, NULL,
                                   &status, &life, &rlife), 0);
    assert_null(status);
    req.kdc_options = 0;

    /* S4U2Self by the host for itself */
    req.padata = s4u_padata;
    req.server = g->host_ws1;
    enc.client = g->host_ws1;
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->ws1, &tkt, NULL,
                                   &status, &life, &rlife), 0);
    /* S4U padata from someone else is not a skip */
    enc.client = g->bob;
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->ws1, &tkt, NULL,
                                   &status, &life, &rlife),
                     KRB5KDC_ERR_POLICY);
    req.padata = NULL;
    req.server = g->cifs_ws1;

    /* no decrypted header ticket: fail closed */
    tkt.enc_part2 = NULL;
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->ws1, &tkt, NULL,
                                   &status, &life, &rlife),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_ERROR);
    tkt.enc_part2 = &enc;

    glue_add_rule(g, &all);
    assert_int_equal(vt->check_tgs(g->k, NULL, &req, g->ws1, &tkt, NULL,
                                   &status, &life, &rlife), 0);
    assert_null(status);
}

/* the kdcpolicy AS hook (kinit -S cifs/winsrv) */
static void test_kdcpolicy_as(void **state)
{
    struct glue *g = *state;
    struct krb5_kdcpolicy_vtable_st vts;
    krb5_kdcpolicy_vtable vt = get_vt(&vts);
    const char *const no_indicators[] = { NULL };
    krb5_kdc_req req = { 0 };
    krb5_deltat life = 0, rlife = 0;
    const char *status = NULL;
    struct rule_spec r = { "r-smb", "TRUE", "allow", NULL, NULL, NULL,
                           { U_DN }, { H_DN }, { SVC_DN("smb") } };

    req.client = g->jdoe_p;
    req.server = g->cifs_ws1;

    assert_int_equal(vt->check_as(g->k, NULL, &req, g->jdoe, g->linux1,
                                  no_indicators, &status, &life, &rlife), 0);
    assert_null(status);

    assert_int_equal(vt->check_as(g->k, NULL, &req, g->jdoe, g->ws1,
                                  no_indicators, &status, &life, &rlife),
                     KRB5KDC_ERR_POLICY);
    assert_string_equal(status, IPADB_WINHBAC_STATUS_DENIED);

    glue_add_rule(g, &r);
    status = NULL;
    assert_int_equal(vt->check_as(g->k, NULL, &req, g->jdoe, g->ws1,
                                  no_indicators, &status, &life, &rlife), 0);
    assert_null(status);
    assert_non_null(strstr(last_log, "rule=r-smb"));
}
#endif /* IPA_KDB_TEST_KDCPOLICY */

int main(int argc, const char *argv[])
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_eval_vectors),
        cmocka_unit_test(test_rule_filter),
        cmocka_unit_test(test_may_match),
        cmocka_unit_test(test_service_mapping),
        cmocka_unit_test(test_key_filter),
        cmocka_unit_test(test_mode_decision),
        cmocka_unit_test(test_s4u2self_detection),
        cmocka_unit_test(test_dn_canon),
        cmocka_unit_test(test_config_bool),
        cmocka_unit_test(test_cache_refresh_policy),
        cmocka_unit_test(test_classify),
        cmocka_unit_test(test_check_non_windows_passthrough),
        cmocka_unit_test(test_check_no_context_fails_closed),
        cmocka_unit_test_setup_teardown(test_check_allow,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_check_no_rules,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_check_nonuser_bypass,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_check_lookup_error,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_check_foreign,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_check_cache_refresh,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_check_rbcd,
                                        glue_setup, glue_teardown),
#ifdef IPA_KDB_TEST_KDCPOLICY
        cmocka_unit_test_setup_teardown(test_kdcpolicy_tgs,
                                        glue_setup, glue_teardown),
        cmocka_unit_test_setup_teardown(test_kdcpolicy_as,
                                        glue_setup, glue_teardown),
#endif
    };

    (void)argc;
    (void)argv;

    return cmocka_run_group_tests(tests, NULL, NULL);
}
