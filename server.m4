dnl server dependencies

dnl ---------------------------------------------------------------------------
dnl - Check for DS slapi plugin
dnl ---------------------------------------------------------------------------

# 389-ds headers depend on NSPR
PKG_CHECK_MODULES([NSPR], [nspr])

# Need to hack CPPFLAGS to be able to correctly detect slapi-plugin.h
SAVE_CPPFLAGS=$CPPFLAGS
CPPFLAGS=$NSPR_CFLAGS
AC_CHECK_HEADER(dirsrv/slapi-plugin.h)
if test "x$ac_cv_header_dirsrv_slapi-plugin_h" = "xno" ; then
    AC_MSG_ERROR([Required 389-ds header not available (389-ds-base-devel)])
fi
AC_CHECK_HEADER(dirsrv/repl-session-plugin.h)
if test "x$ac_cv_header_dirsrv_repl_session_plugin_h" = "xno" ; then
    AC_MSG_ERROR([Required 389-ds header not available (389-ds-base-devel)])
fi
CPPFLAGS=$SAVE_CPPFLAGS

if test "x$ac_cv_header_dirsrv_slapi_plugin_h" = "xno" ; then
    AC_MSG_ERROR([Required DS slapi plugin header not available (fedora-ds-base-devel)])
fi

AC_CHECK_FUNC(timegm, [], [AC_MSG_ERROR([timegm not found])])

dnl -- dirsrv is needed for the extdom unit tests --
dnl 389-ds-base 3.1 provides SLAPI_OP_NOTE_MFA_AUTH, used unconditionally
PKG_CHECK_MODULES([DIRSRV], [dirsrv  >= 3.1])
# slapi-plugin.h includes nspr.h
DIRSRV_CFLAGS="$DIRSRV_CFLAGS $NSPR_CFLAGS"

dnl -- sss_idmap is needed by the extdom exop --
PKG_CHECK_MODULES([SSSIDMAP], [sss_idmap])
PKG_CHECK_MODULES([SSSNSSIDMAP], [sss_nss_idmap >= 1.15.2])
AC_CHECK_LIB([sss_nss_idmap],
             [sss_nss_getlistbycert],
             [ ],
             [AC_MSG_ERROR([Required sss_nss_getlistbycert symbol in sss_nss_idmap not found])],
             [])

dnl --- sss_nss_idmap must provide the _timeout() API: the extdom plugin
dnl --- always uses it (back_extdom_sss_idmap.c)
bck_cflags="$CFLAGS"
CFLAGS="$CFLAGS -DIPA_389DS_PLUGIN_HELPER_CALLS"
AC_CHECK_DECLS([sss_nss_getpwnam_timeout], [], [AC_MSG_ERROR([sss_nss_getpwnam_timeout is not available, sssd-nss-idmap 1.16 or later is required])], [[#include <sss_nss_idmap.h>]])
CFLAGS="$bck_cflags"

dnl --- sss_nss_idmap must provide sss_nss_getorigbyusername_timeout and
dnl --- sss_nss_getorigbygroupname_timeout
bck_cflags="$CFLAGS"
CFLAGS="$CFLAGS -DIPA_389DS_PLUGIN_HELPER_CALLS"
AC_CHECK_DECLS([sss_nss_getorigbyusername_timeout], [], [AC_MSG_ERROR([sss_nss_getorigbyusername_timeout is not available, sssd-nss-idmap 2.7 or later is required])], [[#include <sss_nss_idmap.h>]])
AC_CHECK_DECLS([sss_nss_getorigbygroupname_timeout], [], [AC_MSG_ERROR([sss_nss_getorigbygroupname_timeout is not available, sssd-nss-idmap 2.7 or later is required])], [[#include <sss_nss_idmap.h>]])
dnl --- sss_nss_getorigbyusername_with_groups_timeout() is optional; when
dnl --- available the extdom plugin fetches a user's group memberships together
dnl --- with the original data in a single call instead of an extra getgrouplist
dnl --- plus a getgrgid per group
AC_CHECK_DECLS([sss_nss_getorigbyusername_with_groups_timeout], [], [], [[#include <sss_nss_idmap.h>]])
CFLAGS="$bck_cflags"

dnl -- sss_certmap and certauth.h are needed by the IPA KDB certauth plugin --
PKG_CHECK_EXISTS([sss_certmap],
                 [PKG_CHECK_MODULES([SSSCERTMAP], [sss_certmap])],
                 [AC_MSG_NOTICE([sss_certmap not found])])
AC_CHECK_HEADER([krb5/certauth_plugin.h],
                [have_certauth_plugin=yes],
                [have_certauth_plugin=no])

dnl -- Check if we can build the kdcpolicy plugin
AC_CHECK_HEADER([krb5/kdcpolicy_plugin.h],
                [have_kdcpolicy_plugin=yes],
                [have_kdcpolicy_plugin=no])

dnl ---------------------------------------------------------------------------
dnl - Check for KRB5 krad
dnl ---------------------------------------------------------------------------

AC_CHECK_HEADER(krad.h, [], [AC_MSG_ERROR([krad.h not found])])
AC_CHECK_LIB(krad, main, [ ], [AC_MSG_ERROR([libkrad not found])])
KRAD_LIBS="-lkrad"
krb5rundir="${runstatedir}/krb5kdc"
AC_SUBST(KRAD_LIBS)
AC_SUBST(krb5rundir)

dnl ---------------------------------------------------------------------------
dnl - Check for KRB5 KDB API issue_pac support (DAL 9, krb5 1.20 or later)
dnl ---------------------------------------------------------------------------

AC_CHECK_HEADER(kdb.h, [], [AC_MSG_ERROR([kdb.h not found])])
AC_CHECK_MEMBER([kdb_vftabl.issue_pac],
                [],
                [AC_MSG_ERROR([KDB DAL 9 (kdb_vftabl.issue_pac, MIT krb5 1.20 or later) is required])],
                [#include <kdb.h>])

dnl ---------------------------------------------------------------------------
dnl - Check for UUID library
dnl ---------------------------------------------------------------------------
PKG_CHECK_MODULES([UUID], [uuid])

dnl ---------------------------------------------------------------------------
dnl Check for ndr_krb5pac and other samba libraries
dnl ---------------------------------------------------------------------------

PKG_CHECK_MODULES([TALLOC], [talloc])
PKG_CHECK_MODULES([TEVENT], [tevent])
PKG_CHECK_MODULES([NDRPAC], [ndr_krb5pac])
PKG_CHECK_MODULES([NDRNBT], [ndr_nbt])
PKG_CHECK_MODULES([NDR], [ndr])
PKG_CHECK_MODULES([SAMBAUTIL], [samba-util])
SAMBA40EXTRA_LIBPATH="-L`$PKG_CONFIG --variable=libdir samba-util`/samba -Wl,-rpath=`$PKG_CONFIG --variable=libdir samba-util`/samba"
AC_SUBST(SAMBA40EXTRA_LIBPATH)

dnl The PAC structures of Samba 4.15 or later are used unconditionally
bck_cflags="$CFLAGS"
CFLAGS="$NDRPAC_CFLAGS"
AC_CHECK_MEMBER(
    [struct PAC_DOMAIN_GROUP_MEMBERSHIP.domain_sid],
    [],
    [AC_MSG_ERROR([struct PAC_DOMAIN_GROUP_MEMBERSHIP is not available, Samba 4.15 or later is required])],
    [[#include <ndr.h>
      #include <gen_ndr/krb5pac.h>]])
AC_CHECK_MEMBER(
    [struct PAC_UPN_DNS_INFO.ex],
    [],
    [AC_MSG_ERROR([struct PAC_UPN_DNS_INFO is not available, Samba 4.15 or later is required])],
    [[#include <ndr.h>
      #include <gen_ndr/krb5pac.h>]])
AC_CHECK_MEMBER(
    [struct PAC_REQUESTER_SID.sid],
    [],
    [AC_MSG_ERROR([struct PAC_REQUESTER_SID is not available, Samba 4.15 or later is required])],
    [[#include <ndr.h>
      #include <gen_ndr/krb5pac.h>]])
AC_CHECK_MEMBER(
    [struct PAC_ATTRIBUTES_INFO.flags],
    [],
    [AC_MSG_ERROR([struct PAC_ATTRIBUTES_INFO is not available, Samba 4.15 or later is required])],
    [[#include <ndr.h>
      #include <gen_ndr/krb5pac.h>]])
CFLAGS="$bck_cflags"

dnl ipa-sam links -lsamba-passdb itself: do not add it to LIBS
AC_CHECK_LIB([samba-passdb],
             [make_pdb_method],
             [:],
             [AC_MSG_ERROR([libsamba-passdb with make_pdb_method not found])],
             [$SAMBA40EXTRA_LIBPATH])
AC_CHECK_LIB([samba-security-private-samba],[dom_sid_string],
             [SAMBA_SECURITY_LIBS=samba-security-private-samba],
             [AC_CHECK_LIB([samba-security-samba4],[dom_sid_string],
                           [SAMBA_SECURITY_LIBS=samba-security-samba4],
                           [AC_MSG_ERROR([Cannot find private samba-security library])],
                           [$SAMBA40EXTRA_LIBPATH])],
             [$SAMBA40EXTRA_LIBPATH])
AC_SUBST(SAMBA_SECURITY_LIBS)

dnl ---------------------------------------------------------------------------
dnl Check for libunistring
dnl ---------------------------------------------------------------------------

AC_CHECK_HEADERS([unicase.h],,AC_MSG_ERROR([Could not find unicase.h]))
AC_CHECK_LIB([unistring],
             [ulc_casecmp],
             [UNISTRING_LIBS="-lunistring"],
             [AC_MSG_ERROR([libunistring does not have ulc_casecmp])])
AC_SUBST(UNISTRING_LIBS)


dnl ---------------------------------------------------------------------------
dnl Check for libverto
dnl ---------------------------------------------------------------------------

PKG_CHECK_MODULES([LIBVERTO], [libverto])

dnl ---------------------------------------------------------------------------
dnl Check for unshare(2) - Linux-only. We also check for chroot(2) as we use both
dnl ---------------------------------------------------------------------------

AC_CHECK_HEADER(sched.h, [
    AC_CHECK_FUNC(unshare, [], [AC_MSG_WARN([unshare not found, no extdom unit tests to be run])])
    AC_CHECK_FUNC(chroot, [], [AC_MSG_WARN([chroot not found, no extdom unit tests to be run])])
], [AC_MSG_WARN([sched.h not found, unshare is not available])])
