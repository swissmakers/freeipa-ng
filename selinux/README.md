# IPA SELinux policy

The ``ipa`` SELinux policy is used by IPA client and server. The
policy was forked off from [Fedora upstream policy](https://github.com/fedora-selinux/selinux-policy-contrib)
at commit ``b1751347f4af99de8c88630e2f8d0a352d7f5937``.

Some file locations are owned by other policies:

* ``/var/lib/ipa/pki-ca/publish(/.*)?`` is owned by the system pki policy
  (``pki_tomcat_cert_t``); the native CA domains get access to it
* ``/usr/lib/ipa/certmonger(/.*)?`` is owned by certmonger policy
* ``/var/lib/ipa-client(/.*)?`` is owned by realmd policy

The native CA runs in ``ipa_ca_t`` (``ipa-ca.service``, entered through
``SELinuxContext=``) and in ``httpd_t`` (the ``ipa-ca`` mod_wsgi daemon).
Its files are ``ipa_ca_etc_t`` (``/etc/ipa/ca``), ``ipa_ca_var_lib_t``
(``/var/lib/ipa/ca``), ``ipa_ca_log_t`` (``/var/log/ipa-ca``) and
``ipa_ca_var_run_t`` (``/run/ipa-ca``). The ``ipa-nfast`` and ``ipa-luna``
modules extend HSM access to these domains.
