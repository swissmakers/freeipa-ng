# This file will be processed with automake-1.7 to create Makefile.in
#
AUTOMAKE_OPTIONS = 1.7

NULL =

SUBDIRS =			\
        certmonger		\
        custodia		\
        freeipa-webui		\
        html			\
        migration		\
        share			\
        ui			\
        tools			\
        updates			\
        restart_scripts		\
        wsgi			\
        oddjob			\
	$(NULL)

# /etc/ipa/ca, /var/lib/ipa/ca and /var/log/ipa-ca belong to the native CA;
# their owners (root:ipaca, ipaca:ipaca) are set by the package
install-exec-local:
	$(INSTALL) -d -m 700 $(DESTDIR)$(IPA_SYSCONF_DIR)/custodia
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/backup
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/gssproxy
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/sysrestore
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/sysupgrade
	$(INSTALL) -d -m 755 $(DESTDIR)$(localstatedir)/lib/ipa/pki-ca
	$(INSTALL) -d -m 755 $(DESTDIR)$(localstatedir)/lib/ipa/certs
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/private
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/passwds
	$(INSTALL) -d -m 700 $(DESTDIR)$(localstatedir)/lib/ipa/ng-migration
	$(INSTALL) -d -m 750 $(DESTDIR)$(IPA_SYSCONF_DIR)/ca
	$(INSTALL) -d -m 750 $(DESTDIR)$(localstatedir)/lib/ipa/ca
	$(INSTALL) -d -m 750 $(DESTDIR)$(localstatedir)/log/ipa-ca

uninstall-local:
	-rmdir $(DESTDIR)$(localstatedir)/log/ipa-ca
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/ca
	-rmdir $(DESTDIR)$(IPA_SYSCONF_DIR)/ca
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/ng-migration
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/sysrestore
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/sysupgrade
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/certs
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/private
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa/passwds
	-rmdir $(DESTDIR)$(localstatedir)/lib/ipa

EXTRA_DIST = README.schema
