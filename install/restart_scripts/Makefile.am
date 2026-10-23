NULL =

appdir = $(libexecdir)/ipa/certmonger
app_DATA =                              \
	restart_dirsrv			\
	restart_httpd			\
	renew_ca_cert			\
	renew_kdc_cert			\
	renew_ra_cert			\
	stop_ipaca			\
	renew_ra_cert_pre		\
	$(NULL)

EXTRA_DIST =                            \
	restart_dirsrv.in			\
	restart_httpd.in			\
	renew_ca_cert.in			\
	renew_kdc_cert.in			\
	renew_ra_cert.in			\
	stop_ipaca.in			\
	renew_ra_cert_pre.in		\
	$(NULL)

# Tracking requests of servers upgraded from FreeIPA 4.x name the pre-save
# command by its Dogtag-era name (migration-only, removed in 5.1).
STOP_CA_ALIAS = stop_pkicad

install-data-hook:
	$(MKDIR_P) $(DESTDIR)$(appdir)
	cd $(DESTDIR)$(appdir) && rm -f $(STOP_CA_ALIAS) && \
		$(LN_S) stop_ipaca $(STOP_CA_ALIAS)

uninstall-hook:
	rm -f $(DESTDIR)$(appdir)/$(STOP_CA_ALIAS)

PYTHON_SHEBANG = $(app_DATA)
CLEANFILES = $(PYTHON_SHEBANG)

include $(top_srcdir)/Makefile.pythonscripts.am
