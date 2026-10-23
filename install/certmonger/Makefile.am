NULL =

appdir = $(libexecdir)/certmonger/
nodist_app_SCRIPTS =					\
	ipa-ca-renew-agent-submit		\
	ipa-server-guard			\
	$(NULL)

dist_noinst_DATA = 				\
	ipa-ca-renew-agent-submit.in		\
	ipa-server-guard.in			\
	$(NULL)

# Tracking requests of servers upgraded from FreeIPA 4.x name the helper
# by its Dogtag-era path (migration-only, removed in 5.1).
RENEW_AGENT_ALIAS = dogtag-ipa-ca-renew-agent-submit

install-exec-hook:
	$(MKDIR_P) $(DESTDIR)$(appdir)
	cd $(DESTDIR)$(appdir) && rm -f $(RENEW_AGENT_ALIAS) && \
		$(LN_S) ipa-ca-renew-agent-submit $(RENEW_AGENT_ALIAS)

uninstall-hook:
	rm -f $(DESTDIR)$(appdir)/$(RENEW_AGENT_ALIAS)

PYTHON_SHEBANG = $(nodist_app_SCRIPTS)

CLEANFILES = $(PYTHON_SHEBANG)

include $(top_srcdir)/Makefile.pythonscripts.am
