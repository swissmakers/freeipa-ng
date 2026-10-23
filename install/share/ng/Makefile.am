# Data files of the freeipa-ng native CA (ipaserver/ca, ca-design 19.4,
# 20.4). See README for their origin.
NULL =

ngdir = $(IPA_DATA_DIR)/ng
dist_ng_DATA =					\
	README					\
	ipa-ca-httpd.conf.template		\
	ipa-ca.wsgi				\
	$(NULL)

# Dogtag 11.9 database LDIFs, byte copies of /usr/share/pki/<path>
# (ipaserver.ca.install.DOGTAG_DATA_DIR); never modified (ADR-0001 4.5)
ngdogtagdir = $(IPA_DATA_DIR)/ng/dogtag
dist_ngdogtag_DATA =				\
	dogtag/pki-server_database_ds_schema.ldif	\
	dogtag/pki-server_conf_schema-certProfile.ldif	\
	dogtag/pki-server_conf_schema-authority.ldif	\
	dogtag/pki-ca_auth_ds_schema.ldif		\
	dogtag/pki-acme_database_ds_schema.ldif		\
	dogtag/pki-ca_database_ds_acl.ldif		\
	dogtag/pki-kra_database_ds_acl.ldif		\
	$(NULL)

# system profile templates (ipaserver.ca.install.NG_PROFILE_DIR)
ngprofilesdir = $(IPA_DATA_DIR)/ng/profiles
dist_ngprofiles_DATA =				\
	profiles/caCACert.cfg			\
	profiles/caOCSPCert.cfg			\
	profiles/caSubsystemCert.cfg		\
	profiles/caSignedLogCert.cfg		\
	profiles/caServerCert.cfg		\
	profiles/caAuditSigningCert.cfg		\
	profiles/caTransportCert.cfg		\
	profiles/caStorageCert.cfg		\
	profiles/caManualRenewal.cfg		\
	$(NULL)
