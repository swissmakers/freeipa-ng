# freeipa-ng healthcheck

This component is included in the main freeipa-ng repository and built into
its server image. No separate source checkout is needed.

## What is healthcheck?

It is an attempt to answer the question "Is my IPA server installation working properly."

Major pain points in an IPA server installation were identified and tests written to verify that the system is configured or running with expected settings.

The major areas currently covered are:

* Certificate configuration and expiration dates
* The native certificate authority of freeipa-ng (service, key token,
  system certificates, CRL generation, time zone of the stored dates,
  OCSP, ACME, KRA, lightweight CAs)
* Replication errors
* Replication topology
* AD Trust configuration
* Windows integration
* Service status
* File permissions of important configuration files
* File system space

This is the healthcheck of freeipa-ng 5.0. freeipa-ng runs a native
certificate authority instead of Dogtag; the checks keep the source and
check names of freeipa-healthcheck 0.19 wherever their purpose survives
(see "Upgrading from freeipa-healthcheck 0.19" below).

# How to use it?

The simplest way to use Healthcheck is to run it from the command-line as root as ipa-healthcheck. Running from the command-line will display the output to the console unless --output-file=FILENAME is used.
There is output for _all_ tests so we can be sure that an error condition isn't providing a false positive. The command-line option --failures-only will skip printing the SUCCESS conditions. If running in a tty and not using --output-file then --failures-only defaults to True. The --all option will display all output if you want/need it.

Healthcheck is designed only to be run on IPA servers. It only checks for issues on the server it is executed on.

To automate running Healthcheck every day a systemd timer can be used. 
The default destination directory for healthcheck logs is `/var/log/ipa/healthcheck` and this can be the input into a monitoring system to track changes over time or to alert if a test goes from working to error or warning.

A systemd timer is provided but is not enabled by default (the freeipa-ng container image enables it). To enable it:

    # systemctl enable ipa-healthcheck.timer
    # systemctl start ipa-healthcheck.timer

logrotate will handle log rotation and keep up to 30 days of history.
This can be configured via the `/etc/logrotate.d/ipahealthcheck` file.


If using upstream or if your distribution's package does not include the timer, it can be installed manually as follows.

First create the destination log directory:

    # mkdir /var/log/ipa/healthcheck

Then copy the systemd configuration into place:

    # cp systemd/ipa-healthcheck.timer /usr/lib/systemd/system
    # cp systemd/ipa-healthcheck.service /usr/lib/systemd/system

Put a shell script in place to do the invocation:

    # cp systemd/ipa-healthcheck.sh /usr/libexec/ipa

Tell systemd about it and enable it:

    # systemctl daemon-reload
    # systemctl enable ipa-healthcheck.timer
    # systemctl start ipa-healthcheck.timer

Finally add a proper logrotate configuration:

    # cp logrotate/ipahealthcheck /etc/logrotate.d/

Note that logrotate requires crond to be started+enabled.

To test:

    # systemctl start ipa-healthcheck


# What if I get an error or warning?

In general the output should contain enough information to provide a basic idea of why it is considered an error. If a specific value is expected then that will be provided along with the observed value. For example a number of files are checked for owner, group and permissions. If a value differs from the expected value then the expected and got values will be reported.

Running from the command-line will aid in ensuring that the condition is correct to what is expected. The basic idea is that it would be iterative:

1. ipa-healthcheck
2. manually address any errors

Repeat until until no errors are reported.

# What about false positives?

It is possible that some tests will need to be tweaked to accommodate real world situations. If you observe false positives then please open an issue in the main freeipa-ng repository

Use the `[excludes]` section in `ipahealthcheck.conf` for justified exceptions.
A source or check exclusion prevents execution; a key exclusion filters the
reported result. Record the reason for each exception. See
[ipahealthcheck.conf(5)](man/man5/ipahealthcheck.conf.5) for syntax.

# Organization

In order to gauge the health of a system one needs to check any number of things.

These things, or checks, can be logically grouped together. This is a source. A source consists of 1..n checks.

A check should be as atomic as possible to limit the scope and complexity, ideally returning a yes/no whether the check passes or fails. This is not always possible and that's ok.

At a higher level than source is product. The hierarchy looks like:

    ipahealthcheck
      product
        source
          check
          check
          ...
        source
          check
          ...

A source provides a registry so its checks are discoverable.

# Writing a check module

The base class for a check is ipahealthcheck.core.plugin::Plugin

The only method that needs to be implemented is check(). This implements the test against the system and should yield a Result object. Because check() is a generator multiple results can be yielded from a single check.

Typically each source defines its own plugin.py which contains the registry. This looks like:



        from ipahealthcheck.core.plugin import Registry

        registry = Registry()

A basic check module consists of:

        from ipahealthcheck.core.plugin import Plugin, Result
        from ipahealthcheck.core import constants
        from ipahealthcheck.mymodule.plugin import registry


        @registry
        class MyPlugin(Plugin):
            def check(self):
                yield Result(self, constants.SUCCESS)

# Return value

A check yields a Result. This contains the outcome of the check including:

* result as defined in ipahealthcheck/core/constants.py
* kw, a python dictionary of name value pairs that provide details on the error

The kw dict is meant to provide context for the check. Err on the side of
too much information.

Some predefined keys of the kw dictionary are:

* key: some checks can have multiple tests. This provides for uniqueness.
* msg: A message that can take other keywords as input
* exception: used when a check raises an exception

kw is optional if result is SUCCESS.

If a check consist of only a single test then it is not required to yield
a Result, one marking the check as successful will be added automatically.

If a check is complex enough that it checks multiple values then it should
yield a SUCCESS Result() for each one.

A Result is required for every test done so that one can know that the
check was executed.

The run time duration of each check will be calculated. The mechanism
differs depending on complexity.

A check should normally use the @duration decorator to track the
duration it took to execute the check.


        @registry
        class MyPlugin(Plugin):
            @duration
            def check(self):
                yield Result(self, constants.SUCCESS)


# Registering a source

The list of sources is stored in setup.py in the top-level of the tree.

Assuming it is contained in-tree it takes the form of:

'ipahealthcheck.<dir>': [
    'name = ipahealthcheck.<dir>.<file>'
]

For example, to add replication to the src/ipahealthcheck/ipa directory

    'ipahealthcheck.ipa': [
        'ipacerts = ipahealthcheck.ipa.certs',
        'ipafiles = ipahealthcheck.ipa.files',
        'ipakerberos = ipahealthcheck.ipa.kerberos',
        'replication = ipahealthcheck.ipa.replication',
    ],

If a new branch of sources is added a new registry is needed. This is
added into the ipahealthcheck.registry section in setup.py. If we decided
that replication didn't belong under ipahealthcheck.ipa but instead in
ipahealthcheck.ds it would look like:

    'ipahealthcheck.registry': [
        'ipahealthcheck.ipa = ipahealthcheck.ipa.plugin:registry',
        'ipahealthcheck.dogtag = ipahealthcheck.dogtag.plugin:registry',
        'ipahealthcheck.meta = ipahealthcheck.meta.plugin:registry',
        'ipahealthcheck.ds = ipahealthcheck.ds.plugin:registry',
    ],

and

    'ipahealthcheck.ds': [
        'replication = ipahealthcheck.ds.replication',
    ],

# Execution

It is possible to execute a single check or all checks in a single source by passing --source and/or --check on the command-line. This is intended to help user's quickly ensure that something is fixed by re-running a check after making a change.

`--source`, when used on its own i.e. without `--check`, can also
accept a module *namespace* and all sources within that namespace
shall be executed.

# Output

Output is controlled via Output plugins. These take the global Results object and iterate over it to produce output in the desired format. The result is returned as a string.

A custom Output class must implement the generate method which generates the output.

A bare-bones output class is:

        @output_registry
        class Basic(Output):
            def generate(self, data):
                output = [x for x in data.output()]

                return output

An output object can declare its own options by adding a tuple named options to the class in the form of (arg_name, dict(argparse options).

An example to provide an option to indent the text to make it more readable.

        options = (
            (--indent', dict(dest='indent', help='How deeply to indent')),
        )

# Meta

The meta source is intended to collect basic information about the run such as the host it is run on and the time it was run.

# Useful to diagnose a failed installation?

No. healthcheck compares a known state to the state of the installation. If the installation failed then you are guaranteed to get a ton of false positives and all it will tell you is that your installation failed.

# Testing and development

The package can be tested and developed in a python virtual environment.

It requires a full freeIPA deployment so full set of system packages
need to be installed and an IPA master running.

To create the virtual environment run:

    % python3 -m venv --system-site-packages venv
    % venv/bin/pip install -e .

To use the environment

    % source venv/bin/activate

To run the healthchecks (must be done as root for proper results):

    # source venv/bin/activate
    # ipa-healthcheck

To run the tests execute the virtual environment:

    % pip install pytest
    % pytest

In the freeipa-ng source tree the unit tests run in the EL10 builder
container against the tree itself (never on an enrolled host):

    % contrib/ng/run-tests.sh -c healthcheck/setup.cfg healthcheck/tests -q

The container scenario contrib/ng/acceptance/p8-healthcheck.sh installs an
ng server in podman and runs ipa-healthcheck and ipa-clustercheck in it.

The configuration file and directory are not yet created so you'll need
to do that manually:

    # mkdir /etc/ipahealthcheck
    # echo "[default]" > /etc/ipahealthcheck/ipahealthcheck.conf

# Understanding the results

Here is some basic guidance on what a non-SUCCESS message from a check means. How to fix any particular result is heavily dependent on the error(s) discovered and their context. A single failure may be detected by multiple checks.

## Upgrading from freeipa-healthcheck 0.19

All sources and checks of freeipa-healthcheck 0.19 are still registered
under their names, so `[excludes]`, monitoring rules and the Prometheus
label `service="pki_tomcatd"` keep working. The only exception is
`ipahealthcheck.dogtag.ca:DogtagCertsConfigCheck`: it compared the NSS
database with Dogtag's CS.cfg, was a no-op with PKI 11.5 and later and is
removed; delete it from `[excludes]`.

These kept names check the native CA instead of Dogtag:

Check                                          | freeipa-ng semantics
---------------------------------------------- | --------------------
ipahealthcheck.meta.services:pki_tomcatd       | the service of the CA role, `ipa-ca.service`
ipahealthcheck.ipa.files:TomcatFileCheck       | owner and mode of the native CA files (`/etc/ipa/ca`, `/var/lib/ipa/ca`, `/var/log/ipa-ca`, publish directory, httpd file)
ipahealthcheck.ipa.files:IPAFileNSSDBCheck     | the CA token `/var/lib/ipa/ca/alias` instead of `/etc/pki/pki-tomcat/alias`
ipahealthcheck.ipa.files:IPAFileCheck          | the signed audit log `/var/log/ipa-ca/*.log` instead of the Tomcat logs
ipahealthcheck.ipa.proxy:IPAProxySecretCheck   | the httpd wiring of the CA (`/etc/httpd/conf.d/ipa-ca.conf`) instead of the AJP secrets
ipahealthcheck.ipa.certs:IPACertTracking       | the tracking table of the native CA; lightweight CA certificates are no longer tracked by certmonger
ipahealthcheck.ipa.certs:IPACertNSSTrust       | trust flags in the CA token; there is no `Server-Cert cert-pki-ca`
ipahealthcheck.ipa.certs:IPADogtagCertsMatchCheck | token certificates against their LDAP copies
ipahealthcheck.ipa.certs:IPANSSChainValidation | the LDAP server certificate only
ipahealthcheck.ipa.certs:IPACertmongerCA       | also `dogtag-ipa-ca-renew-agent-selfsigned` and the renewal helper
ipahealthcheck.ipa.roles:IPACRLManagerCheck    | the LDAP flag `crlGenerationMaster` (kw `crlgen_enabled` unchanged)
ipahealthcheck.ipa.roles:IPARenewalMasterHasKRACheck | KRA presence from the native CA

The Dogtag checks of an `idm-pki-server` package that is still installed
after the conversion of a Dogtag CA (`pkihealthcheck.*`) are skipped as
long as this server has no unconverted Dogtag CA.

A source or check module that cannot be loaded no longer aborts the run:
it is reported as `CRITICAL` with check `PluginLoadCheck` and the module
or registry as source.

## ipahealthcheck.ca.native

Checks of the native certificate authority (only on CA servers).

### CAServiceStatusCheck
The CA answers `http://<host>/ca/admin/ca/getStatus` with `running`, the worker of `ipa-ca.service` runs and refreshed its health report (`/run/ipa-ca/worker.health`) recently, and `ipa-ca status` reports a healthy CA. Failing worker jobs are reported as WARNING with the key `worker_job_<job>`.

    {
      "source": "ipahealthcheck.ca.native",
      "check": "CAServiceStatusCheck",
      "result": "CRITICAL",
      "kw": {
        "key": "worker",
        "service": "ipa-ca",
        "msg": "The CA worker is not running. Start {service}.service."
      }
    }

### CASystemCertCheck
Every system certificate of the CA token (CA signing, OCSP signing, subsystem and audit signing; KRA transport, storage and audit signing on KRA servers) is in the token with its private key, chains to `/etc/ipa/ca.crt` and is not about to expire: expired or expiring within 24 hours is CRITICAL, expiring within cert_expiration_days a WARNING.

### CAConfigCheck
`/etc/ipa/ca/ipa-ca.conf` parses and validates (`ipa-ca config-check`).

### NGCAMarkerCheck
The `cn=CA` (and `cn=KRA`) entries of this server in `cn=masters` carry the `ngCA` marker. A WARNING lists the Dogtag CA servers that remain in the topology: never run ipa-ca-install or ipa-kra-install on a 4.x server once freeipa-ng CA servers exist. An ERROR with the key `dogtag_not_converted` means that ipa-server-upgrade has not converted the local Dogtag CA.

### TimezoneCheck
The certificate records written by the other CA servers use the time zone configured as `dogtag_timezone` (rule R-T1). A mismatch is CRITICAL: the CA refuses requests until it is fixed.

    {
      "source": "ipahealthcheck.ca.native",
      "check": "TimezoneCheck",
      "result": "CRITICAL",
      "kw": {
        "key": "timezone",
        "zone": "UTC",
        "offsets": [7200],
        "msg": "The certificate records of the other CA servers use another time zone than dogtag_timezone {zone} (offsets {offsets} seconds). Set the time zone of the stored dates in ipa-ca.conf."
      }
    }

### AuditLogSigningCheck
The signed audit log `/var/log/ipa-ca/audit.log` verifies without signature errors or gaps (`ipa-ca audit-verify`).

### HSMTokenCheck
With an HSM: the PKCS#11 module exists, the token is reachable and holds the CA signing key.

## ipahealthcheck.ca.crl

### CRLGenerationMasterCheck
Exactly one CA server carries the `crlGenerationMaster` flag. No flagged server is a WARNING while Dogtag CA servers remain (one of them may generate the CRL) and an ERROR otherwise; several flagged servers are an ERROR.

### CRLForeignWriterCheck
On the CRL generation master: no other (Dogtag) generator writes the CRL (rule R-C3). The native CA stops generating CRLs until `ipa-ca crl-generate --takeover` acknowledges that the Dogtag generator was disabled.

### CRLFreshnessCheck
The current CRL was replaced in time: a `nextUpdate` that passed more than one hour ago means that no generator works (rule R-C4). On the generation master the CRL file served as `/ipa/crl/MasterCRL.bin` must exist.

### CRLConsistencyCheck
Every revoked certificate is on the current CRL with its reason (`ipa-ca crl-verify`). After handing the CRL role to a Dogtag server, a Dogtag generator that trusts a stale cache misses revocations.

    {
      "source": "ipahealthcheck.ca.crl",
      "check": "CRLConsistencyCheck",
      "result": "ERROR",
      "kw": {
        "key": "crl_consistency",
        "crl_number": 42,
        "missing": ["0x1a2b"],
        "missing_count": 1,
        "msg": "CRL {crl_number} does not match the certificate records: ..."
      }
    }

## ipahealthcheck.ca.lwca

### LWCAKeysPresentCheck
The signing key of every lightweight CA is in the local token. The worker of ipa-ca.service fetches new keys from the other CA servers; `ipa-ca lwca sync` retries at once.

## ipahealthcheck.ca.kra

### KRAConnectivityCheck
On KRA servers: `vaultconfig-show` works and returns the transport certificate of the local token.

## ipahealthcheck.ca.acme

### ACMEEndpointCheck
When ACME is enabled: `https://<this server>/acme/directory` returns a valid ACME directory.

## ipahealthcheck.ca.ocsp

### OCSPResponderCheck
The OCSP responder of this server (`http://<host>/ca/ocsp`) answers for the IPA RA certificate with a current, correctly signed response that reports it as good.

## ipahealthcheck.dogtag.ca

### DogtagCertsConnectivityCheck
Runs the equivalent of ipa cert-show <serial number of the IPA RA certificate> to verify basic connectivity to the CA through the IPA framework.

    {
      "source": "ipahealthcheck.dogtag.ca",
      "check": "DogtagCertsConnectivityCheck",
      "result": "ERROR",
      "kw": {
        "msg": "Request for certificate failed, Certificate operation cannot be completed: Unable to communicate with CMS (503)"
      }
    }

## ipahealthcheck.ipa.certs

### IPACertmongerExpirationCheck
Loops through all expected certmonger requests and checks expiration based on what certmonger knows about the certificate. A warning is issued if the certificate expires in cert_expiration_days (the default is 28).

Expired certificate:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertmongerExpirationCheck",
      "result": "ERROR",
      "kw": {
        "key": 1234,
        "expiration_date", "20160101001704Z",
        "msg": "Request id 1234 expired on 20160101001704Z"
      }
    }

Expiring certificate:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertmongerExpirationCheck",
      "result": "WARNING",
      "kw": {
        "key": 1234,
        "expiration_date", "20160101001704Z",
        "days": 9,
        "msg": "Request id 1234 expires in 9 days"
      }
    }

### IPACertfileExpirationCheck
Similar to IPACertmongerExpirationCheck except the certificate is pulled from the PEM file or NSS database and re-verified. This is in case the certmonger tracking becomes out-of-sync with the certificate on disk.

The certificate file cannot be opened:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertfileExpirationCheck",
      "result": "ERROR",
      "kw": {
        "key": 1234,
        "certfile": "/path/to/cert.pem",
        "error": [error],
        "msg": "Unable to open cert file '/path/to/cert.pem': [error]"
      }
    }

The NSS database cannot be opened:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertfileExpirationCheck",
      "result": "ERROR",
      "kw": {
        "key": 1234,
        "dbdir": "/path/to/nssdb",
        "error": [error],
        "msg": "Unable to open NSS database '/path/to/nssdb': [error]"
      }
    }

The tracked nickname cannot be found in the NSS database:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertfileExpirationCheck",
      "result": "ERROR",
      "kw": {
        "key": 1234,
        "dbdir": "/path/to/nssdb",
        "nickname": [nickname],
        "error": [error],
        "msg": "Unable to retrieve cert '[nickname]' from '/path/to/nssdb': [error]"
      }
    }

Expired certificate:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertfileExpirationCheck",
      "result": "ERROR",
      "kw": {
        "key": 1234,
        "expiration_date", "20160101001704Z",
        "msg": "Request id 1234 expired on 20160101001704Z"
      }
    }

Expiring certificate:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertfileExpirationCheck",
      "result": "WARNING",
      "kw": {
        "key": 1234,
        "expiration_date", "20160101001704Z",
        "days": 9,
        "msg": "Request id 1234 expires in 9 days"
      }
    }

### IPACAChainExpirationCheck

Load the CA chain from /etc/ipa/ca.crt and test each one for expiration. This test is designed to ensure that the entire CA chain for all certificates is validated. For example, if the web or LDAP certificates have been replaced then the CA chain for those certs will reside in /etc/ipa/ca.crt. This includes an IPA CA signed by an external authority.

Expiring certificate:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACAChainExpirationCheck",
      "result": "WARNING",
      "kw": {
        "path": "/etc/ipa/ca.crt",
        "key": "CN=Certificate Authority,O=EXAMPLE.TEST",
        "days": 2,
        "msg": "CA '{key}' is expiring in {days} days."
      }
    }

Expired certificate:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACAChainExpirationCheck",
      "result": "CRITICAL",
      "kw": {
        "path": "/etc/ipa/ca.crt",
        "key": "CN=Certificate Authority,O=EXAMPLE.TEST",
        "msg": "CA '{key}' is expired."
      }
    }


### IPACertTracking
Compares the certmonger tracking on the system to the expected values. A query of the expected name/value pairs in certmonger is done to certmonger. On failure the contents of the query are missing. This result would be seen either if the certificate is tracked but there is some slight change in the expected value or if the tracking is missing entirely.

The expected tracking of a CA server is the tracking table of the native CA: the CA (and KRA) system certificates in `/var/lib/ipa/ca/alias` (pre-save `stop_ipaca`, post-save `renew_ca_cert`) and the IPA RA certificate, renewed through `dogtag-ipa-ca-renew-agent`. Lightweight CA certificates are renewed by the CA itself; a certmonger request for one is reported as unknown. The DNS-over-TLS certificate of named is expected when the IPA CA issued it.

Missing certificate tracking:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertTracking",
      "result": "ERROR",
      "kw": {
        "key": "cert-file=/var/lib/ipa/ra-agent.pem, key-file=/var/lib/ipa/ra-agent.key, ca-name=dogtag-ipa-ca-renew-agent, cert-storage=FILE, cert-presave-command=/usr/libexec/ipa/certmonger/renew_ra_cert_pre,  cert-postsave-command=/usr/libexec/ipa/certmonger/renew_ra_cert"
        "msg": "Missing tracking for cert-file=/var/lib/ipa/ra-agent.pem, key-file=/var/lib/ipa/ra-agent.key, ca-name=dogtag-ipa-ca-renew-agent, cert-storage=FILE, cert-presave-command=/usr/libexec/ipa/certmonger/renew_ra_cert_pre,  cert-postsave-command=/usr/libexec/ipa/certmonger/renew_ra_cert"
      }
    }

An unknown certificate is being tracked by certmonger. This may be perfectly legitimate, it is provided for information only:

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertTracking",
      "result": "WARNING",
      "kw": {
        "key": 1234,
        "msg": "Unknown certmonger id 1234'
      }
    }

### IPACertNSSTrust
The trust for certificates stored in NSS databases is compared against a known good state.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertNSSTrust",
      "result": "ERROR",
      "kw": {
        "key": "auditSigningCert cert-pki-ca",
        "expected": "u,u,Pu",
        "got": "u,u,u",
        "nickname": "auditSigningCert cert-pki-ca",
        "dbdir": "/var/lib/ipa/ca/alias",
        "msg": "Incorrect NSS trust for auditSigningCert cert-pki-ca. Got u,u,u expected u,u,Pu"
      }
    }

### IPACertMatchCheck
Ensure CA certificate entries in LDAP and NSS databases match.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertMatchCheck",
      "result": "ERROR",
      "kw": {
        "msg": "CA Certificate from /etc/ipa/nssdb does not match /etc/ipa/ca.crt"
      }
    }

### IPADogtagCertsMatchCheck
Check that the system certificates of the CA token match their LDAP copies: the CA certificate in the IPA certificate store, the subsystem certificate of `uid=pkidbuser,ou=people,o=ipaca` (required while Dogtag CA servers remain) and the records in `ou=certificateRepository,ou=ca,o=ipaca`.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPADogtagCertsMatchCheck",
      "result": "ERROR",
      "kw": {
        "msg": "'subsystemCert cert-pki-ca' certificate in NSS DB does not match entry in LDAP"
      }
    }

### IPANSSChainValidation
Validate the certificate chain of the LDAP server certificate. This executes: certutil -V -u V -e -d [dbdir] -n [nickname]. The native CA has no TLS server certificate of its own; the chains of its system certificates are checked by CASystemCertCheck.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPANSSChainValidation",
      "result": "ERROR",
      "kw": {
        "key": "/etc/dirsrv/slapd-EXAMPLE-TEST:Server-Cert",
        "nickname": "Server-Cert",
        "dbdir": [path to NSS database],
        "reason": "certutil: certificate is invalid: Peer's Certificate issuer is not recognized.\n: ",
        "msg": ""Validation of Server-Cert in /etc/dirsrv/slapd-EXAMPLE-TEST/ failed: certutil: certificate is invalid: Peer's Certificate issuer is not recognized.\n "
      }
    }

### IPAOpenSSLChainValidation
Validate the certificate chain of the OpenSSL certificates. This executes: openssl verify -verbose -show_chain -CAfile /etc/ipa/ca.crt /path/to/cert.pem

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPAOpenSSLChainValidation",
      "result": "ERROR",
      "kw": {
        "key": "/var/lib/ipa/ra-agent.pem",
        "reason": "O = EXAMPLE.TEST, CN = IPA RA\nerror 20 at 0 depth lookup: unable to get local issuer certificate\n",
        "msg": "Certificate validation for /var/lib/ipa/ra-agent.pem failed: O = EXAMPLE.TEST, CN = IPA RA\nerror 20 at 0 depth lookup: unable to get local issuer certificate\n"
      }
    }

### IPARAAgent
Verify the description and userCertificate values in uid=ipara,ou=People,o=ipaca.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPARAAgent",
      "result": "ERROR",
      "kw": {
        "expected": "2;125;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST",
        "got": "2;7;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST",
        "msg": "RA agent description does not match. Found 2;7;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST in LDAP and expected 2;125;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST"
      }
    }

### IPAKRAAgent
Verify the description and userCertificate values in uid=ipakra,ou=people,o=kra,o=ipaca.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPAKRAAgent",
      "result": "ERROR",
      "kw": {
        "expected": "2;125;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST",
        "got": "2;7;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST",
        "msg": "KRA agent description does not match. Found 2;7;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST in LDAP and expected 2;125;CN=Certificate Authority,O=EXAMPLE.TEST;CN=IPA RA,O=EXAMPLE.TEST"
      }
    }

### IPACertRevocation
Confirm that the IPA certificates are not revoked. This uses the certmonger tracking to determine the list of certificates to validate.

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertRevocation",
      "result": "ERROR",
      "kw": {
        "key": 1234,
        "revocation_reason": "superseded",
        "msg": "Certificate is revoked, superseded"
      }
    }

### IPACertmongerCA
Check that the certmonger CA configuration is correct. Evaluates dogtag-ipa-ca-renew-agent, dogtag-ipa-ca-renew-agent-reuse and dogtag-ipa-ca-renew-agent-selfsigned on CA servers; a WARNING is reported when one of them does not run the renewal helper of the native CA (/usr/libexec/certmonger/ipa-ca-renew-agent-submit).

    {
      "source": "ipahealthcheck.ipa.certs",
      "check": "IPACertmongerCA",
      "result": "ERROR",
      "kw": {
        "key": "dogtag-ipa-ca-renew-agent",
        "msg": "Certmonger CA 'dogtag-ipa-ca-renew-agent' missing"
      }
    }

## ipahealthcheck.ipa.config

### IPAkrbLastSuccessfulAuth
Warn if logging krbLastSuccessfulAuth is enabled by removing
'KDC:Disable Last Success' from the ipa config string. This is known
to cause performance issues. No check is done whether the replication
exclusion rule has been modified to allow replication of the attribute
which will cause even more performance issues.

### SSSDAllowedUids389Check
Adding the 389/dirsrv user to the [pac] section of sssd.conf can cause
timeouts and performance problems as SSSD will try to de-reference
the value against LDAP. This can cause looping and failures in trust
setups.

## ipahealthcheck.ipa.dna

### IPADNARangeCheck
This reports the configured DNA range, if any. It is expected that this is combined elsewhere for further analysis.

    {
      "source": "ipahealthcheck.ipa.dna",
      "check": "IPADNARangeCheck",
      "result": "SUCCESS",
      "kw": {
        "range_start": 1000,
        "range_max": 199999,
        "next_start": 0,
        "next_max": 0,
      }
    }

## ipahealthcheck.ipa.files

These checks verify the owner and mode of files installed or configured by IPA. There are many permutations of file permissions and ownership that may be valid and continue to work. This reports on the expected values in a fresh IPA installation. Deviations are reported at the WARNING level.

This covers the following checks:

### IPAFileNSSDBCheck
### IPAFileCheck
### TomcatFileCheck

TomcatFileCheck checks the files of the native CA: `/etc/ipa/ca/ipa-ca.conf` (root:ipaca 0640), `password.conf`, the keytab and the Custodia keys (ipaca 0600), the state files and directories below `/var/lib/ipa/ca`, `/var/log/ipa-ca`, `/run/ipa-ca`, the CRL publish directory (root:ipaca 0775) and `/etc/httpd/conf.d/ipa-ca.conf`.

Examples include:

    {
      "source": "ipahealthcheck.ipa.files",
      "check": "IPAFileCheck",
      "result": "WARNING",
      "kw": {
        "key": "_etc_ipa_ca.crt_mode",
        "path": "/etc/ipa/ca.crt",
        "type": "mode",
        "expected": "0644",
        "got": "0444",
        "msg": "Permissions of /etc/ipa/ca.crt are 0444 and should be 0644"
      }
    }

    {
      "source": "ipahealthcheck.ipa.files",
      "check": "IPAFileNSSDBCheck",
      "result": "WARNING",
      "kw": {
        "key": "_etc_dirsrv_slapd-EXAMPLE-TEST_pkcs11.txt_mode",
        "path": "/etc/dirsrv/slapd-EXAMPLE-TEST/pkcs11.txt",
        "type": "mode",
        "expected": "0640",
        "got": "0666",
        "msg": "Permissions of /etc/dirsrv/slapd-EXAMPLE-TEST/pkcs11.txt are 0666 and should be 0640"
      }
    },

## ipahealthcheck.ipa.proxy

### IPAProxySecretCheck
httpd hands the CA URL spaces to the native CA: `/etc/httpd/conf.d/ipa-ca.conf` defines the mod_wsgi daemon `ipa-ca` running as ipaca, maps `/ca`, `/kra`, `/pki` and `/acme` to `/usr/share/ipa/ng/ipa-ca.wsgi`, runs the application in that daemon, exports the TLS client certificate (`SSLOptions +ExportCertData`), and the Dogtag proxy configuration `ipa-pki-proxy.conf` is gone.

    {
      "source": "ipahealthcheck.ipa.proxy",
      "check": "IPAProxySecretCheck",
      "result": "CRITICAL",
      "kw": {
        "key": "ipa_ca_httpd",
        "proxy_conf": "/etc/httpd/conf.d/ipa-pki-proxy.conf",
        "msg": "The Dogtag proxy configuration {proxy_conf} still exists and competes with the native CA for the CA URLs. Run ipa-server-upgrade to remove it."
      }
    }

## ipahealthcheck.ipa.host

### IPAHostKeytab

Executes: kinit -kt /etc/krb5.keytab to verify that the host keytab is valid.

## ipahealthcheck.ipa.roles

A set of information checks to report on whether the current master is the CRL generator and/or the renewal master.

### IPACRLManagerCheck
The CRL generator is the CA server whose `cn=CA` entry in `cn=masters` carries `crlGenerationMaster`. An ERROR is reported when the httpd configuration of the CA disagrees with the flag (the generator serves /ipa/crl/MasterCRL.bin, the others redirect it); `crlgen_enabled` still reports the flag, which ipa-clustercheck aggregates.

    {
      "source": "ipahealthcheck.ipa.roles",
      "check": "IPACRLManagerCheck",
      "result": "SUCCESS",
      "kw": {
        "key": "crl_manager",
        "crlgen_enabled": true
      }
    },

### IPARenewalMasterCheck

    {
      "source": "ipahealthcheck.ipa.roles",
      "check": "IPARenewalMasterCheck",
      "result": "SUCCESS",
      "kw": {
        "key": "renewal_master",
        "master": true
      }
    }

## ipahealthcheck.ipa.topology

Topology checks to check both for compliance with recommendations and errors.

### IPATopologyDomainCheck

Provide the equivalent of: ipa topologysuffix-verify <domain>

On failure this will return any errors discovered like connection errors or too many replication agreements.

On success it will return the configured domains.

    {
      "source": "ipahealthcheck.ipa.topology",
      "check": "IPATopologyDomainCheck",
      "result": "SUCCESS",
      "kw": {
        "suffix": "domain"
      }
    },
    {
      "source": "ipahealthcheck.ipa.topology",
      "check": "IPATopologyDomainCheck",
      "result": "SUCCESS",
      "kw": {
        "suffix": "ca"
      }
    }

## ipahealthcheck.ipa.trust

Verify common AD Trust configuration issues. Checks will return SUCCESS if not configured as a trust agent or controller.

### IPATrustAgentCheck

Check the sssd configuration when the machine is configured as a trust agent.

provider should be ipa and ipa_server_mode should be true.

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustAgentCheck",
      "severity": ERROR,
      "kw": {
        "key": "ipa_server_mode_false",
        "attr": "ipa_server_mode",
        "sssd_config": "/etc/sssd/sssd.conf",
        "domain": "ipa.example.com",
        "msg": "{attr} is not True in {sssd_config} in the domain {domain}"
      }
    }

### IPATrustDomainsCheck

Ensure that the IPA domain is in the output of sssctl domain-list and the trust domains matches the sssd domains.

If the domain lists don't match:

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustDomainsCheck",
      "result": "ERROR",
      "kw": {
        "key": "domain-list",
        "sslctl": "/usr/sbin/sssctl",
        "sssd_domains": "ad.vm",
        "trust_domains": "",
        "msg": "{sslctl} {key} reports mismatch: sssd domains {sssd_domains} trust domains {trust_domains}"
      }
    }

### IPATrustCatalogCheck

This resolves an AD user, Administrator@REALM. This populates the AD Global catalog and AD Domain Controller values in sssctl domain-status output.

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustCatalogCheck",
      "result": "ERROR",
      "kw": {
        "key": "AD Global Catalog",
        "output": "Active servers:\nAD Domain Controller: root-dc.ad.vm\nIPA: ipa.example.com",
        "sssctl": "/usr/sbin/sssctl",
        "domain": "ad.vm",
        "msg": "{key} not found in {sssctl} 'domain-status' output: {output}"
      }
    }

### IPAsidgenpluginCheck

Verifies that the sidgen plugin is enabled in the IPA 389-ds instance.

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPAsidgenpluginCheck",
      "result": "ERROR",
      "kw": {
        "key": "IPA SIDGEN",
        "error": "no such entry",
        "msg": "Error retrieving 389-ds plugin {key}: {error}"
      }
    }
### IPATrustAgentMemberCheck

Verify that the current host is a member of cn=adtrust agents,cn=sysaccounts,cn=etc,SUFFIX.

  {
    "source": "ipahealthcheck.ipa.trust",
    "check": "IPATrustAgentMemberCheck",
    "result": "ERROR",
    "kw": {
      "key": "ipa.example.com",
      "group": "adtrust agents",
      "msg": "{key} is not a member of {group}"
    }
  }

### IPATrustControllerPrincipalCheck

Verify that the current host cifs principal is a member of cn=adtrust agents,cn=sysaccounts,cn=etc,SUFFIX.

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustControllerPrincipalCheck",
      "result": "ERROR",
      "kw": {
        "key": "cifs/ipa.example.com@EXAMPLE.COM",
        "group": "adtrust agents",
        "msg": "{key} is not a member of {group}"
      }
    }

### IPATrustControllerServiceCheck

Verify that the current host starts the ADTRUST service in ipactl.

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustControllerServiceCheck",
      "result": "ERROR",
      "kw": {
        "key": "ADTRUST",
        "msg": "{key} service is not enabled"
      }
    }

### IPATrustControllerConfCheck

Verify that ldapi is enabled for the passdb backend in the output of net conf list:

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustControllerConfCheck",
      "result": "ERROR",
      "kw": {
        "key": "net conf list",
        "got": "",
        "expected": "ipasam:ldapi://%2fvar%2frun%2fslapd-EXAMPLE-COM.socket",
        "option": "passdb backend",
        "msg": "{key} option {option} value {got} doesn't match expected value {expected}"
      }
    }

### IPATrustControllerGroupSIDCheck

Verify that the admins group's SID ends with 512 (Domain Admins RID).

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustControllerGroupSIDCheck",
      "result": "ERROR",
      "kw": {
        "key": "ipantsecurityidentifier",
        "rid": "S-1-5-21-1078564529-1875285547-1976041503-513",
        "msg": "{key} is not a Domain Admins RID"
      }
    }

### IPATrustPackageCheck

If not a trust controller and AD trust is enabled verify that the trust-ad pkg is installed.

    {
      "source": "ipahealthcheck.ipa.trust",
      "check": "IPATrustPackageCheck",
      "result": "WARNING",
      "kw": {
        "key": "adtrustpackage",
        "msg": "trust-ad sub-package is not installed. Administration will be limited."
      }
    }

## ipahealthcheck.ipa.windows

Windows integration of freeipa-ng.

* WindowsConfigCheck: `cn=windows,cn=etc` and its containers exist.
* WindowsHBACServicesCheck: the Windows HBAC services and the `windows` service group exist.
* WindowsCapabilityMarkerCheck: the KDC and HTTP role entries of this server carry `fngWindowsHbac` and `fngWindowsApi`.
* WindowsAutobindCheck: the LDAPI autobind map of the enrollment service maps the local ipaapi account.
* WindowsKeysCheck: the enrollment signing key and, in `server` escrow mode, the escrow key exist with their private keys.
* WindowsDenyACICheck: the deny ACIs protecting keys, escrow data and check-in data are present and unmodified.
* WindowsCheckinCheck: enrolled Windows hosts checked in during the last 7 days.
* WindowsMachinePasswordCheck: enrolled Windows hosts rotated their machine password (maximum age plus 7 days).
* WindowsKDCCapabilityCheck: while Windows hosts exist, every KDC enforces Windows HBAC (a 4.x KDC does not).
* WindowsRealmEnctypeCheck: `krbSupportedEncSaltTypes` of `cn=<REALM>,cn=kerberos` allows aes256/aes128-cts-hmac-sha1-96 with the normal salt (ERROR otherwise: winjoin and the machine check-in fail), and `krbDefaultEncSaltTypes` includes both aes-sha1 types (WARNING otherwise: new user keys cannot log on to Windows until the users reset their password).

## ipahealthcheck.meta.services

Return the status of required IPA services

The following services are monitored:

  * certmonger
  * dirsrv
  * gssproxy
  * httpd
  * ipa_custodia
  * ipa_dnskeysyncd
  * ipa_otpd
  * kadmin
  * krb5kdc
  * named
  * pki_tomcatd
  * sssd

The value of check is the name of the IPA service. Note that dashes are replaced with underscores in the service names.

`pki_tomcatd` is the service of the CA role. Its name is kept for monitoring; on freeipa-ng it checks the native CA service `ipa-ca.service`.

An example of a stopped service:

    {
      "source": "ipahealthcheck.meta.services",
      "check": "httpd",
      "result": "ERROR",
      "kw": {
        "status": false,
        "msg": "httpd: not running"
      }
    }

## ipahealthcheck.meta.core

Provide basic information about the IPA master itself.

### MetaCheck

Output includes the FQDN and the version of IPA.

    {
      "source": "ipahealthcheck.meta.core",
      "check": "MetaCheck",
      "result": "SUCCESS",
      "kw": {
        "fqdn": "ipa.example.test",
        "ipa_version": "4.8.0",
        "ipa_api_version": "2.233"
      }
    }

## ipahealthcheck.system.filesystemspace

Check on available disk space. Running low can cause issues with logging, execution and backups.

### FileSystemSpaceCheck

Both a percentage and raw minimum values are tested.

It is possible there is some overlap depending on mount points.

The minimum free is 20 percent and is currently hard coded.

The following paths are checked:

Path                    free MB
/var/lib/dirsrv/        1024
/var/lib/ipa/backup/    512
/var/lib/ipa/ca         512 (where it exists)
/var/log/               1024
/var/log/audit/         512
/var/log/ipa-ca         512 (where it exists)
/var/tmp/               512
/tmp                    512

For example a full /tmp would be reported as:

    {
      "source": "ipahealthcheck.system.filesystemspace",
      "check": "FileSystemSpaceCheck",
      "result": "ERROR",
      "kw": {
        "msg": "/tmp: free space percentage under threshold: 0% < 20%",
        "store": "/tmp",
        "percent_free": 0,
        "threshold": 20
      }
    },
    {
      "source": "ipahealthcheck.system.filesystemspace",
      "check": "FileSystemSpaceCheck",
      "result": "ERROR",
      "kw": {
        "msg": "/tmp: free space under threshold: 0 MiB < 512 MiB",
        "store": "/tmp",
        "free_space": 0,
        "threshold": 512
      }
    }

