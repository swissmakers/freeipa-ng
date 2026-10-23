#!/bin/sh

LOGDIR=/var/log/ipa/healthcheck

exec /usr/bin/ipa-healthcheck --output-file "$LOGDIR/healthcheck.log"
