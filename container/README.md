# Container images

This directory builds the freeipa-ng server image (FreeIPA with the
native CA on Rocky Linux 10): see [README-ng.md](README-ng.md).

It started as a copy of
[freeipa-container](https://github.com/freeipa/freeipa-container); the
entrypoint, the `/data` volume machinery and the generic test harness in
`tests/` come from there (Apache License 2.0, `LICENSE-2.0`). The
Dockerfiles for the distribution packages of FreeIPA 4.x were removed;
their history is in git.
