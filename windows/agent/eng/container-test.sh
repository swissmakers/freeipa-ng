#!/usr/bin/env bash
# Build and test fng-agent inside the .NET SDK container (design §16.5).
#
# Usage:
#   eng/container-test.sh            build the whole solution (Windows assemblies are compiled with
#                                    EnableWindowsTargeting) and run the Linux test projects
#   eng/container-test.sh lock       regenerate packages.lock.json files (writes into the source tree)
#   eng/container-test.sh vectors    re-emit the agent-generated JWE vector (tests/vectors/jwe-agent-p384.json);
#                                    the byte-identical server copy (ipatests/.../winescrow/) must be updated too
#
# Environment:
#   DOTNET_SDK_IMAGE   SDK image (default mcr.microsoft.com/dotnet/sdk:10.0)
#   NUGET_CACHE        optional host directory reused as the NuGet package cache
#   CONTAINER          podman (default) or docker
#
# Nothing is installed on the host. The source tree is mounted read-only except in "lock" and "vectors" mode.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${DOTNET_SDK_IMAGE:-mcr.microsoft.com/dotnet/sdk:10.0}"
engine="${CONTAINER:-podman}"
mode="${1:-test}"

cache_args=()
if [[ -n "${NUGET_CACHE:-}" ]]; then
    mkdir -p "${NUGET_CACHE}"
    cache_args=(-v "${NUGET_CACHE}:/root/.nuget/packages")
fi

common=(run --rm --security-opt label=disable
        -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 -e DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
        -e CI=true "${cache_args[@]}")

case "${mode}" in
    test)
        "${engine}" "${common[@]}" -v "${here}:/src:ro" "${image}" bash -ec '
            cp -a /src /b && cd /b
            dotnet restore FreeIpaNg.Agent.slnx --locked-mode -p:EnableWindowsTargeting=true
            dotnet build FreeIpaNg.Agent.slnx -c Release --no-restore -p:EnableWindowsTargeting=true
            dotnet test tests/FreeIpaNg.Agent.Core.Tests -c Release --no-build --logger "console;verbosity=normal"
            dotnet test tests/FreeIpaNg.Agent.Kerberos.Tests -c Release --no-build --logger "console;verbosity=normal"
        '
        ;;
    lock)
        "${engine}" "${common[@]}" -v "${here}:/src" "${image}" bash -ec '
            cp -a /src /b && cd /b
            find . -name packages.lock.json -delete
            dotnet restore FreeIpaNg.Agent.slnx --force-evaluate -p:EnableWindowsTargeting=true
            for f in $(find . -name packages.lock.json -not -path "*/obj/*"); do cp "$f" "/src/$f"; done
        '
        ;;
    vectors)
        "${engine}" "${common[@]}" -v "${here}:/src" "${image}" bash -ec '
            cp -a /src /b && cd /b
            dotnet build tests/FreeIpaNg.Agent.Core.Tests -c Release -p:EnableWindowsTargeting=true
            FNG_EMIT_AGENT_VECTOR=/src/tests/vectors/jwe-agent-p384.json \
                dotnet test tests/FreeIpaNg.Agent.Core.Tests -c Release --no-build --filter "FullyQualifiedName~AgentVectorEmitter"
        '
        ;;
    *)
        echo "unknown mode: ${mode}" >&2
        exit 2
        ;;
esac
