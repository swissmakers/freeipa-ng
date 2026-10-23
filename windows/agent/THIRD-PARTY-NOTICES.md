# Third-party notices

fng-agent ships (inside the self-contained `fng-agent.exe`) the following third-party components. Versions are
pinned exactly in `Directory.Packages.props`; resolved graphs are recorded in the `packages.lock.json` files.

| Component | Version | License | Shipped |
|---|---|---|---|
| .NET runtime (Microsoft.NETCore.App, self-contained) | 10.0.x | MIT | yes |
| Kerberos.NET | 4.6.168 | MIT | yes |
| Microsoft.Extensions.Hosting, .Hosting.WindowsServices, .Logging.Abstractions, .Logging.EventLog (and their Microsoft.Extensions.* dependencies) | 10.0.13 | MIT | yes |
| System.Management | 10.0.13 | MIT | yes |
| System.Security.Cryptography.ProtectedData | 10.0.13 | MIT | yes |
| System.Security.Cryptography.Pkcs (transitive pin over Kerberos.NET's 8.0.1) | 10.0.13 | MIT | yes |
| System.ServiceProcess.ServiceController, System.Diagnostics.EventLog, System.CodeDom (transitive) | 10.0.13 | MIT | yes |
| Microsoft.CodeAnalysis.BannedApiAnalyzers | 3.3.4 | MIT | no (build-time analyzer) |
| xunit, xunit.runner.visualstudio | 2.9.3, 3.1.5 | Apache-2.0 | no (tests) |
| Microsoft.NET.Test.Sdk | 17.14.1 | MIT | no (tests) |
| WiX Toolset SDK | 5.0.2 | MS-RL | no (build tool on the Windows runner; the MSI contains no WiX custom actions or extension binaries) |

License texts: MIT — https://opensource.org/license/mit ; Apache-2.0 — https://www.apache.org/licenses/LICENSE-2.0 ;
MS-RL — https://opensource.org/license/ms-rl. The copyright notices of the shipped packages are in their NuGet
packages (`LICENSE.TXT` / `THIRD-PARTY-NOTICES.TXT`); the release job must add them to the release bundle (IR-3).
