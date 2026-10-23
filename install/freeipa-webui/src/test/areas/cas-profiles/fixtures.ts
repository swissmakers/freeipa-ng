/**
 * Fixtures of the cas-profiles unit tests.
 *  - IPA_CA_CERT: CA certificate of the isolated test realm IPA.TEST
 *    (container webui1), as returned by `ca_show ipa`.
 *  - TEST_CERT: self-signed test certificate generated with openssl
 *    (UTF-8 and IA5 strings, a multi-valued RDN, GeneralizedTime).
 *  - PROFILE_CONFIG: beginning of the caIPAserviceCert profile.
 */

export const IPA_CA_CERT = [
  "MIIEUzCCArugAwIBAgIQchV4KvxIUZ3tvQgiZFFRczANBgkqhkiG9w0BAQsFADAzMREwDwYD",
  "VQQKDAhJUEEuVEVTVDEeMBwGA1UEAwwVQ2VydGlmaWNhdGUgQXV0aG9yaXR5MB4XDTI2MTAy",
  "MzAwNDk0NFoXDTQ2MTAyMzAwNDk0NFowMzERMA8GA1UECgwISVBBLlRFU1QxHjAcBgNVBAMM",
  "FUNlcnRpZmljYXRlIEF1dGhvcml0eTCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGB",
  "AOTV8ULw/AIa6G2YWi+qCPEifeX3x+d+o2k9QNPGvcjl8xzsPoUz+t2v1QwF9SmHenwBXOlP",
  "8cV5OpOClWLtT3Iy7i7YW0tNrl7ncnI503WU0ZFYDpBPOJKi9UoGon+/YrPLRZTccNLrbl2T",
  "0NzRslZWFjmqgwuxpinlQ0PwLjorxgzGV1krAk6T5oKelYGVxN/AuNOApaIjmQtE5Oi5h6IB",
  "44DFAMl1BTaPHJS716gwE4vsRhxD1SoyjTdWpKAffx5jjmq6tJ0XHpBN9RUEvTlimCNj3qMV",
  "QynGA30ps3bk3I7kdrniITWTvBC4VCRweNLUUtxzNZg29IOl6mazRKY1HYium9CpOaRuZ3t4",
  "/gSDmm5y6wM/LAq7QeGJg6Qj09/gufY8tCYBAhKSoqtRwHGyofBXXjibmqf4tK6+1q7qJbvB",
  "fMcAQ4Cd5PhMr9SRnDj2cqbQco+oaWtQrRsERoi4aVqR4QMiZ6+kepqNrzEfPNYWf6Y6t7UE",
  "3QaRNKEsuwIDAQABo2MwYTAdBgNVHQ4EFgQU3cJvnLiqGyBbZcSKIm4kVahMD5gwHwYDVR0j",
  "BBgwFoAU3cJvnLiqGyBbZcSKIm4kVahMD5gwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8E",
  "BAMCAcYwDQYJKoZIhvcNAQELBQADggGBAC9J9ruv+wUN9I3MK866iCwUAlk6Wu4sHu8tkt1o",
  "QJ7lfXpmO5Fev0lVDoncFRArqx72OmdLMg77NSgKvvOF+CSYJe6FOGbueggxAW082fsXgAVa",
  "G0fLljwYr6p3yLO7ArZMNIvI8yosTQGCt68ZRhBUvbINTXc6LD0OFmGwZ+HRQtPvjcUXiDUn",
  "w+txE4BhKhVtUSvD19DM78Vle490AKuiNnypleHobmIy5uUmdyLqyFeslBoqS+Mu7Kkb0yJO",
  "JQM/jVbkYuocckhjsRZ/TdL6XXLUooj9/6Y2tMD2a+vNWpMUd1Hsmp7H4H2uQk34K7AyIlsY",
  "SJti/hsx2UA4LDdfZvmXNBEuemiJM5HAsj1xq19Dkw0UHa5MQw6PoCDpAk1WqgROnFl05hCU",
  "uqZSr2vl/7JHTapaSLlIdodVDdzqLiNhnJ3fyVOSiZUfXWNixQK94bjA0z59lNbPxWTh/3OV",
  "brfolEtl56bfP3xkLpYol8h9ugQdpY4XPWRPohf8zQ==",
].join("");

export const TEST_CERT = [
  "MIICFjCCAb2gAwIBAgIEAKvN7zAKBggqhkjOPQQDAjBnMRQwEgYKCZImiZPyLGQBGRYEdGVz",
  "dDETMBEGCgmSJomT8ixkARkWA2lwYTEVMBMGA1UECgwMWsO8cmljaCBMYWJzMSMwDQYDVQQD",
  "DAZTdWIgQ0EwEgYKCZImiZPyLGQBAQwEc3ViMTAiGA8yMDUxMDEwMjAzMDQwNVoYDzIwNjEw",
  "MTAyMDMwNDA1WjBnMRQwEgYKCZImiZPyLGQBGRYEdGVzdDETMBEGCgmSJomT8ixkARkWA2lw",
  "YTEVMBMGA1UECgwMWsO8cmljaCBMYWJzMSMwDQYDVQQDDAZTdWIgQ0EwEgYKCZImiZPyLGQB",
  "AQwEc3ViMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABM94CLZx03pvUedSk5i86riAjDxH",
  "luYHetpAMDS6TADPjVWTD2zSpEkE8ZGJX2/tyeWY8gaOVZScSDpC9SUSnqyjUzBRMB0GA1Ud",
  "DgQWBBSRUOHJUBpsphZ2U9H0YPQC3KzGiDAfBgNVHSMEGDAWgBSRUOHJUBpsphZ2U9H0YPQC",
  "3KzGiDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIErmINd1lFCbUrlTnVQG",
  "WKmIZryvDGux5ksfaClGHNKEAiBGGI/ZwEWVdOlvGKlaLiO4bu/X+h8/5PLG4CI3KLp70Q==",
].join("");

export const PROFILE_CONFIG =
  "auth.instance_id=raCertAuth\nclassId=caEnrollImpl\ndesc=This certificate profile is for enrolling server certificates with IPA-RA agent authentication.\nenable=true\nenableBy=ipara\ninput.i1.class_id=certReqInputImpl\ninput.i2.class_id=submitterInfoInputImpl\ninput.list=i1,i2\nname=IPA-RA Agent-Authenticated Server Certificate Enrollment\noutput.list=o1\noutput.o1.class_id=certOutputImpl\npolicyset.list=serverCertSet\nprofileId=caIPAserviceCert\nvisible=false\n";

/** UTF-8 text as JSON-RPC bytes value ({"__base64__": ...}). */
export const asBytes = (text: string) => ({
  __base64__: btoa(
    Array.from(new TextEncoder().encode(text), (b) =>
      String.fromCharCode(b)
    ).join("")
  ),
});
