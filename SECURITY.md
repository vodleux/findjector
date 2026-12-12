# Security policy

## Reporting a vulnerability in Findjector

Please report vulnerabilities privately. Do not open a public issue.

- Preferred: GitHub private vulnerability reporting (the repository's **Security** tab, then **Report a vulnerability**).
- Alternatively: findjector@proton.me

To encrypt your report, use this OpenPGP key. It is also published at https://findjector.com/pgp-key.txt.

```text
Fingerprint: 2742 9BF0 1971 CC81 355A  9495 5B7A 6ADE A4DC 679A
```

<details>
<summary>Public key</summary>

```text
-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEax1rhBYJKwYBBAHaRw8BAQdAA5ZAwn086FPg0aYQjeY3aHjMb9cDuT+4
WqQ1IWcnCBjNK2ZpbmRqZWN0b3JAcHJvdG9uLm1lIDxmaW5kamVjdG9yQHBy
b3Rvbi5tZT7CwBEEExYKAIMFgmsda4QDCwkHCRBbemrepNxnmkUUAAAAAAAc
ACBzYWx0QG5vdGF0aW9ucy5vcGVucGdwanMub3JnTdgtwM0fZXinxxOThCUE
4r6Z0UQfzImyyBlu3sDUPNYDFQoIBBYAAgECGQECmwMCHgEWIQQnQpvwGXHM
gTValJVbemrepNxnmgAApZsA/RBM6PVfLs5sRTRYmoTS6QwmfgCwJkGgGnPF
sSggfc0HAP9hYvZSDL3SYw4fJOW11g07kDGKnNfLb/3xywSPB9iFCc44BGsd
a4QSCisGAQQBl1UBBQEBB0DAfjMjNpaguHNR8InxOL7V8UbWIBwSww6aHd9M
xWENbgMBCAfCvgQYFgoAcAWCax1rhAkQW3pq3qTcZ5pFFAAAAAAAHAAgc2Fs
dEBub3RhdGlvbnMub3BlbnBncGpzLm9yZ/x/fqYWBHiS6nJIUJ+UD0goxKn6
sNdg+V5FH0KgI9seApsMFiEEJ0Kb8BlxzIE1WpSVW3pq3qTcZ5oAAMIRAQDA
VVi17Afn+1yuZbZhQfwhNXBz9cZghmnaSALxXj00UQD/S71tsU9PjW05on3o
hBNgfoaAV+O0f2fVcxWk1iLdhA0=
=kx8h
-----END PGP PUBLIC KEY BLOCK-----
```

</details>

Include the affected version (`findjector --version`), your platform, steps to reproduce and the impact you observed. A minimal hostile response or rule file that triggers the problem is the most useful proof of concept.

You will get an acknowledgement within seven days. Fixes are released as soon as they are ready, and reporters are credited unless they prefer otherwise.

## Scope

In scope: anything in this repository, for example scope or address-policy bypasses, crashes or excessive resource use caused by a target, escape sequences or markup that survive into terminal output or reports, secrets written to reports, and unsafe defaults.

Out of scope: vulnerabilities in the systems you scan (report those to their owners), and findings that require a malicious local user who can already modify your configuration, cache or rule files.

## Supported versions

Security fixes go into the latest release only.

## Verifying releases

Release archives come with SHA-256 checksums, a CycloneDX SBOM and Sigstore build provenance:

```sh
gh attestation verify <archive> --repo findjector/findjector
```
