# Using Findjector in CI

Findjector can run on a schedule against systems you own and fail the job when something important appears.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Finished; nothing reached the `--fail-on` level |
| `1` | Error (configuration, unreadable input, report could not be written) |
| `2` | Usage error |
| `3` | A finding at or above `--fail-on`, or `diff --fail-on-new` or `recheck --fail-on-new` found something new |
| `130` | Interrupted |

`--fail-on` levels:

| Level | Reached by |
| --- | --- |
| `critical` | A CVE listed in CISA KEV, or with CVSS 9.0 or higher |
| `high` | A CVE with CVSS 7.0 or higher, a high-severity exposure or posture finding, a published secret in JavaScript, a likely takeover |
| `medium` | A CVE with CVSS 4.0 or higher or without a score, a medium-severity exposure or posture finding, a possible takeover |
| `low` | Any other CVE, low-severity exposure or posture finding |

Informational posture findings never fail a run.

## GitHub Actions

```yaml
name: Attack surface

on:
  schedule:
    - cron: "17 4 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 90
    permissions:
      contents: read
      security-events: write
    env:
      VERSION: v0.3.0
      FINDJECTOR_NVD_API_KEY: ${{ secrets.NVD_API_KEY }}
    steps:
      - name: Install Findjector
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          archive="findjector-${VERSION}-x86_64-unknown-linux-musl.tar.gz"
          gh release download "$VERSION" --repo vodleux/findjector --pattern "$archive"
          gh attestation verify "$archive" --repo vodleux/findjector \
            --source-ref "refs/tags/${VERSION}" \
            --signer-workflow vodleux/findjector/.github/workflows/release.yml
          tar -xzf "$archive"
          sudo install -m 0755 "${archive%.tar.gz}/findjector" /usr/local/bin/findjector
      - run: findjector update
      - run: findjector -q scan example.com --profile standard --fail-on high -o reports/
      - if: ${{ always() }}
        uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3
        with:
          sarif_file: reports/findjector-example.com.sarif
```

Replace `example.com` with a target you are authorised to scan. Pin `VERSION` to a release you have reviewed.

## Tracking changes between runs

Keep the previous JSON report (for example as a workflow artifact) and compare it with the new one:

```sh
findjector diff previous/findjector-example.com.json reports/findjector-example.com.json --fail-on-new
```

The job then fails only when the new report adds a CVE finding, an exposure, a posture finding or a takeover candidate.

Between scans, check the last report against current vulnerability data. This sends no request to the target:

```sh
findjector -q recheck reports/findjector-example.com.json --fail-on-new
```

The job fails when a CVE has been published for a version in that report, or when CISA has added one of its CVEs to KEV.

## Many targets

```sh
findjector scan --targets-file targets.txt --profile quick --fail-on high -o reports/ --jsonl reports/events.jsonl
```

Each target gets its own set of reports in `reports/`, and the JSON Lines file records every host as it finishes.
