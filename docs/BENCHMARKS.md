# Benchmarks

`bench/run.sh` measures content discovery against a local target whose real paths are known, so recall and false positives can be counted exactly.

## Target

`bench-target` (from the `hostile-target` crate) serves two sites:

- **plain** on `127.0.0.1:18181`: missing paths return `404`.
- **soft** on `127.0.0.1:18182`: missing paths return `200` with a page that repeats the requested path, a common catch-all pattern.

Both sites have 60 real sections. 30 appear only in the wordlist, 20 are only linked from the home page, and 10 are both linked and in the wordlist. The wordlist has 1000 entries: 40 real names and 960 decoys. `GET /__stats` returns and resets the request counter.

## Running

```sh
sh bench/run.sh
```

The script always runs Findjector. It also runs ffuf, feroxbuster and katana if they are on `PATH`, with comparable settings (same wordlist, 10 threads):

| Tool | Command |
| --- | --- |
| Findjector | `findjector scan URL --no-subdomains --no-exposure --offline --wordlist W --rate 1000 --concurrency 10 --max-depth 0` |
| ffuf | `ffuf -u URL/FUZZ -w W -ac -t 10` |
| feroxbuster | `feroxbuster -u URL -w W -t 10 --depth 2` |
| katana | `katana -u URL -d 3` |

Results are written to `bench/results/` and scored by `bench/score.py`.

## Findjector results

Measured on a Linux x86_64 cloud VM, release build, loopback target:

| Site | Found | True | False | Recall | Requests | Seconds | Peak memory |
| --- | --- | --- | --- | --- | --- | --- | --- |
| plain | 60 | 60 | 0 | 100% | 1111 | 1.2 | 25 MB |
| soft | 60 | 60 | 0 | 100% | 1111 | 1.2 | 25 MB |

Linked sections are found by crawling and unlinked ones by the wordlist in the same pass. On the soft site, per-directory calibration removes the catch-all pages without dropping real sections.

## Comparison

Comparison numbers for ffuf, feroxbuster and katana have not been published yet. Run the script on your own machine to produce them. Expected structural differences:

- Pure brute-force tools cannot find the 20 linked-only sections, because those names are not in the wordlist.
- Pure crawlers cannot find the 30 unlinked sections.
- On the soft site, tools without calibration report every decoy as found.

Network speed, CPU and the target's own speed matter more than the client on real sites. Findjector's defaults (10 requests per second per host) are deliberately polite. Raise `--rate` only on targets you control.
