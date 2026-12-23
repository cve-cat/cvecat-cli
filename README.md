# cvecat-cli

`cvecat` is a command-line client for [cve.cat](https://cve.cat/)'s public
vulnerability data: who reports a vulnerability exploited, how likely it is to
be exploited next, and what to do about it. It is one self-contained binary,
with no runtime to install, no account and no API key.

It can search and show vulnerabilities, check a product version, check the
packages installed on a machine, sort a scanner's findings, report what changed,
and work with Pulse, cve.cat's measurements. Release candidates, such as 1.0.0-rc2,
are previews: flags and output can still change.

**Before you deploy it**, three things to know:

- The binaries are [not signed](#unsigned-binaries) for Windows and macOS, so both
  can warn about them or block them.
- It carries [its own list of certificate authorities](#certificates), used
  only on systems that have none. `--no-bundled-certs` turns that off.
- It [stops looking up unknown IDs](#limits-on-lookups) after 10 that were not
  found in 10 minutes.

## Install

Download the archive for your system from
[Releases](https://github.com/cve-cat/cvecat-cli/releases), and put the `cvecat` in
it into a folder of your `PATH`. That is all: it needs no other files.

| System | Processor | Archive ends in |
| --- | --- | --- |
| Linux | x86-64 | `linux-amd64.tar.gz` |
| Linux | ARM, 64-bit (aarch64) | `linux-arm64.tar.gz` |
| Linux | x86, 32-bit | `linux-386.tar.gz` |
| Linux | ARM, 32-bit (ARMv6 or later with floating point) | `linux-arm.tar.gz` |
| Windows | x86-64 | `windows-amd64.zip` |
| macOS | Apple silicon | `darwin-arm64.tar.gz` |

The Linux binaries run on any distribution, in slim containers too. On anything
else, such as an Intel Mac or 32-bit Windows, [build it from source](#build).

```sh
version=1.0.0-rc2 platform=linux-amd64
base=https://github.com/cve-cat/cvecat-cli/releases/download/v$version
curl -fLO $base/cvecat-$version-$platform.tar.gz
curl -fLO $base/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS          # macOS: shasum -a 256 -c ...
tar xzf cvecat-$version-$platform.tar.gz
mkdir -p ~/.local/bin && cp cvecat-$version-$platform/cvecat ~/.local/bin/
```

### Verify a download

`SHA256SUMS` shows that a file arrived whole. That it was built from this
repository's source, by its release workflow on GitHub, shows with the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify cvecat-1.0.0-rc2-linux-amd64.tar.gz --repo cve-cat/cvecat-cli
```

On Windows, `Get-FileHash cvecat-1.0.0-rc2-windows-amd64.zip` prints the checksum to
compare. Do this before you override any of the warnings below.

### Unsigned binaries

The binaries do not have a publisher's signature from Apple or Microsoft yet. The
[attestation](#verify-a-download) above is how to tell that one is genuine; your
system does not check it.

**Windows** may show "Windows protected your PC" (SmartScreen) for a file from a
browser. After verifying the zip file, remove its mark before you unpack it, in
PowerShell:

```powershell
Unblock-File cvecat-1.0.0-rc2-windows-amd64.zip
```

Smart App Control, and rules of your organization such as AppLocker or App Control
for Business, can block unsigned programs altogether. Do not turn them off for
this: ask your administrator to allow the file by its hash, or run `cvecat` on
another system.

**macOS** may say that Apple could not verify `cvecat`, or that its developer cannot
be verified. This happens to files from a browser, not from `curl`. After
verifying the archive, remove the mark from the unpacked file:

```sh
xattr -d com.apple.quarantine cvecat
```

Or run it once, then allow it in System Settings, Privacy & Security, with "Open
Anyway". A Mac managed by an organization may not permit either.

**Linux** has no such check.

## Use

```sh
cvecat search fortinet --exploited         # exploited now, among recent records
cvecat search --vendor microsoft --severity critical --from 7d
cvecat check openssl 3.0.1                 # is this version affected
cvecat scan                               # what is installed here
cvecat triage grype.json                  # which findings are being exploited
cvecat changes --since 24h                # what got worse since yesterday
cvecat pulse exploited_30d --from 7d      # newly reported exploited this week
cvecat show CVE-2024-3400                 # everything cve.cat has on it
cvecat show 2021-44228 2024-3400          # "CVE-" is optional
cvecat status                             # does cve.cat answer, how old is its data
```

For scripts, `show` also writes JSON (each record exactly as cve.cat serves
it, one after another) and CSV (one row each):

```sh
cvecat show CVE-2024-3400 --format json | jq .risk
cvecat show 2021-44228 2024-3400 --format csv > check.csv
```

### Search

`cvecat search` has the filters and orders of cve.cat's
[Summaries](https://cve.cat/summaries/) and [Records](https://cve.cat/records/)
pages, and searches both lists at once unless `--in` names one. Every word must
appear somewhere in the ID, title, products or summary. `cvecat search -h` lists
the flags.

```sh
cvecat search --rating high --reviewed-from 7d --format csv > week.csv
cvecat search --kev --sort kev --limit 10                  # latest in CISA KEV
cvecat show $(cvecat search citrix --kev --format ids)     # full records of the matches
```

**Older records are left out unless you ask.** By default a search covers every
reviewed summary, but other records only from the last 90 days, plus older ones
recently added to CISA KEV. `--year 2021`, `--year 2019-2022` and `--year all`
cover the rest, by the year in the CVE ID. `all` downloads about 20 MB the first
time and keeps about 150 MB in the cache. An old `--from` date reads the files it
most likely needs. When something was left out, the output says so (CSV and ID
lists on stderr).

- `--rating` is cve.cat's rating, which only reviewed summaries have; `--severity`
  is CVSS. Both include the levels above the one given.
- `--from` and `--to` are publication dates; `--reviewed-from` and `--reviewed-to`
  are when a summary was approved. `7d` means seven days ago.
- `--vendor` matches the start of a product's name, since these lists have no
  separate vendor field. Packages listed without a vendor do not match.
- Text shows the first 25 matches; the other formats give all. `--limit` changes
  either.
- No matches is exit code 0. It is not an all-clear.

### Check a version

`cvecat check NAME [VERSION]` says which vulnerabilities affect a version of a
product or package, and where they are fixed. A
[package URL](https://github.com/package-url/purl-spec) works too. Without a
version, everything that names the product is listed.

```sh
cvecat check "windows server 2019" --vendor microsoft --exploited
cvecat check pkg:pypi/django@4.2.1 --exploited
cvecat check linux "$(uname -r)"
cvecat check openssl "$(dpkg-query -W -f '${Version}' openssl)" --distro deb
```

**No finding is not an all-clear.** Only vulnerabilities with a signal are
checked: reported exploitation, a CISA KEV listing, a reviewed summary or a raised
risk score. That is about 1 in 20 of all there are.

| Status in text | In JSON and CSV | Meaning |
|---|---|---|
| affected | `affected` | a source states that this version is affected |
| check by hand | `unknown` | the version cannot be compared with what the source states |
| no versions | `versions_not_stated` | the source names the product, but no versions |
| - | `version_not_given` | you gave no version |
| not listed | `not_in_listed_ranges` | outside the ranges listed; no source says it is safe |
| unaffected | `unaffected_per_source` | a source states that this version is not affected |

The last two are counted, and listed only with `--all`.

- The name must be the whole name, not part of it; case and punctuation do not
  matter. Similar names are suggested but not checked. Look at them: Microsoft,
  for one, puts versions into names ("Microsoft Exchange Server 2019 Cumulative
  Update 14"). Different vendors can use one name: `--vendor` picks one.
- **Versions of distribution packages** need `--distro deb`, `rpm`, `apk` or
  `pacman`. The upstream part of the version is then compared. Distributions add
  fixes without changing that part, so "affected" there means: check your
  distribution's advisory. `uname -r` versions of the kernel are recognized.
- Subpackages such as `openssl-libs` match nothing by themselves;
  `--strip-suffixes` also tries `openssl`.
- The ranges come from the CVE records and from OSV, not from NVD.
- The exit code is 0 whether or not something is found. With `--fail` it is 1 if
  something is listed that the version is not ruled out for.

### Scan a machine

`cvecat scan` checks the packages installed where it runs: those of pacman, dpkg
(apt), rpm (dnf), apk, npm and pip. It only reads. Name some to check just those.

```sh
cvecat scan
cvecat scan npm pip --dir ~/project
cvecat scan --exploited --fail || echo "act now, or the scan failed"
docker run --rm -v "$PWD/cvecat:/cvecat:ro" debian:12 /cvecat scan
```

- **npm and pip read a project first**: `package-lock.json` or
  `npm-shrinkwrap.json`, and a virtual environment (`.venv`, `venv`, `env` or the
  active one) or `requirements.txt`, in the current folder or `--dir`. Without
  one, or with `--global`, they read what is installed for the whole system.
  Lock files of yarn, pnpm, uv and poetry cannot be read yet; the output says so
  if there is one and nothing else.
- **Only what a source states to be affected is listed.** Often a version cannot be
  compared with what a source wrote; those are counted, and `--unknown` lists
  them. `--all` lists everything that names a package.
- **Distributions fix old versions without changing the upstream one.** If the
  changelog of an installed dpkg or rpm package names a vulnerability, it counts
  as fixed (`named_in_changelog`). Slim images leave changelogs out, and Ubuntu
  shortens them, so expect findings there that are fixed already: check your
  distribution's advisory.
- Package names are matched with the names in CVE records, so a package under
  another name is missed, and unrelated software of the same name can match. Each
  finding says what it matched.
- If something in use could not be read, the exit code is 5, after the results.

For machines where `cvecat` cannot run, pass it a list instead:

```sh
ssh server dpkg -l | cvecat scan dpkg --stdin
ssh server "rpm -qa" | cvecat scan rpm --stdin
pacman -Q | cvecat scan pacman --stdin
npm ls --all --json | cvecat scan npm --stdin
pip freeze | cvecat scan pip --stdin
```

These lists do not say which source package a package is from, and changelogs
cannot be read, so the results are less exact. For dpkg, this list has the
sources:

```sh
dpkg-query -W -f '${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n'
```

### SBOMs and scanner reports

```sh
cvecat scan --sbom image.cdx.json                       # CycloneDX or SPDX 2, as JSON
grype debian:12 -o json | cvecat triage -
cvecat triage trivy.json osv.json --fail
cvecat triage ids.txt --all --format csv > triage.csv
```

**If you have a scanner, use `triage`.** `scan --sbom` finds packages of npm, PyPI,
Maven and other languages by the names in [OSV](https://osv.dev/)'s advisories,
which do not cover every vulnerability. A scanner can know more.

- `triage` reads the JSON reports of Grype, Trivy, OSV-Scanner and Snyk, and the
  vulnerabilities in a CycloneDX SBOM. In any other file, every CVE and GHSA ID
  counts, also those that are only mentioned.
- It lists findings that are exploited now or in CISA KEV, and counts the others.
  `--label`, `--exploited`, `--kev` and `--rating` replace that choice, and `--all`
  lists every finding that cve.cat has a signal for.
- A finding without a signal is not harmless. A few have only a GHSA ID that
  cve.cat knows by a CVE ID; the output counts them.
- `scan --sbom` follows the same rules as a scan of a machine. It uses the source
  package of distribution packages if the SBOM has it, as Syft's do.

### Changes and scheduled jobs

`cvecat changes` lists vulnerabilities that got worse: added to CISA KEV, used in
ransomware campaigns, a higher risk label, a jump in EPSS or in the risk score.
cve.cat keeps 30 days of them.

```sh
cvecat changes --kind kev,tier --since 7d
cvecat changes --vendor microsoft,cisco --exploited
cvecat changes --exploited --cursor ~/cvecat-job.json   # only what is new since the last run
```

With `--cursor FILE`, each change is listed once over all runs:

- The first run makes the file, and lists what `--since` says (7 days).
- Text output is empty when nothing is new, so cron sends no mail.
- The file is only updated after the output is written, and not if cve.cat could
  not be reached. After a failure, a change may be listed twice, but none is lost.
- Changes that a filter leaves out count as seen. Use one file per job, and a new
  one if you change the filters.
- After a pause of over 30 days, a warning says that changes were missed.
- Do not keep the file in the temporary folder, which is emptied at a restart.

`cvecat vendor NAME` shows the newest 30 entries for one vendor, and `cvecat
digest` the weekly digest.

### Pulse

[Pulse](https://cve.cat/pulse/) measures exploitation and severity over all
records: what was newly reported exploited and by whom first, how long
exploitation takes, risk by vendor. `cvecat pulse` lists its metrics, and
`cvecat pulse METRIC` shows one. Add `--about` for how it is measured and what
its columns are.

```sh
cvecat pulse exploited_30d --from 7d --where "label>=Active"
cvecat pulse exploited_90d --where "vendor~fortinet" --output fortinet.csv
cvecat pulse exploited_30d --where "cisa_kev=" --where "risk_score>=50"   # not in CISA KEV
cvecat pulse firehose --join exploited_weekly --output weekly.csv
cvecat pulse exploited_30d --join signals,summaries \
    --columns cve,signals.epss,summaries.headline --sort signals.epss
```

- **`--where` needs quotes**, because `>` and `<` mean something to the shell. The
  comparisons are `=`, `!=`, `>`, `>=`, `<`, `<=`, `~` (contains) and `!~`. Risk
  labels and ratings compare by urgency, and dates also take `7d`. A row without
  a value is never above or below anything; `"cisa_kev="` finds those.
- **`--from` and `--to`** look at when a row is of: the day of the first report of
  exploitation, or the first day of a week, month or quarter. `--date published`
  picks another column.
- **`--join` adds columns, never rows.** It takes metrics that share a column such as
  `cve`, `week`, `vendor` or `cna`, and, for lists of vulnerabilities, `signals`,
  `summaries` and `changes`. Text output says how many rows found a match.
  Vendors match by exact name only, and many differ between metrics.
- **Text shows the columns that fit** and names the others. CSV and JSON have all of
  them. `--output` writes a file only when the result is complete, and avoids the
  changes that `>` makes to encodings in older versions of PowerShell.

Results go to stdout; warnings and errors go to stderr. Exit codes:

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | something was found or listed, and `--fail` was given |
| 2 | the command line is wrong |
| 3 | cve.cat could not be reached or asked, and no recent copy is cached: there is no answer, which is not good news |
| 4 | cve.cat has no record of an ID, or no such vendor or digest |
| 5 | something else failed |

### Completion in your shell

With this, Tab completes commands, flags and their values: risk labels, Pulse
metrics and their columns, vendors, the weeks of the digest, and CVE IDs.

```sh
# fish
cvecat completion fish > ~/.config/fish/completions/cvecat.fish

# zsh: into a folder of your $fpath, before compinit runs ...
cvecat completion zsh > ~/.zfunc/_cvecat
# ... or in ~/.zshrc, after compinit
source <(cvecat completion zsh)

# bash: in ~/.bashrc
source <(cvecat completion bash)
```

`cvecat` must be in a folder of your `PATH`. Tab never makes a request: names from
cve.cat are completed once another command has downloaded their list, such as
`cvecat pulse` or `cvecat vendor`. IDs are offered from their third character on.

## Reading the answers

- **Risk** (0 to 100) and its label say how much exploitation is known or
  expected. **Widespread** and **Active**: it is going on now. **Confirmed**: it
  happened, with no sign of it lately. **Reported**: public reports only, often a
  single one. See [the method](https://cve.cat/about/#risk).
- **cve.cat rating** is a reviewer's judgment, given in a reviewed summary. It is
  not CVSS, and is often lower.
- **EPSS** is FIRST's estimate of the chance of exploitation in 30 days.

Summaries are drafted with an AI model and reviewed by a person before
publication. They can still be wrong: check the vendor's advisory before acting.

Text output counts public exploit code but does not link it. JSON output is
cve.cat's own file, links included.

## Certificates

`cvecat` only talks to `https://cve.cat`, and checks its certificate against one
list of authorities, chosen before it connects:

1. **Your system's**, wherever there is one: the CA files on Linux, the system's
   own verification on Windows and macOS. Your internal authorities, and any you
   removed, count. `SSL_CERT_FILE` and `SSL_CERT_DIR` name another list.
2. **A list built into the binary**, only if the system has none, as in most slim
   container images. It is Mozilla's, as packaged by the Go team in
   [golang.org/x/crypto/x509roots](https://pkg.go.dev/golang.org/x/crypto/x509roots/fallback).
   It is as old as your `cvecat`, so keep that up to date.

`--no-bundled-certs`, on any command that connects, rules out the second: a system
without certificates is then an error.

A certificate that is not accepted ends the command at once with exit code 3.
`cvecat` never tries the other list, does not retry, and does not fall back to an
older cached copy. A copy less than five minutes old needs no connection, so no
check is made. `cvecat status` says which list is in use, and
`go version -m cvecat` shows the version of the built-in one.

## Limits on lookups

cve.cat blocks an address for an hour or more when it asks for many pages that do
not exist. So after **10 IDs that were not found in 10 minutes**, `show` stops
looking up IDs it cannot confirm exist, says so, and exits with code 3 until the
10 minutes have passed. IDs in cve.cat's lists of summaries and of exploited or
likely exploited vulnerabilities still work.

- The count is per user and cache folder, over all runs. Jobs that share a folder
  share the count; machines behind one address do not, but cve.cat sees them as
  one.
- An ID that was not found is not asked for again for an hour, so a CVE published
  in that hour shows up late.
- The limit cannot be changed yet. To check a list of IDs that may hold many
  unknown ones, search instead: that never asks for a page that may not exist.

## The cache

Downloaded files are kept in a folder of your own in the system's temporary
folder: `/tmp/cvecat-<user ID>` on Linux, `$TMPDIR/cvecat-<user ID>` on macOS,
`%TEMP%\cvecat` on Windows. Set `CVECAT_CACHE_DIR` to keep them elsewhere.
Deleting the folder is safe.

- A file is asked for again after five minutes at the earliest, and downloaded
  only if it changed.
- If cve.cat cannot be reached, a copy checked in the last 48 hours is used, with
  a warning on stderr. The exit code does not show it.

`show` asks cve.cat for the IDs you name, so its server sees them. `search`,
`check`, `scan`, `triage`, `changes` and `pulse` run on your machine: the server
sees which lists and metrics were downloaded, not what you searched for or which
software you have. `vendor` and `digest` download the file you name.
Requests name this program and its version, and nothing about you.

## Build

You need Go 1.27 or later.

```sh
make build                # writes bin/cvecat
make test
make -j3 cross            # everything releases are built for, in dist/
make -j3 release          # the same as archives, in dist/release/ (Linux only)
```

For another system, name it: `GOOS=windows GOARCH=386 go build ./cmd/cvecat` for
32-bit Windows, `GOOS=darwin GOARCH=amd64` for Intel Macs. These are not tested.

Without make (on Windows, for example): `go build ./cmd/cvecat`.

## Data and licence

The code is MIT licensed; see [LICENSE](LICENSE). The binary contains the works in
[THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES). The data is not part of it:
cve.cat's summaries and ratings are CC BY 4.0, and the sources behind the rest
keep [their own terms](https://cve.cat/terms/#license). Credit cve.cat when you
reuse it, and keep the "VulnCheck KEV" name where it appears.
