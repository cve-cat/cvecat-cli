## Install

Download the archive for your system below, and put the `cvecat` in it into a folder of your `PATH`. The [README](https://github.com/cve-cat/cvecat-cli/blob/vVERSION/README.md#install) says which archive is for which system.

## Not signed for Windows and macOS

The binaries do not have a publisher's signature yet. Windows and macOS can warn about them, and managed computers can block them. The README says [what to do](https://github.com/cve-cat/cvecat-cli/blob/vVERSION/README.md#unsigned-binaries). Verify the download first:

```sh
gh attestation verify cvecat-VERSION-linux-amd64.tar.gz --repo cve-cat/cvecat-cli
```
