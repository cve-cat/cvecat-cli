# cvecat-cli

A command-line client for [cve.cat](https://cve.cat/)'s public vulnerability
data. It is one self-contained binary, with no runtime to install.

This is an early build: it prints its version, and nothing else yet.

## Build

You need Go 1.27 or later.

```sh
make build                # writes bin/cvecat-cli
./bin/cvecat-cli version
```

Without make (on Windows, for example): `go build .`

`make test` runs the checks. `make cross` builds for Linux, macOS and Windows,
on amd64 and arm64, into `dist/`.
