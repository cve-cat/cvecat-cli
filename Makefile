# Builds and tests cvecat. Everything also works with plain go commands, for
# systems without make; see the README.

# CGO_ENABLED=0 makes a static binary that runs on any distribution, in a
# bare container included.
export CGO_ENABLED = 0

# What releases are built for, as <GOOS>-<GOARCH>. 386 and arm are 32-bit, which
# many Linux systems still are. For anything else, build from source.
PLATFORMS = linux-386 linux-amd64 linux-arm linux-arm64 darwin-arm64 windows-amd64

# For linux-arm only: ARMv6 with floating point, so that the first Raspberry Pi
# and the Zero can run it too. ARMv7 and later run it as well.
export GOARM = 6

# None of these are files, so make must not skip one because a file has its name.
.PHONY: build test cross version release $(PLATFORMS)

# This machine's binary, in bin/. -trimpath keeps local folder names out of it.
build:
	go build -trimpath -o bin/ ./cmd/cvecat

# No test needs the network: each runs a fake cve.cat of its own.
test:
	go vet ./...
	go test ./...

# One binary per platform, in dist/<os>-<arch>/. "make -j3 cross" is faster.
cross: $(PLATFORMS)

# $@ is the platform being built; word 1 of it is the system, word 2 the processor.
$(PLATFORMS):
	mkdir -p dist/$@
	GOOS=$(word 1,$(subst -, ,$@)) GOARCH=$(word 2,$(subst -, ,$@)) go build -trimpath -o dist/$@/ ./cmd/cvecat

# The version comes from the source, so that it is in one place only.
VERSION = $(shell sed -n 's/^const Version = "\(.*\)"$$/\1/p' internal/cli/version.go)
version:
	@echo $(VERSION)

# What users download, in dist/release/: an archive per platform, and SHA256SUMS.
# The licenses require that their texts come with the binary. Files get the time of
# the commit and no owner, so that the same source and the same Go version make the
# same archives. Note: needs GNU tar and zip, so Linux.
release: cross
	rm -rf dist/release dist/pack
	mkdir -p dist/release dist/pack
	set -e; stamp=$$(git log -1 --format=@%ct); for p in $(PLATFORMS); do \
		name=cvecat-$(VERSION)-$$p; mkdir dist/pack/$$name; \
		cp dist/$$p/cvecat dist/pack/$$name/ 2>/dev/null || cp dist/$$p/cvecat.exe dist/pack/$$name/; \
		cp LICENSE THIRD-PARTY-LICENSES README.md dist/pack/$$name/; \
		chmod 755 dist/pack/$$name dist/pack/$$name/cvecat*; \
		chmod 644 dist/pack/$$name/LICENSE dist/pack/$$name/THIRD-PARTY-LICENSES dist/pack/$$name/README.md; \
		TZ=UTC touch -d $$stamp dist/pack/$$name/* dist/pack/$$name; \
		case $$p in \
		windows-*) (cd dist/pack; TZ=UTC zip -qrX ../release/$$name.zip $$name) ;; \
		*) tar -C dist/pack --sort=name --owner=0 --group=0 --numeric-owner -cf - $$name | \
			gzip -9n > dist/release/$$name.tar.gz ;; \
		esac; \
	done
	cd dist/release && sha256sum cvecat-* > SHA256SUMS
