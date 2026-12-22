# CGO_ENABLED=0 makes a static binary that runs on any distribution, in a
# bare container included.
export CGO_ENABLED = 0

PLATFORMS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: build test cross

build:
	go build -trimpath -o bin/ .

test:
	go vet ./...
	go test ./...

# One binary per platform, in dist/<os>-<arch>/.
cross:
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; echo "$$p"; \
		mkdir -p "dist/$$os-$$arch"; \
		GOOS=$$os GOARCH=$$arch go build -trimpath -o "dist/$$os-$$arch/" .; \
	done
