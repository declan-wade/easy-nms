VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: ui build test image dev clean

ui:
	cd web && npm ci --no-audit --no-fund && npm run build

build: ui
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/easy-nms ./cmd/easy-nms

test:
	go vet ./...
	go test ./...
	cd web && npm run typecheck

image:
	docker build --build-arg VERSION=$(VERSION) -t easy-nms:$(VERSION) .

# Run against a local VictoriaMetrics: docker run -d -p 8428:8428 victoriametrics/victoria-metrics
# and VictoriaLogs: docker run -d -p 9428:9428 victoriametrics/victoria-logs
dev:
	mkdir -p data && EASYNMS_DATA_DIR=./data EASYNMS_VM_URL=http://localhost:8428 EASYNMS_VL_URL=http://localhost:9428 EASYNMS_TRAP_LISTEN=:1162 ENCRYPTION_KEY=dev-only-key go run ./cmd/easy-nms

clean:
	rm -rf bin web/dist/assets web/dist/index.html
