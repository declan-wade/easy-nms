# syntax=docker/dockerfile:1

# ---- UI ----
FROM --platform=$BUILDPLATFORM node:25-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- binary ----
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/easy-nms ./cmd/easy-nms
RUN mkdir -p /out/data

# ---- runtime ----
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/easy-nms /easy-nms
COPY --from=build --chown=65532:65532 /out/data /data
ENV EASYNMS_DATA_DIR=/data
VOLUME /data
EXPOSE 8080/tcp 162/udp
EXPOSE 1514/udp 1514/tcp
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/easy-nms", "healthcheck"]
ENTRYPOINT ["/easy-nms"]
CMD ["serve"]
