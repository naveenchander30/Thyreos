# Build from the repository root:  docker build -f deploy/Dockerfile -t thyreos:dev .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /thyreos ./cmd/thyreos

FROM scratch
COPY --from=build /thyreos /thyreos
USER 65532:65532
EXPOSE 9500
ENTRYPOINT ["/thyreos"]
CMD ["serve", "-config", "/etc/thyreos/thyreos.yml"]
