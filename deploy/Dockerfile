# Build from the repository root:  docker build -f deploy/Dockerfile -t yxorp:dev .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /yxorp ./cmd/yxorp

FROM scratch
COPY --from=build /yxorp /yxorp
USER 65532:65532
EXPOSE 9500
ENTRYPOINT ["/yxorp"]
CMD ["serve", "-config", "/etc/yxorp/yxorp.yml"]
