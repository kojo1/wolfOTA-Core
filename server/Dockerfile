# wolfOTA-Core EST server (globalsign/est + attestation evidence appraisal)
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY verify ./verify
COPY est ./est
RUN CGO_ENABLED=0 go build -o /estserver ./est

FROM debian:trixie-slim
COPY --from=build /estserver /usr/local/bin/estserver
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/estserver"]
