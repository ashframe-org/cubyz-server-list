FROM golang:1.26.4 AS build

WORKDIR /source
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/ironite ./src

FROM debian:trixie-slim

RUN useradd --system --uid 10001 --no-create-home ironite
COPY --from=build /out/ironite /usr/local/bin/ironite
USER ironite
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/ironite"]
