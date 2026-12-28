# Crusher

Crusher generates statistics from raw events.

## Requirements

- The first REview that accepts protocol 0.74.0, or a later one. Install it
  before Crusher: an earlier REview refuses the connection.
- Giganto 0.46.x (0.46.0 or higher within this minor version)

## Usage

You can run Crusher by invoking the following command:

```sh
crusher \
 --cert <CERT_PATH> \
 --key <KEY_PATH> \
 --ca-certs <CA_CERTS_PATH> \
 <SERVER_NAME>@<SERVER_IP>:<SERVER_PORT>
```

To run Crusher with a local configuration file, with multiple CA certificates:

```sh
crusher \
 -c <CONFIG_PATH> \
 --cert <CERT_PATH> \
 --key <KEY_PATH> \
 --ca-certs <CA_CERTS_PATH1>[,<CA_CERTS_PATH2>,...] \
 <SERVER_NAME>@<SERVER_IP>:<SERVER_PORT>
```

## Arguments

- `<CONFIG_PATH>`: Path to the TOML configuration file (optional).
  - If provided, Crusher runs in local mode, ignoring configuration updates from
    the manager server.
  - If omitted, Crusher runs in remote mode, with its configuration managed by
    the manager server.
- `<CERT_PATH>`: Path to the certificate file (**required**).
- `<KEY_PATH>`: Path to the private key file (**required**).
- `<CA_CERTS_PATH>`: Path to the CA certificates file (**required**). Multiple
  values can be provided as a comma-separated list.
- `<SERVER_NAME>`: Name of the manager server. This must match with the DNS name
  in the certificate (**required**).
- `<SERVER_IP>:<SERVER_PORT>`: The IP address and port number of the manager
  server (**required**).

## Example

- Remote mode

```sh
crusher \
 --cert path/to/cert.pem \
 --key path/to/key.pem \
 --ca-certs path/to/ca_cert.pem \
 manager@10.0.0.1:38390
```

- Local mode

```sh
crusher \
 -c path/to/config.toml \
 --cert path/to/cert.pem \
 --key path/to/key.pem \
 --ca-certs path/to/ca_cert.pem \
 manager@10.0.0.1:38390
```

## Configuration

In the configuration file, you can specify the following options:

<!-- markdownlint-disable MD013 -->

| Field                      | Description                                                                                     | Required | Default |
| -------------------------- | ----------------------------------------------------------------------------------------------- | -------- | ------- |
| `giganto_name`             | Name of the Giganto server                                                                      | Yes      | -       |
| `giganto_ingest_srv_addr`  | Giganto's ingest IP address and port number                                                     | Yes      | -       |
| `giganto_publish_srv_addr` | Giganto's publish IP address and port number                                                    | Yes      | -       |
| `last_timestamp_data`      | JSON file that stores each time-series generation policy's resume position and write generation | Yes      | -       |

<!-- markdownlint-enable MD013 -->

- `giganto_name`, `giganto_publish_srv_addr`, and `giganto_ingest_srv_addr`
  are required.
- `giganto_name`: This must match with the DNS name in the certificate.
- `last_timestamp_data`: for each policy ID, an object with `timestamp`, the
  start of the last acknowledged window in Unix nanoseconds, where the policy
  resumes, and `generation`, the write generation of the policy's latest
  stream request in Unix milliseconds, which a grouped policy's rows carry.
  Deleting a policy removes its `timestamp` and keeps its `generation`. Only
  crusher writes this file: do not edit it by hand. A file in the form an
  earlier crusher wrote is rejected at startup.
- Logging: crusher writes its log to standard output; `RUST_LOG` sets the level
  (default `info`); when standard output or standard error is connected to the
  systemd journal (`JOURNAL_STREAM`), each event is one line starting with its
  syslog priority (`<3>` error, `<4>` warning, `<6>` info, `<7>` debug and
  trace), without a timestamp or colour codes, line breaks inside an event
  written as `\n`, and a panic is logged as one error entry; elsewhere colour
  codes are written only to a terminal. `log_path` was removed, and a
  configuration naming it is refused.

## Configuration Examples

```toml
giganto_name = "my-giganto"
giganto_ingest_srv_addr = "127.0.0.1:38370"
giganto_publish_srv_addr = "127.0.0.1:38371"
last_timestamp_data = "path/to/time_data.json"
```

## Documentation

- Manual entry point: [`docs/en/index.md`](docs/en/index.md) (English)
- 매뉴얼 시작점: [`docs/ko/index.md`](docs/ko/index.md) (한국어)

Build locally:

```bash
brew install python gh
python3 -m venv .venv
# zsh/bash:
source .venv/bin/activate
# fish:
source .venv/bin/activate.fish
pip install mkdocs-material mkdocs-static-i18n mkdocs-with-pdf PyYAML
./scripts/fetch-theme.sh
mkdocs serve -a 127.0.0.1:8000 --livereload --dirtyreload
```

Command notes:

- `brew install python gh`: installs Python and GitHub CLI (one-time per
  machine). `gh` is required to fetch the shared docs theme.
- `python3 -m venv .venv`: creates a local virtualenv for this repo.
- `source .venv/bin/activate`: activates the virtualenv for the current shell.
- `pip install ...`: installs MkDocs tooling into the virtualenv.
- Run the `pip install ...` step once after creating the virtualenv (per clone).
- `./scripts/fetch-theme.sh`: fetches the shared docs theme from
  [aicers/docs-theme](https://github.com/aicers/docs-theme). The version and
  template are declared in `docs/theme.toml`. Subsequent runs skip the download
  if the installed version already matches.
- `mkdocs serve -a 127.0.0.1:8000 --livereload --dirtyreload`: runs a local docs
  server.
- `mkdocs build`: builds static files into `site/`.

### PDF Generation

Native dependencies (macOS):

```bash
brew install cairo pango gdk-pixbuf libffi
```

Build a PDF manual:

```bash
./scripts/build-docs-pdf.sh en|ko
```

The script produces `site/pdf/crusher-manual.{locale}.pdf`.

## Copyright

- Copyright 2023-2026 ClumL Inc.
