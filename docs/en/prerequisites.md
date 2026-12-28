# Prerequisites

## Compatible Servers

- The first REview that accepts protocol 0.74.0, or a later one. Install it
  before Crusher: an earlier REview refuses the connection.
- Giganto 0.46.x (0.46.0 or higher within this minor version)

Both the Manager and Giganto must accept X25519MLKEM768 over TLS 1.3.
Crusher offers only this hybrid key-exchange group, with no classical fallback.

## Requirements

- `--cert`: Crusher certificate (PEM)
- `--key`: Crusher private key (PEM)
- `--ca-certs`: CA certificates for verifying the target server (PEM)
- Manager server address

## Additional Requirements for Local Configuration Mode

When the `-c` option is used, the following is additionally required:

- TOML configuration file
