# Prerequisites

## Compatible Servers

- REview 0.82.0 or higher
- Giganto 0.40.0 or higher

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
