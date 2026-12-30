# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.18.0](https://github.com/aicers/crusher/compare/0.17.0...0.18.0) - 2026-12-30

### Fixed

- answer a configuration change notice before reloading ([#500](https://github.com/aicers/crusher/pull/500))
- count FTP and NFS connections at their first part ([#497](https://github.com/aicers/crusher/pull/497))

### Other

- *(deps)* update Cargo.lock ([#502](https://github.com/aicers/crusher/pull/502))
- [**breaking**] verify SMB and DCE/RPC event counts ([#498](https://github.com/aicers/crusher/pull/498))

## [0.17.0](https://github.com/aicers/crusher/compare/0.16.0...0.17.0) - 2026-12-29

### Added

- [**breaking**] require Giganto 0.46.0 ([#494](https://github.com/aicers/crusher/pull/494))
- [**breaking**] count time series by customer network ([#487](https://github.com/aicers/crusher/pull/487))

## [0.16.0](https://github.com/aicers/crusher/compare/0.15.0...0.16.0) - 2026-12-25

### Added

- [**breaking**] leave out records from times when a sensor belonged to another customer ([#486](https://github.com/aicers/crusher/pull/486))
- [**breaking**] count only the records of a time series policy's site ([#479](https://github.com/aicers/crusher/pull/479))

### Other

- *(deps)* update Cargo.lock ([#491](https://github.com/aicers/crusher/pull/491))
- name the protocol a REview must accept, not a guessed version ([#489](https://github.com/aicers/crusher/pull/489))

## [0.15.0](https://github.com/aicers/crusher/compare/0.14.0...0.15.0) - 2026-12-25

### Added

- [**breaking**] require Giganto 0.42.0 and its new network record format ([#472](https://github.com/aicers/crusher/pull/472))

### Fixed

- retry when Giganto disappears without closing the connection during the version handshake ([#477](https://github.com/aicers/crusher/pull/477))
- retry when Giganto closes the connection during the version handshake ([#475](https://github.com/aicers/crusher/pull/475))
- support larger Giganto QUIC handshakes ([#467](https://github.com/aicers/crusher/pull/467))

### Other

- *(deps)* update Cargo.lock ([#481](https://github.com/aicers/crusher/pull/481))
- update shared instruction blocks to 0.7.4 ([#471](https://github.com/aicers/crusher/pull/471))

## [0.14.0](https://github.com/aicers/crusher/compare/0.13.0...0.14.0) - 2026-12-11

### Added

- [**breaking**] require Giganto 0.40.0 and its new record formats ([#459](https://github.com/aicers/crusher/pull/459))
- [**breaking**] require X25519MLKEM768 over TLS 1.3 for component connections ([#457](https://github.com/aicers/crusher/pull/457))
- [**breaking**] announce protocol 0.54.0 to the Manager and retry crusher-side TLS failures ([#450](https://github.com/aicers/crusher/pull/450))

### Other

- *(deps)* update Cargo.lock ([#463](https://github.com/aicers/crusher/pull/463))
- *(deps)* update Cargo.lock to clear serde_json advisories ([#461](https://github.com/aicers/crusher/pull/461))
- update shared instruction blocks to 0.7.0 ([#458](https://github.com/aicers/crusher/pull/458))
- update shared instruction blocks to 0.6.6 ([#454](https://github.com/aicers/crusher/pull/454))

## [0.13.0](https://github.com/aicers/crusher/compare/0.12.4...0.13.0) - 2026-11-28

### Added

- [**breaking**] mark completed windows and write generations for per-IP series ([#443](https://github.com/aicers/crusher/pull/443))
- split grouped policies into one time series per internal IP ([#441](https://github.com/aicers/crusher/pull/441))
- [**breaking**] run policies over all their sensors and close windows by event time ([#440](https://github.com/aicers/crusher/pull/440))
- [**breaking**] follow the time-series generation policy schema ([#438](https://github.com/aicers/crusher/pull/438))

### Fixed

- [**breaking**] announce version 0.39.0 so Giganto 0.39.0 accepts the connection ([#448](https://github.com/aicers/crusher/pull/448))

### Other

- *(deps)* update Cargo.lock before the 0.13.0 release ([#452](https://github.com/aicers/crusher/pull/452))
- close empty per-IP windows by the idle rule after replay end ([#446](https://github.com/aicers/crusher/pull/446))
- cover grouped IP rows sharing one ingest stream in series-id order ([#444](https://github.com/aicers/crusher/pull/444))
- *(deps)* [**breaking**] bump giganto-client to 0.30.0 ([#439](https://github.com/aicers/crusher/pull/439))
- update shared instruction blocks to 0.6.4 ([#430](https://github.com/aicers/crusher/pull/430))
- update shared instruction blocks to 0.6.3 ([#429](https://github.com/aicers/crusher/pull/429))
- automate releases with release-plz
- Run CI on pull requests into any branch ([#421](https://github.com/aicers/crusher/pull/421))

## [0.12.4] - 2026-11-14

### Security

- Updated `arrow-data` to 57.3.2, through review-protocol 0.26.0 and
  structured 0.17.0, fixing RUSTSEC-2026-0442, an out-of-bounds read on
  RunEndEncoded arrays. structured 0.17.0 also replaces `statistical`, so the
  unmaintained `rand_os` (RUSTSEC-2025-0124) is no longer built in.

## [0.12.3] - 2026-11-02

### Changed

- Crusher is built with giganto-client 0.29.1, its release tag, instead of an
  untagged revision of the same code. Behavior is unchanged. This change
  shipped in 0.12.2, whose changelog section was left empty.

## [0.12.2] - 2026-11-02

## [0.12.1] - 2026-10-31

### Changed

- Crusher offers the hybrid post-quantum key exchange X25519MLKEM768 first on
  its connections to the Central Manager and Giganto, so they negotiate it
  instead of X25519. A Central Manager or Giganto that does not support it still
  accepts the connection over X25519, without an extra round trip.

### Security

- Updated `quinn-proto` to 0.11.19, fixing RUSTSEC-2026-0338,
  RUSTSEC-2026-0339, RUSTSEC-2026-0340, RUSTSEC-2026-0341 and
  RUSTSEC-2026-0342, and `webpki-root-certs` to 1.0.11, fixing
  RUSTSEC-2026-0383.

## [0.12.0] - 2026-10-28

### Changed

- **Breaking.** Requires REview 0.65.0 or later, which delivers each Crusher
  only the sampling policies assigned to it, as a complete list. Each list
  received from the Central Manager replaces the active policies: a policy
  absent from it stops producing, and an empty list stops every policy. A
  stopped policy keeps its saved position, so if it is assigned again it
  resumes from its last written window. A policy whose settings changed
  under the same ID starts over from the beginning instead of resuming.
  Policies without a sensor are skipped with a warning.
- Crusher requests its sampling policies from the Central Manager on every new
  connection, not only when it starts or reloads, so changes made while it was
  disconnected take effect when it reconnects. A failed request keeps the
  current policies and is retried.
- While the Central Manager has no configuration for this instance, as before
  the instance is configured (`… unregistered`), Crusher logs
  `Waiting for a configuration from the Manager: <reason>` as a warning instead
  of an error before it waits in idle mode.

### Fixed

- A new policy no longer writes an all-zero series dated 1970-01-01 as its
  first window, and a restart or reconnect no longer writes an all-zero series
  for a window without events. A window without events is never written;
  instead, a restart or reconnect writes the last written window once more,
  rebuilt from the events the Data Store holds.
- The last window of a source that falls silent is written, at most about 15
  minutes after the window's end, instead of only when an event of a later
  window arrives.
- An event in the first second of a window is counted in that window, not in
  the first slot of the window before it.
- An event that arrives after its window was written, such as one in a late
  Sensor batch or one sent again after a reconnect, is counted in its own
  window, which is written again, or dropped with a warning if it is older than
  the last written window. It was counted in whichever window was open.
- A policy's source and destination address filters apply to live events as
  well, not only to the stored events replayed when its stream starts.

## [0.11.0] - 2026-10-26

### Changed

- When its standard output or standard error is connected to the systemd
  journal, Crusher writes each log event as one line that starts with the
  event's syslog priority, so the journal stores warnings and errors at their
  own priority, without a timestamp or colour codes and with line breaks
  inside an event written as `\n`; a panic is logged as one error entry.
  Messages printed before logging started are now log events. Elsewhere the
  output is unchanged, except that colour codes are written only to a
  terminal.

### Removed

- Crusher no longer handles reboot, shutdown, resource-usage or process-list
  requests from the Central Manager. The Host Agent handles reboot, shutdown
  and resource usage.
- **Breaking.** The `log_path` option. Crusher always logs to standard output;
  a local configuration naming it is refused at startup, and a configuration
  from the Central Manager naming it is refused, leaving Crusher idle until
  the next configuration update.

## [0.10.0] - 2026-10-02

### Added

- Added `rev` support in `scripts/fetch-theme.sh` so maintainers can fetch an
  unreleased `docs-theme` commit for local testing, with `version` and `rev`
  treated as mutually exclusive source selectors in `docs/theme.toml`.
- Added cooperative `SIGINT` and `SIGTERM` shutdown, including idle-mode
  handling, bounded draining of accepted work, and joining of top-level tasks.
  If draining cannot complete, Crusher exits with an error instead of starting
  a new run generation.

### Changed

- Changed `REQUIRED_MANAGER_VERSION` to 0.49.0.
- Made `giganto_name` required and removed the fallback that used the Giganto
  address IP as the TLS server name.

## [0.9.0] - 2026-06-19

### Added

- Added bilingual (English/Korean) user manual page skeletons covering Overview,
  Prerequisites, Configuration, Operations, and Troubleshooting, and registered
  them with the i18n nav(including Korean nav translations) in `mkdocs.yml`.

### Changed

- Align the default stdout and file logging levels to INFO when
  `RUST_LOG` is not set.
- Removed `chrono` from the application crate, including the test helpers.
  Time series timestamps are now handled as plain `i64` values, and the test
  helpers now use fixed integer timestamps and `time`-based date parsing.
- Changed `REQUIRED_GIGANTO_VERSION` to 0.28.0.

## [0.8.0] - 2026-05-05

### Added

- Set up MkDocs documentation skeleton with the shared
  `aicers/docs-theme`, i18n support (EN/KR), PDF generation,
  build scripts, and CI workflow.
- On startup, previously registered `sampling_policy` entries
  are now automatically synchronized from the Manager using
  `get_sampling_policy_list`, allowing data collection to
  resume after a restart.
- `SIGHUP` now reloads the Giganto TLS material without restarting the process,
  so rotated certificates take effect on the next remote-mode rerun. Failed
  reloads keep the last-known-good endpoint.
- `SIGHUP` also refreshes the manager/control TLS bytes in place, so the
  next reconnect presents the rotated client certificate without tearing
  down the active manager/control connection. The underlying
  `review_protocol::client::Connection` is now held behind a shared
  handle that survives the internal `run()` shutdown/respawn driven by
  the reload signal, so the manager/control session stays established
  across a SIGHUP. Failed reloads keep the last-known-good bytes.

### Changed

- Changed how `giganto_name`, `giganto_publish_srv_addr`, and
  `giganto_ingest_srv_addr` are handled. All three fields no
  longer have default values. `giganto_name` is optional;
  `giganto_publish_srv_addr` and `giganto_ingest_srv_addr` are
  required. If `giganto_name` is provided it is used for the
  Giganto connection; otherwise the IP from the addresses is
  used only when both point to the same IP. If the IPs differ
  and `giganto_name` is absent, a configuration error is
  returned.
- Updated `review-protocol` dependency to version 0.18.1.
- Changed `REQUIRED_GIGANTO_VERSION` to 0.27.0.
- Changed `REQUIRED_MANAGER_VERSION` to 0.48.0.

### Fixed

- Automatically create `last_timestamp_data` file with an empty
  JSON object (`{}`) on startup when it does not exist, so
  fresh deployments no longer require manual file creation.
- Replaced `process::exit` calls in `request` and `subscribe`
  modules with proper error propagation (`bail!`). Previously,
  invalid peer certificate errors triggered `process::exit(0)`,
  which could terminate the entire test harness during
  `cargo test`, causing intermittent missing test coverage.
- Used `biased` selection in the request handler's `run()` loop
  so the shutdown branch is checked first, preventing a race
  where `handle_incoming` could be entered before a pending
  shutdown notification is observed.

## [0.7.1] - 2026-02-11

### Fixed

- Fixed `to_ca_certs()` to load all certificates from CA bundle files.
  Previously, only the first certificate was loaded from each file.

### Changed

- Updated `REQUIRED_MANAGER_VERSION` to "0.47.0" for manager compatibility.

## [0.7.0] - 2025-12-04

### Changed

- Updated `giganto-client` dependency to version `0.25.0`, adding support for
  type‑driven stream requests. Replaced `NodeType`‑based handling with the
  `StreamRequestPayload` enum for improved API consistency. This update also
  introduces a `start_time` field across all protocol event structures.
- Updated `roxy` dependency to version 0.5.1 with new `ResourceUsage` struct
  fields: `disk_used_bytes` and `disk_available_bytes`.
- Updated `review-protocol` dependency to version 0.15.0.
- Changed `REQUIRED_GIGANTO_VERSION` to 0.26.0.
- Changed `REQUIRED_MANAGER_VERSION` to 0.46.0.

## [0.6.4] - 2025-07-16

### Changed

- Updated the roxy library dependency to 0.4.0 to support accurate measurement
  of disk usage at the correct data store path.

## [0.6.3] - 2025-05-26

### Fixed

- Fixed bugs where the connections to the manager and data-store were not
  re-established after either application was restarted.

### Changed

- Replaced the `log_dir` configuration option with `log_path`. The `log_path`
  option requires a full file path, including the filename. In addition, the
  `LOG_FILENAME` environment variable has been removed.

## [0.6.2] - 2025-04-08

### Fixed

- Fixed the issue where the connection to the manager server was re-established
  for each request instead of being reused. This caused unexpected behavior
  where the node status was not updated on the manager server. The manager
  server sends two consecutive requests (resource and ping) to check the node status.
  If Crusher disconnects after handling the first request, the subsequent
  request (ping, in this case) is not processed properly.

## [0.6.1] - 2025-03-14

### Changed

- Changed the format of the `--ca-certs` CLI argument for multiple values from
  `--ca-certs <PATH1> --ca-certs <PATH2>` to `--ca-certs <PATH1>[,<PATH2>,...]`.
- Renamed the log file from crusher.log to time_series_generator.log.

## [0.6.0] - 2025-02-20

### Changed

- Changed `REQUIRED_MANAGER_VERSION` to 0.42.0.
- Updated review-protocol to version 0.9.0.
  - Send the agent status to the manager.
  - Updated the signatures of `sampling_policy_list`, `delete_sampling_policy`.
  - Replaced the `RequestedPolicy`, `Policy` structs with the `SamplingPolicy`.
- Updated giganto-client to version 0.22.0.

### Removed

- Removed default configuration file: /usr/local/aice/conf/crusher.toml
  - If a configuration file is not specified in the CLI argument, Crusher runs
    in remote mode.

## [0.5.0] - 2024-11-26

### Changed

- Configuration options required for establishing a connection with the central
  management server must be specified directly via command-line interface. The
  following options and arguments are required:
  - `--cert`: Specifies the certificate file for the current module.
  - `--key`: Specifies the private key file for the certificate.
  - `--ca-certs`: Specifies the CA certificate files. Multiple CA certificates
    can be provided by using this option multiple times.
  - The Manager server's name and address must be provided as a command-line
    argument in the format `<server_name>@<server_ip>:<server_port>`.
- The configuration file, previously provided as a positional command-line
  argument, must now be specified using the `-c` option. This change allows for
  additional command-line arguments to be used alongside the configuration file.
  However, providing a local configuration file is optional.
- If `log_dir` is not specified in the configuration file or the log file cannot
  be created, logs will be printed to stdout.
- Changed `source` to `sensor`, which is a more appropriate term for the name of
  the device that sensed/captured the raw event.
- Changed `REQUIRED_GIGANTO_VERSION` to 0.23.0.

### Removed

- Removed cert, key, ca_certs, review_name and review_rpc_srv_addr from the
  configuration file; now mandatory via CLI.
- Removed OS-specific configuration directory.
  - Linux: $HOME/.config/crusher/config.toml
  - macOS: $HOME/Library/Application Support/com.cluml.crusher/config.toml

## [0.4.1] - 2024-10-04

### Changed

- Correct how to refer to other required modules in the code.
  - Changed `REVIEW_PROTOCOL_VERSION` to `REQUIRED_MANAGER_VERSION`.
  - Used `REQUIRED_GIGANTO_VERSION` instead of names that include `INGEST` or `PUBLISH`.
- Changed `REQUIRED_MANAGER_VERSION` to 0.39.0.
- Updated review-protocol to version 0.7.0.
  - As `get_config` was removed from `review-protocol::request::handler`,
    Removed the `get_config` related code from the crusher.

## [0.4.0] - 2024-09-27

### Added

- Support `shutdown`, `reload_config` via oinq.
- Added a `Certs` to store commonly used certificate information.

### Changed

- Applied code import ordering by `StdExternalCrate`. From now on, all code is
  expected to be formatted using
  `cargo fmt -- --config group_imports=StdExternalCrate`.
- Changed CrusherConfig with oinq `Config`.
- Modified logging behavior for debug and release builds
- Changed logs to stdout and file
- Changed configuration fields name.
  - `roots` to `ca_certs`. It also introduces support for multiple CA certificates.
  - `giganto_ingest_address` to `giganto_ingest_srv_addr`.
  - `giganto_publish_address` to `giganto_publish_srv_addr`.
  - `review_address` to `review_rpc_srv_addr`.
- Updated giganto-client to version 0.20.0. Updating to this version results in
  the following changes.
  - Updated the version of quinn, rustls from 0.10, 0.21 to 0.11, 0.23. With the
    update to this version, the usage of the quinn and rustls crates has
    changed, so code affected by the update has also been modified.
  - Updated the protocol version of the REview and Giganto.
    - Changed `REVIEW_PROTOCOL_VERSION` to 0.38.0.
    - Changed `PUBLISH_PROTOCOL_VERSION` to 0.21.0.
    - Changed `INGEST_PROTOCOL_VERSION` to 0.21.0.
  - Added more network data type. (`Bootp`, `Dhcp`)
- Changed the form of timeseries sent to Giganto to `Vec<(i64,Vec<u8>)>`.
  Currently, Giganto has changed to send and receive a certain number of events
  at once to optimize sending and receiving large amounts of data. For
  timeseries, one event is generated per period, and it takes too long to
  collect and send a certain number of timeseries events, so it was changed to
  send only one event as a vector.
- Updated review-protocol to version 0.6.0.
  - Modified to use `ConnectionBuilder` to simplify the handling of connections
    with Central Manager.
  - As `set_config` was removed from `review-protocol::request::handler`,
    Removed the `set_config` related code from the crusher.

## [0.3.2] - 2024-01-25

### Changed

- Changed `REVIEW_PROTOCOL_VERSION` to 0.27.0.
- Changed `PUBLISH_PROTOCOL_VERSION` to 0.17.0.

## [0.3.1] - 2023-11-07

### Added

- Support remote control
- Send the list of processes to REview using oinq.
- Changed `RecordType` to `RawEventKind`, as the communication protocol type
  defined in giganto-client 0.15.1 is integrated.

## [0.3.0] - 2023-07-06

### Added

- Add more network data type. (`Mqtt`, `Ldap`, `Tls`, `Smb`, `Nfs`)

## [0.2.0] - 2023-05-19

### Added

- Add more network data type. (`Ftp`)
- Delete the policies by requested IDs.

### Changed

- Removes the `agent_id` provided in the config file. This value is provided by
  the CN in the certificate in the form of `agent_id@host_id`.
- Requires REview 0.23.x

## [0.1.0] - 2023-03-30

### Added

- Receive timeseries generation policy generated by the REview and convert it to
  a model.
- Request a network stream to Giganto's publish for each model.
- Send the generated timeseries to Giganto's ingest.
- Save the model's id and the last time the timeseries was sent to a file.

[0.12.4]: https://github.com/aicers/crusher/compare/0.12.3...0.12.4
[0.12.3]: https://github.com/aicers/crusher/compare/0.12.2...0.12.3
[0.12.2]: https://github.com/aicers/crusher/compare/0.12.1...0.12.2
[0.12.1]: https://github.com/aicers/crusher/compare/0.12.0...0.12.1
[0.12.0]: https://github.com/aicers/crusher/compare/0.11.0...0.12.0
[0.11.0]: https://github.com/aicers/crusher/compare/0.10.0...0.11.0
[0.10.0]: https://github.com/aicers/crusher/compare/0.9.0...0.10.0
[0.9.0]: https://github.com/aicers/crusher/compare/0.8.0...0.9.0
[0.8.0]: https://github.com/aicers/crusher/compare/0.7.1...0.8.0
[0.7.1]: https://github.com/aicers/crusher/compare/0.7.0...0.7.1
[0.7.0]: https://github.com/aicers/crusher/compare/0.6.4...0.7.0
[0.6.4]: https://github.com/aicers/crusher/compare/0.6.3...0.6.4
[0.6.3]: https://github.com/aicers/crusher/compare/0.6.2...0.6.3
[0.6.2]: https://github.com/aicers/crusher/compare/0.6.1...0.6.2
[0.6.1]: https://github.com/aicers/crusher/compare/0.6.0...0.6.1
[0.6.0]: https://github.com/aicers/crusher/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/crusher/compare/0.4.1...0.5.0
[0.4.1]: https://github.com/aicers/crusher/compare/0.4.0...0.4.1
[0.4.0]: https://github.com/aicers/crusher/compare/0.3.2...0.4.0
[0.3.2]: https://github.com/aicers/crusher/compare/0.3.1...0.3.2
[0.3.1]: https://github.com/aicers/crusher/compare/0.3.0...0.3.1
[0.3.0]: https://github.com/aicers/crusher/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/aicers/crusher/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/aicers/crusher/tree/0.1.0
