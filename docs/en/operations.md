# Operations

## Execution Command

Crusher is started using the following command.

<!-- markdownlint-disable MD013 -->
```bash
crusher [-c <CONFIG_PATH>] --cert <CERT_PATH> --key <KEY_PATH> --ca-certs <CA1[,CA2,...]> <SERVER_NAME>@<SERVER_IP>:<SERVER_PORT>
```
<!-- markdownlint-enable MD013 -->

- `-c <CONFIG_PATH>`: TOML configuration file path (required for local mode)
- `--cert <CERT_PATH>`: Crusher certificate (PEM) (required)
- `--key <KEY_PATH>`: Crusher private key (PEM) (required)
- `--ca-certs <CA_CERT_PATH>[,...]`: CA certificates for verifying the target
  server (PEM) (required)
- `<SERVER_NAME>@<SERVER_IP>:<SERVER_PORT>`: Manager server address (required)

## Local Configuration Mode

```bash
crusher -c /path/to/crusher/config.toml \
  --cert /path/to/crusher/certs/cert.pem \
  --key /path/to/crusher/certs/key.pem \
  --ca-certs /path/to/crusher/certs/ca_cert.pem \
  manager@10.0.0.1:38390
```

## Remote Configuration Mode

```bash
crusher \
  --cert /path/to/crusher/cert.pem \
  --key /path/to/crusher/key.pem \
  --ca-certs /path/to/crusher/ca_cert.pem \
  manager@10.0.0.1:38390
```

In this mode, configuration is retrieved from the Manager server.

Until the Manager has a configuration for this instance, it refuses the
request with a reason such as `001.crusher unregistered`. Crusher logs this as
a warning, `Waiting for a configuration from the Manager: <reason>`, and waits
in idle mode. This is normal before the instance is configured: Crusher starts
as soon as the Manager sends its configuration.

When the Manager reports a changed configuration, Crusher answers the request
and then reloads. After a lost connection to the Manager, Crusher also asks for
the configuration again and reloads if it has changed. If that request fails, it
is repeated until the Manager answers.

## When a Window Is Written

Crusher writes a policy's time series one window (one period) at a time, once
every sensor of the policy has passed the window's end:

- A policy reads one stream from the Data Store for each of its sensors, and
  adds the events of all its sensors into the same windows. When a stream
  starts, the Data Store first replays the stored events from where the policy
  resumes, then marks the end of the replay, and then sends events as they
  arrive.
- A policy over FTP or NFS counts connections, each at the time of its first
  part, however many records the connection has. Later parts do not count, but
  still move their stream past a window. This applies to live and stored events
  alike.
- A sensor's stream passes a window once it delivers an event more than 900
  seconds after the window's end, whether it is replaying or not. Crusher
  waits 900 seconds past the end for a late Sensor batch and clock skew: a
  Sensor sends events in batches of up to 600 seconds.
- A quiet stream passes a window once its replay has ended, no event has
  arrived on it for 30 seconds, and the clock is at least 900 seconds past the
  window's end. On a quiet source, a window is thus written about 15 minutes
  after its end. A stream that is still replaying never passes a window this
  way, however long it is quiet: its replay has not caught up yet.
- A window is written once every stream of the policy has passed it. Until
  then, a stream that has not opened, or a stream that is still replaying and
  has not yet delivered an event past the window's end plus 900 seconds, holds
  the policy's windows open. While any stream of a policy has not opened or is
  still replaying, Crusher logs a warning every 10 minutes with the policy ID,
  the number of streams not yet opened, and the number of opened streams still
  replaying.
- Crusher builds the earliest window not yet written and the one after it at
  the same time. A stream that delivers an event further ahead, such as one
  replaying faster than the others, pauses until the others catch up. None of
  its events are lost. With windows shorter than 900 seconds, an event no more
  than 900 seconds past the end of the earliest window is counted at once
  instead of pausing its stream, since that stream has not yet passed that
  window. Up to 2 + 900 / window length (rounded down) windows are then built
  at once: 17 with 60-second windows.
- An event that arrives after its window was written, such as one in a late
  Sensor batch, corrects that window: Crusher writes it once more, replacing
  the earlier write. An event older than the last written window is dropped,
  and Crusher logs a warning with the number of events dropped.
- An ungrouped policy never writes a window without events: a reader sees a
  gap, not a row of zeros. A grouped policy writes a marker for such a window
  instead (see [Window Markers and Write
  Generations](#window-markers-and-write-generations)), unless all sensors of
  the policy belonged to other customers throughout it (see [Sensors That
  Changed Customers](#sensors-that-changed-customers)).
- A window still in progress is not written. When Crusher stops, reconnects,
  or a policy stops, the window in progress is discarded; when the policy runs
  again, Crusher rebuilds it from the events the Data Store holds and writes
  the last written window once more. If a sensor's stream ends on its own, the
  policy's windows are not written until Crusher reconnects or restarts.
- A new policy is built over all events the Data Store holds. It counts those
  that were of its site at their own time (see [Sites](#sites)), but none from a
  time in which their sensor belonged to another customer (see [Sensors That
  Changed Customers](#sensors-that-changed-customers)).
- A policy's source and destination address filters, its site and the times in
  which its sensors belonged to other customers apply to live and stored events
  alike.

Crusher adds up the events of a policy's site from every sensor of the policy
and cannot tell whether two sensors saw the same communication. When assigning
several sensors to one policy, the operator is responsible for two conditions
within the policy's site that Crusher cannot check:

- The IP addresses the sensors monitor in that site do not overlap. The same
  addresses may be in use in another site, whose events the policy does not
  count.
- No communication is seen by more than one of the sensors in that site. A
  communication that two of them both see is counted twice.

## Sites

A customer can have several networks that use the same private addresses. The
Manager tells them apart by site: it assigns each sensor to a site, and can
assign a single capture channel of a sensor, an input port together with a
channel VLAN or without one, to another. The assignments can change over time.
A policy has one site and counts only the events of that site:

- An event counts only if the site of the channel it was captured on and the
  site of the policy are both known and are the same. Both are taken at the
  event's own time, not at the start of its window, so a window that spans a
  change counts each event by the assignment at that event's time.
- Stored events are judged in the same way. A new policy counts, of all the
  events the Data Store holds, only those from the times when their channel was
  in the policy's site.
- An event of another site is treated like one the address filters reject: it
  writes no series, takes no place among the 10,000 IPs of a policy grouped by
  IP, and is not reported as dropped, but it still moves its stream past a
  window. A grouped policy thus writes `[0, generation]` for a window whose
  events were all of another site.
- A change of the sites alone does not restart the policy or discard its resume
  position. The new assignments apply to every event Crusher reads after it
  receives them, without waiting for the next window. What was counted before
  stays: events read after a change took effect but before Crusher received it
  are counted by the earlier assignment. When the policy's streams are requested
  again, after a restart or a reconnect, the current assignments apply from
  where the policy resumes.
- The Manager sends a limited history of the assignments. An event older than
  that history is judged by the earliest assignment in it.
- If the Manager gives a policy no site, the policy counts the events of every
  site.

## Sensors That Changed Customers

A sensor can move from one customer to another, and its old events stay in the
Data Store. The Manager tells Crusher the times in which a sensor of a policy
belonged to someone other than the policy's customer, and the policy leaves
them out:

- An event from such a time does not count. An event lasts from the start of its
  session to its own time, and does not count if any part of that lies in such a
  time. A session that was open when the sensor moved, away or back, therefore
  does not count either. This holds for live and stored events, and also for a
  policy without a site.
- Such an event is treated like one the address filters reject: it writes no
  series, takes no place among the 10,000 IPs of a policy grouped by IP, and is
  not reported as dropped, but it still moves its stream past a window. Unlike a
  rejected event, it is not the first event of a policy: the markers of a new
  grouped policy, and its warnings about an empty internal network, start at the
  window of the first event that is not from such a time.
- A window in which all sensors of the policy belonged to others throughout has
  no rows and no marker, and a grouped policy logs no warning about an empty
  internal network for it. A reader sees a gap, not a complete window in which
  nothing happened. The windows after it are written as usual. While only such
  windows pass, the policy's resume position stays at the last written window.
- If any sensor of the policy belonged to its customer for any part of a window,
  the window is written as usual. The window in which a sensor moved thus holds
  only what the customer's own time contributed, and a grouped policy writes
  `[0, generation]` for it if that is nothing.
- A change of these times alone does not restart the policy or discard its
  resume position. The new times apply to every event Crusher reads after it
  receives them. What was counted before stays: events read after a sensor moved
  but before Crusher learned of it are counted. Whether a window is left out is
  decided when it is due to be written, even if events were counted in it
  before. Rows and markers written earlier are not removed.

## Per-IP Series

A policy grouped by source or destination writes several series instead of one
summed series. It is grouped either by IP, with one series per IP of the
customer's internal network, as described here, or by customer network (see
[Per-Network Series](#per-network-series)). The windows of all IPs of a policy
follow the rules above together:

- A policy grouped by source splits by the event's source address, a policy
  grouped by destination by its destination address. The series of an IP has
  the ID `P/IP`, the policy ID and the IP as written in the usual notation:
  `42/10.100.0.5` or `42/2001:db8::1`. An IPv4 address and the IPv4-mapped
  IPv6 address of it are different IPs. A grouped policy writes only the
  markers of its windows under its own ID `P` (see below); an ungrouped
  policy writes its single series under `P`.
- An event counts only if the IP on the grouping side is in the policy's
  internal network: it is one of its hosts, or lies in one of its networks or
  ranges. An event with an external IP on that side writes no series, but
  still moves its stream past a window, so it can get a window written.
- The policy's counterpart scope filters on the other endpoint: internal
  counts only events whose other endpoint is in the internal network too,
  external only those whose other endpoint is outside it, and any counts both.
  An ungrouped policy must count every counterpart; one with another scope is
  skipped with a warning naming the policy ID.
- The events of the policy's site for the same IP add into the same series,
  whichever sensor of the policy they come from. When a window is written, the
  rows of all its IPs are written together, in ascending order of their series
  IDs, so a quiet IP's window is written when the policy's window closes, not
  when that IP next appears. An event that arrives after its window was written
  corrects that IP's row, or adds a row for an IP that had none in the window.
- A change to the policy's internal network alone does not restart the policy
  or discard its resume position. The new network applies from the window
  after the one containing the latest event the policy has received; earlier
  windows keep the network they had, and their rows stay as written. An IP
  added to the network is counted from that window on, and an IP removed from
  it gets no window from that window on. When the policy's streams are
  requested again, after a restart or a reconnect, the current network
  applies to every window from where the policy resumes.
- A grouped policy whose internal network is empty counts no events. Crusher
  logs a warning with the policy ID for each of its windows that is due while
  the network is empty, from the window of the first event the policy receives
  on. Events and windows from times in which the sensors belonged to other
  customers are left out here (see [Sensors That Changed
  Customers](#sensors-that-changed-customers)). The policy keeps running.
- A policy grouped by IP keeps a series for at most 10,000 IPs at a time. The
  IPs are taken in the order their events arrive and are kept for as long as the
  policy runs, however quiet. Events of further IPs are not counted. When a
  window is due in which such IPs were refused, Crusher logs a warning with
  the policy ID and the number of refused IPs. When the policy's streams are
  requested again, the IPs are taken anew from the replayed events.

## Per-Network Series

A policy grouped by customer network writes one series per network that the
customer registered, such as an office or a server room, instead of one per IP.
The Manager sends the networks with the policy, each with its name and its
hosts, networks and ranges. Everything said about a policy grouped by IP holds
for it too, except for the following:

- The series of a network has the ID `P/net:<name>`, the policy ID and the name
  of the network in percent-encoding: of the UTF-8 bytes of the name, the
  letters `A` to `Z` and `a` to `z`, the digits, `-`, `.`, `_` and `~` stay as
  they are, and every other byte becomes `%` and two uppercase hexadecimal
  digits. The network `본사 1층/A(동)` of policy 7 has the ID
  `7/net:%EB%B3%B8%EC%82%AC%201%EC%B8%B5%2FA%28%EB%8F%99%29`.
- An event counts under the same conditions as for a policy grouped by IP: the
  address filters, the site, the times in which the sensors belonged to other
  customers, the IP on the grouping side in the policy's internal network, and
  the counterpart scope, which the internal network decides as well. It then
  counts in the networks that contain the IP on the grouping side.
- Networks may overlap. An event counts once in every network that contains the
  IP, so the sum over the networks can be larger than the number of events. It
  counts only once in a network even if several entries of that network contain
  the IP. An event whose IP is in none of the networks writes no series.
- The internal network alone decides whether an IP is internal. An IP that is in
  a listed network but not in the internal network does not count in any network.
- A network in which no event was counted in a window has no row in that window.
- The limit of 10,000 IPs does not apply. Every IP of a network counts, and no
  IP is reported as refused.
- An event that arrives after its window was written corrects the row of every
  network that contains its IP, or adds a row for one that had none in the
  window. All of these rows are written together, in one write.
- A change to the networks does not restart the policy or discard its resume
  position, just like a change to the internal network. The two always apply
  together: if either or both change, the new networks and the new internal
  network apply from the window after the one containing the latest event the
  policy has received. Earlier windows keep both as they were. When the policy's
  streams are requested again, after a restart or a reconnect, both apply as
  they are now to every window from where the policy resumes. A new policy counts
  all stored events by the current networks.
- From that window on, a new network gets rows and a removed one gets none. A
  renamed network continues under the ID of its new name only: its earlier rows
  stay under the old ID, and Crusher neither moves nor removes them. A network
  whose ranges changed keeps its ID, and its earlier rows are not recalculated.
  If all networks are removed, each window gets only the marker
  `[0, generation]`.

## Window Markers and Write Generations

A grouped policy marks each window it writes as complete, so that a reader can
tell whether it sees every row of the window or only those stored so far. The
rows of a window are its IP rows if the policy is grouped by IP, and its network
rows if it is grouped by customer network. An ungrouped policy writes no marker
and no generation.

- Every IP or network row of a grouped policy ends with one element after its
  slot values: the write generation of the run that wrote it.
- After all rows of a window, on the same stream, Crusher writes the window's
  marker under the policy's own ID `P`, at the window's start. It holds two
  values: the number of IP or network rows of the window, not of the IPs or
  events counted in a network row, and the generation. The Data Store stores a
  policy's rows in the order Crusher sends them, so once the marker is visible,
  every row before it is visible too. A reader takes only the rows of the
  marker's generation. When Crusher requests the policy's streams again on the
  same connection, or the policy returns after it was deleted, Crusher writes
  the new run's rows only once the Data Store has stored every row the earlier
  run sent, so that no earlier row is stored after them. If that takes longer
  than 10 seconds, Crusher reconnects to the Data Store. Before it reconnects to
  the Data Store, Crusher likewise finishes what it sent on the old connection,
  the earlier run's rows still waited for included, and waits, with no time
  limit, until the Data Store has stored it, logging a warning every 10 seconds
  while it waits. If the old connection is already lost, or is lost during the
  wait, Crusher cannot learn whether the Data Store stored what it received
  there, and reconnects without waiting further. A policy's run stops at the
  reconnect even in the middle of a window, sending none of that window's
  remaining rows or its marker, and the new run rewrites that window from the
  checkpoint with a new generation.
- If Crusher cannot send one of a run's rows or markers, for example because
  that wait timed out, it sends nothing more of that run, so that no marker is
  stored without a row it counts. It then requests the policy's streams again,
  and the new run rewrites from the checkpoint with a new generation.
- Crusher fixes a new generation each time it requests the policy's streams:
  at startup, when the policy changes or returns to the policy list, and when
  it reconnects to the Data Store. The generation is the clock at the request
  in Unix milliseconds, or one more than the policy's previous generation if
  that is larger, so it always grows, also across restarts and a clock set
  back. Crusher stores it in the `last_timestamp_data` file before it writes
  any row of it.
- A grouped policy closes every window, including one in which nothing was
  counted, such as a window whose internal network is empty, whose events were
  all of another site or whose IPs were in none of the customer networks, and
  writes the marker `[0, generation]` for it. Such a window closes like every
  other window, once every stream of the policy has passed it: by delivering an
  event more than 900 seconds past its end, or, after its replay has ended, by
  being quiet for 30 seconds while the clock is at least 900 seconds past its
  end. On a quiet source, it is thus written about 15 minutes after its end,
  with no further event. Windows close in time order. A new policy writes no
  marker for the windows before the one of the first event it receives that is
  not from a time in which its sensor belonged to another customer.
- A window in which all sensors of the policy belonged to other customers
  throughout gets neither rows nor a marker (see [Sensors That Changed
  Customers](#sensors-that-changed-customers)).
- When Crusher requests the policy's streams again, it rewrites the window
  where the policy resumes and every later one with the new generation: the
  IP or network rows first, then the new marker. It writes nothing for a window
  in which all sensors of the policy belonged to other customers throughout, also
  if the policy resumes there. An IP or a network the new run no longer counts in
  a window, for example after a change to the internal network or a renamed
  customer network, gets no new row there. Its earlier row stays in the Data
  Store with its earlier generation, which the new marker excludes. A window that
  now has no rows gets `[0, generation]`.
- An event that arrives after its window's marker was written corrects the
  row of its IP with the same generation and does not write the marker again.
  For an IP without a row in the window, Crusher writes the new row and the
  marker counting it, `[n + 1, generation]`, together in one write. For a policy
  grouped by customer network, the event corrects the rows of all networks that
  contain its IP in one write. If one or more of these rows are new in the
  window, the same write ends with one marker that holds the new number of rows;
  if none is, it has no marker. When the next window closes, Crusher logs a
  warning with the policy ID and the number of rows corrected or added after
  their marker since the previous close.

## Items to Check After Startup

- Verify that the process does not terminate immediately
- Verify that there are no errors in certificates or configuration
- Verify connectivity to the Manager and Giganto servers
- Verify that logs are being generated as expected
