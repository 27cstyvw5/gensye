# Gensye Network standalone seeder

**Author: L.P.A.**

`gensye-seeder` is an optional autonomous crawler and public peer-directory publisher. It opens no wallet, requires no GEN balance or founder-issued credential, and has no RPC or administrative listener. Ordinary nodes do not need to operate it.

An operator needs the executable, a writable dedicated state directory, and at least one reachable compatible Gensye Network contact. No public seed contact or DNS domain is bundled. Obtain genuine, authorised contacts through any surviving route and add their explicit P2P endpoints to `contacts`. An empty contact list with an empty state store correctly reports `NO_REACHABLE_PEERS` and keeps running with bounded work. It does not scan address ranges.

## Commands

Start with `config/seeder-mainnet.json`. Paths below are relative to the operator's working directory; a configuration's relative `state_dir` is resolved beside that configuration.

```text
gensye-seeder validate-config --config config/seeder-mainnet.json
gensye-seeder run --config config/seeder-mainnet.json
gensye-seeder status --config config/seeder-mainnet.json
gensye-seeder export --config config/seeder-mainnet.json --output public-peers.json
gensye-seeder --version
```

`probe` requires an actual literal endpoint supplied by the operator:

```text
gensye-seeder probe --config config/seeder-mainnet.json --endpoint IP:PORT
```

Replace `IP:PORT` with an authorised public IPv4 socket or bracketed IPv6 socket. A successful `probe` prints a compatible observation; it does not promote an address in saved state. `run` performs repeated verification, persistence and publication automatically. `run --run-for-secs N` permits a bounded run of 1–86,400 seconds. Configuration errors and failed probes return a nonzero exit status.

`status` reads the last aggregate health snapshot. `updated_at` and `snapshot_stale` indicate freshness; a stopped process has `running: false` after graceful shutdown. A snapshot is not a process-liveness guarantee. DNS counters include queries, malformed queries, rate-limited queries, active TCP sessions, accepted TCP sessions and connection-limit rejections. There is no network status endpoint to secure or expose. `export` validates the snapshot's namespace, genesis, expiry and public addresses, then atomically writes the requested `.json` file and a matching `.txt` list. Expired exports are rejected until the crawler refreshes them.

The public namespace defaults to canonical MAINNET, including its current consensus-profile fingerprint. There is no public private-address bypass. The separate `devnet-isolated` namespace additionally requires `--isolated-test`, accepts only literal loopback contacts, probes only loopback endpoints, and binds optional DNS only on loopback. `config/seeder-isolated-test.json` uses reserved test DNS names with no contact endpoints. It never authorises contact with public MAINNET. Its private fixtures are excluded from all public exports and DNS answers.

## Autonomous crawl and publication

Each configured contact accepts `IPv4:PORT`, `[IPv6]:PORT`, or `HOSTNAME:PORT`. Hostnames are independently resolved with deadlines and a bounded result count. Every result is filtered before connecting. The crawler also reloads its own saved peer knowledge, requests one negotiated `GetAddr` sample per compatible connection, and queues advertised endpoints as untrusted candidates. Remote timestamps and claims of reachability do not extend verification or retention.

For every candidate, the seeder opens its own outbound connection to the advertised listening endpoint. It checks wire framing, protocol version, network identity, canonical genesis, current consensus profile and full-node service, completes `Version`/`VerAck`, and requires the answer to a fresh random ping challenge. The default publication policy requires two successful observations during the current run. The confirmation probe occurs after at most 30 seconds; ordinary refresh defaults to 600 seconds. Compatible legacy nodes without `GetAddr` remain probeable; the seeder sends optional messages only when the corresponding capability is advertised.

A failed probe withdraws publication eligibility immediately and schedules bounded exponential backoff with jitter. Default verification expires after 1,800 seconds; retained knowledge expires after 86,400 seconds without a successful observation. Candidate readvertisement does not renew either interval. Configured contacts are retried automatically even when an expired record is removed. Records restored after restart are candidates until independently rechecked; previous success counters do not grant publication.

The default limits are eight simultaneous jobs, one probe per IPv4 `/16` or IPv6 `/32` group, 4,096 saved endpoints, 32 endpoints per group, 64 candidates attributed to one peer-exchange source, and at most 32 returned advertisements per probe. Publication contains at most 2,048 endpoints and four per network group. DNS further samples at most one address per group. These controls limit concentration and resource use; an address group does not prove a distinct owner, and sufficiently diverse malicious infrastructure can still influence discovery.

No discovered endpoint or successful handshake proves that its offered blockchain is valid. Receiving full nodes must independently validate history and consensus.

## Files and restart recovery

The state directory contains:

| File | Purpose |
|---|---|
| `state.json` | Versioned, namespace/profile-bound, checksummed local peer knowledge |
| `state.previous.json` | Last complete valid state generation |
| `state.corrupt.json` | At most one bounded corrupt input retained when no generation can recover |
| `peers.json` | Portable version-1 public peer directory |
| `peers.txt` | Human-readable public P2P endpoint list, including explicit ports |
| `health.json` | Aggregate health and counters, without endpoints or local paths |
| `seeder.lock` | OS-held lease preventing two crawler processes from sharing a state store |
| `seeder.log`, `seeder.log.1` | Aggregate operational logs, bounded by `log_max_bytes` each |

Public files contain only independently probed, unexpired, publicly routable endpoints. Nonstandard P2P ports remain explicit in the portable and text directories. Private addresses, state locations and credentials are omitted. Only public export files should be distributed; local state and logs are operational files.

Every output is written to a same-directory temporary file, synced, and atomically installed. State includes a canonical-content checksum, strict parser bounds and a previous-generation recovery point. Uncommitted temporary files are ignored. Invalid state can be reconstructed from configured contacts without touching chain or wallet data. Changing namespaces requires a separate state directory; valid foreign-namespace state is refused. A second running crawler using the same state directory is refused; the operating system releases the lease after a crash.

The JSON and text files are individually atomic snapshots. Their generation times can briefly differ across an update; they are not a transactional pair. Distribute complete files and let importers validate generation and expiry.

Use a service manager appropriate to the host to restart the process after failure. Stop with Ctrl+C, or SIGTERM on supported Unix systems. Shutdown cancels active probes and writes the final state and stopped health snapshot. No firewall rules, cloud resources, DNS delegation or public endpoints are created by the executable.

## Optional authoritative DNS

Set `dns` to an object containing a literal `listen` socket, the operator-controlled `zone`, and its real `nameserver` hostname. In public operation the nameserver hostname must resolve outside the seeded zone, where its address records are separately administered. The seeder owns no nameserver address record and must not invent one. `hostmaster` is an optional DNS mailbox name; its default is `hostmaster.` followed by the zone. Optional response/rate fields are `ttl_secs`, `max_answers`, `max_response_bytes`, `queries_per_second`, `queries_per_ip_per_second` and `max_rate_clients`. The TCP limits are listed below. Configuration validation rejects unknown or malformed settings.

The server binds both UDP and TCP on the configured address and port; startup fails if either transport cannot bind. It answers authoritative A, AAAA, NS and SOA queries for the configured apex over the transport on which they arrived. Unknown names within the zone receive authoritative NXDOMAIN with a bounded SOA; other query types at the apex receive bounded NODATA. Questions outside the configured zone or outside IN class receive REFUSED. It performs no recursive lookup, forwarding, proxying, remote directory fetch or arbitrary connection on behalf of a DNS requester. Responses never set recursion available. Malformed or rate-limited UDP queries are silently dropped; malformed or rate-limited TCP queries close that session. Zone transfer and DNSSEC signing are not provided.

Ordinary A and AAAA records contain no port. The seeder therefore publishes an address through DNS **only when its independently probed endpoint uses `p2p_port`** (8336 by public default). A reachable endpoint using another port is available through the JSON/text directories, never silently rewritten to the default port. Each answer's TTL is the smaller of the configured DNS TTL (300 seconds by default) and its remaining verified lifetime.

Default UDP replies are capped at 512 bytes and 16 answers. The configurable UDP cap is 128–1,232 bytes; replies additionally respect a client's EDNS buffer size or the 512-byte limit without EDNS. A byte-limited UDP reply sets the truncation flag and can be retried over TCP. TCP length-prefixed queries and responses are bounded at 4,096 bytes, independently of the UDP cap; the configured answer-count ceiling still applies. Both IPv4 and IPv6 are supported. Compression-pointer parsing bounds every pointer, label expansion and jump count; cyclic, forward and out-of-packet pointers are rejected.

UDP and TCP queries share bounded source-IP, network-group and global rate accounting before parsing. Defaults are five queries per IP per second, twenty per network group and one hundred globally. At most 2,048 source IPs and groups are tracked. Accepting TCP connections has a separate per-second work budget equal to `queries_per_second`; excess attempts wait in the operating system's bounded listener queue. Application connection and pending-request storage is bounded by the following configuration:

| Field | Default | Supported range |
|---|---:|---|
| `tcp_max_connections` | 16 | 1–128 |
| `tcp_max_connections_per_group` | 2 | 1–`tcp_max_connections` |
| `tcp_total_timeout_secs` | 10 | 1–60 |
| `tcp_idle_timeout_secs` | 3 | 1–10, no greater than total timeout |
| `tcp_max_queries` | 8 | 1–32 |

Each TCP session permits one application request pending at a time and processes pipelined frames in order. The pending-request channel holds at most `tcp_max_connections` frames. A complete read, response and write cycle has the idle deadline; sending individual bytes cannot keep it alive. The total deadline also expires sessions that keep sending valid queries. Reaching the query cap closes the connection after the final response. Graceful seeder shutdown cancels open sessions.

Tests use unprivileged port 5353 or an ephemeral loopback port. Ordinary public recursive resolvers expect an authoritative service reachable on **both UDP and TCP port 53**: arrange authorised delegation and suitable listeners or separately administered port mappings. An unprivileged 5353 listener alone is not public DNS deployment. [RFC 7766 section 5](https://www.rfc-editor.org/rfc/rfc7766.html#section-5) specifies TCP support for authoritative servers. Manage nameserver address records/delegation independently; the executable supplies no fabricated domain or authoritative-server address.

Disable DNS with `"dns": null`. Crawling, persistence, refresh, health, JSON export and text export remain fully functional. Two independently configured operators use different state directories and real independently controlled infrastructure; no master seeder, shared database, particular domain, hosting provider or repository is required.

## Validation

`tests/atlas_seeder.rs` exercises real loopback DEVNET handshakes, incorrect namespaces/genesis/protocol encodings, a TCP-only fake P2P endpoint, address poisoning, two separate seeder stores, automatic crawl/refresh, original-contact removal, restart recovery, corrupt-generation recovery, actual CLI commands and actual IPv4/IPv6 UDP and TCP DNS services. It checks exact A/AAAA/TTL/port answers, UDP-to-TCP answer completion, shared rate limits, EDNS response caps, malformed compression and TCP lengths, pipelining, query caps, connection limits, slow clients, idle/total deadlines, shutdown cancellation and bind failure. Generative UDP and TCP input tests retain explicit resource ceilings. Seeder unit tests additionally check MAINNET profile mismatch on an isolated socket, saved-state quarantine, expiry, failure withdrawal and global/source/group storage bounds.

These controlled local tests establish implemented behavior within their scope. They do not establish independently governed public seeder deployment or externally reachable MAINNET contacts.
