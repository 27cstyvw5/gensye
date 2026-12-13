# Gensye Network discovery and operation

**Author: L.P.A.**

DHT lookups requested through the node API admit at most 32 requests, including
the executing request. They share one execution slot with periodic refresh.
A single 30-second deadline covers both waiting and processing. Excess requests
fail promptly; cancellation and shutdown release queued admission and execution
permits. This bounds local control requests rather than promising progress when
every available route is hostile or unreachable.

Signature batches contain at most eight records. Their blocking workers retain
a shared DHT work permit until verification finishes, including after the async
caller is cancelled. The configured DHT parallelism, capped at three, also bounds
these workers. At most 32 network query response entries may be pending.

Gensye Network uses saved peers, multiple bootstrap contacts, DNS seeds, a distributed hash table, portable directories and manual contacts to find compatible full nodes. Connected nodes exchange bounded address samples. Discovery information remains untrusted: the receiving node checks the network, genesis, protocol and consensus profile, then independently validates blockchain history. Discovery changes neither monetary rules nor valid historical blocks.

At least one reachable contact or discovery route must survive. An empty installation with no saved contacts, bootstrap, seed or supplied directory cannot infer the addresses of an isolated network. It reports its discovery state and retries with bounded work. No founder identity, particular domain, repository, hosting provider or seeder has special authority.

## Install and start

Use the native package for the operating system. Verify the archive digest through an independently authenticated channel, then run the supplied package verifier. Checksums detect changed bytes; an unsigned archive does not become publisher authenticated through its checksum alone. Keep previous executables, configuration and offline recovery material before an upgrade.

Start from `config/node-mainnet.json`. All example contacts are deliberately empty. Add genuine authorised contacts to `discovery.bootstrap.endpoints`, real seed names to `discovery.dns.seeds`, or a supplied local peer directory to `discovery.directories.providers`. Do not put example/documentation addresses into a production configuration. Relative node paths resolve from the process working directory.

```text
gensye-node --version
gensye-node release-info
gensye-node --mainnet --config config/node-mainnet.json --validate-config
gensye-node --mainnet --config config/node-mainnet.json
gensye-cli --mainnet status
gensye-cli --mainnet discovery status
gensye-cli --mainnet discovery sources
gensye-cli --mainnet peer list
gensye-cli --mainnet dht status
```

The explicit network selector comes first. Command-line options override configuration fields. The configuration accepts JSON or the documented dotted `discovery.*` keys in an INI-style text file; it is not a general-purpose TOML parser. Unknown keys and out-of-range controls are rejected. MAINNET uses P2P port 8336 and loopback RPC port 8337. Administrative RPC is a bounded local text protocol, not an HTTP endpoint. Preserve loopback RPC binding. A public P2P listener does not authorise exposing RPC.

The default configuration is non-mining. Enable the node mining role only after validated synchronisation, then use the separately supplied `gensye-solo-miner` executable with a valid owned recipient and the local node's RPC. The established miner filename is retained on both platforms. `--standalone` explicitly permits intentional isolated MAINNET operation; it cannot establish public-network synchronisation. Ordinary joining miners should use the synchronisation gate. DEVNET remains separate and is suitable for disposable tests.

## Contact management and recovery

The following commands use the loopback administrative connection:

```text
gensye-cli --mainnet discovery refresh
gensye-cli --mainnet dht refresh
gensye-cli --mainnet peer import peers.json
gensye-cli --mainnet peer export surviving-peers.json
```

`peer add ENDPOINT` saves an operator-supplied contact; `peer connect ENDPOINT` requests a connection. `peer disconnect ENDPOINT` closes its current connection; automatic discovery may reconnect it. `peer remove ENDPOINT` removes and rejects the local contact. Replace `ENDPOINT` with an actual `IPv4:PORT` or `[IPv6]:PORT`. Literal endpoints remain usable when DNS is unavailable. For a nondefault local RPC port, put `--rpc-port PORT` immediately after the network selector.

`--bootstrap HOST:PORT` and `--peer HOST:PORT` can be repeated. `--bootstrap-file PATH` loads a bounded list of contacts. `--dns-seed HOST:PORT` supplies an independently administered DNS seed and the P2P port associated with its address answers. DNS A/AAAA answers themselves do not carry a port. A bootstrap hostname remains an untrusted route and never a consensus authority.

Portable directories carry a format version, network identity, genesis, generation and expiry times, and explicit peer ports. Import is bounded and validates every candidate. A provider signature, when present, binds its canonical contents and purpose; it proves control of that provider key, not an honest or unique operator. A normal exported directory includes only eligible public contacts verified by the exporter. Peers are rechecked by every receiving node.

Runtime directory providers are local files. HTTP and HTTPS provider URLs are disabled in the node; obtain a file through an independently authenticated channel and import it locally. A separate retrieval helper is tested for address pinning, private/metadata rejection and redirect/byte/deadline bounds, but it is not an enabled runtime discovery source. No remote provider is mandatory.

When all original contacts disappear, keep any reachable compatible survivor as a manual contact, a new bootstrap, an independent seed, a portable directory entry or a DHT route. Refresh discovery and allow normal history validation to finish. If every contact is gone, obtain one surviving route through an independent channel; the software cannot recover connectivity from no information.

## Public nodes and restricted networks

An ordinary miner behind NAT may use outbound connections and DHT client mode. It needs no inbound port mapping, DNS service, seeder process, balance or founder credential. Use `--outbound-only` to prevent public DHT service advertisement. Outbound reachability does not prove inbound reachability.

For a public full node, configure the real externally reachable P2P socket through `--public-endpoint`, enable `--public-node`, and authorise only the required P2P listener in the host/network firewall. Keep administrative RPC on loopback. Validate the endpoint from separate external infrastructure before calling the deployment public. IPv6 endpoints must be bracketed when accompanied by a port.

DHT server eligibility requires compatible callback observations of the proposed listening endpoint. Public settings require observations from different network groups; local test settings are explicitly separate. Such observations and address groups do not prove distinct owners or defeat an attacker controlling enough infrastructure. `discovery status` reports actual client/server state and observation counts instead of assuming that a self-announced socket is reachable.

Two independently operated seeders can contribute disjoint contacts and refresh without a shared master or database. See [seeder operation](seeder-operations.md) for crawling, exports, DNS delegation, listeners and state recovery. Running several local processes proves software behavior, not independent public operation.

## Persistence and identity

The legacy peer book remains a reconstructable cache. Additional checksummed, versioned peer metadata records provenance, observation and negotiation times, failures, retries, expiry, compatibility and local selection state. DHT routing records and a separate networking identity persist alongside discovery metadata. These files do not determine chain validity.

The networking identity is generated from fresh randomness and is separate from wallet ownership, founder, release-publisher and authenticated-transport keys. It grants no GEN ownership, voting weight, consensus privilege or right to override validation. `identity rotate` changes only this networking identity and rebuilds corresponding routing state. Protect its local private file as operational material; never distribute it in a peer directory or release archive.

Corrupt discovery files can be preserved for diagnosis and reconstructed from valid contacts. Version/namespace disagreement must not relabel foreign metadata as valid. Interrupted writes use same-directory atomic replacement and recoverable generations where supported. Discovery recovery never restores a different genesis or overwrites wallets.

## Controls and limitations

Defaults include an outbound target of eight, a 10,000-contact metadata cap, DHT bucket size 20 and lookup parallelism three. Peer exchange refreshes periodically; DNS, bootstrap, directory and DHT sources have independent deadlines and retry policies. Untrusted sources cannot create unbounded queues or signature-verification jobs. Per-source and network-group admission, active-connection diversity, backoff, quotas and exploration reduce poisoning and eclipse exposure. They cannot prove independent operators or guarantee access when every reachable source is malicious.

Set `discovery.connection.target` to choose the number of outbound full peers. With its single slot occupied, the node keeps the negotiated session. At an exploration opportunity it can request addresses over that session when negotiated and wakes its configured discovery sources. DHT maintenance has its own interval, normally 21,600 seconds. When multiple outbound sessions exist, exploration may rotate one unpinned route at most once per refresh interval (300 seconds by default). The previous route is deferred for at most one connection/handshake window, normally 15 seconds. Genuine loss frees the slot immediately for ordinary scheduling.

With one vacancy, a previously successful configured pin whose operator and directory retry deadlines have expired gets a dial opportunity ahead of new candidates. A working session keeps its slot. A failed or short connection receives the existing jittered backoff. First-time learned contacts can use vacancies while the configured peer is cooling down.

An empty `discovery.directories.providers` list disables automatic portable-file imports. Saved contacts from earlier runs are a separate source. Set `discovery.peerbook.use_saved` to `false` to suppress automatic dials based solely on those startup records. The node preserves metadata, rejection decisions and deadlines on disk. A current configured contact, fresh provider or another enabled source can independently admit the endpoint again. Set the switch back to `true` (the default) to use saved contacts on the next startup. DHT routing storage has its own control.

Historical controlled process campaigns completed checks at 100 nodes on Windows and 25 on Linux. A larger Linux campaign did not complete qualification. A public bootstrap requires an authorized operator, a real P2P hostname or IP and port, and independent external verification of a negotiated session and propagation.

Use `--no-dht`, `--no-dns`, `--no-peer-exchange` or `--no-discovery` for explicit operational control. Each disabled source leaves other enabled routes available. `discovery status` reports degraded, no-contact and partition-suspected states; a compatible socket alone does not establish globally current history. Compare exact release evidence for executed operating systems, scale, adversarial and founder-disappearance cases.

## Compatibility and rollback

Release 0.5.0 retains network wire version 1 and the CHRONOS II-B consensus identity. The optional DHT extension has its own version and negotiated service bit. New messages are sent only to peers advertising the extension. Compatible 0.4.1 nodes and miners continue using existing block, transaction and address-exchange behavior.

Discovery introduces no activation height or hard fork. Preserve data and wallet backups and the prior qualified binaries. Stop processes gracefully before replacing managed executables. If rollback is needed, stop the candidate, restore the retained compatible binaries/configuration and allow legacy discovery metadata to reconstruct safely. Do not downgrade across an unrelated incompatible consensus boundary. Never copy a live writable database as a recovery snapshot.
