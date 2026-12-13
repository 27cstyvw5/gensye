# Gensye standalone solo miner

**Author: L.P.A.**

This package builds separately from `gensye-chain` and links no node or wallet
code. It speaks the line-oriented `gensye-mining-v1` RPC defined in
[`../docs/native-mining-rpc-v1.md`](../docs/native-mining-rpc-v1.md). The node
creates the complete candidate block and pays the supplied public receiving
address. The miner checks the template, searches only the full-width header
nonce, submits the complete block and continues with new work.

The endpoint must be loopback. The node has no RPC authentication, and the
socket also exposes control commands. For a remote node, arrange an
operator-controlled authenticated and encrypted tunnel ending at a local
loopback port. This client does not accept URL credentials or private keys.

## Build and run on a disposable DEVNET

Build the node at the mining RPC source and this separate package:

```sh
cargo build --locked --release --bin gensye-node
cargo build --locked --release --manifest-path miner/Cargo.toml
```

Use a new, disposable data directory and two unused local ports. In separate
terminals:

```sh
./target/release/gensye-node --dev --datadir /tmp/gensye-miner-devnet \
  --p2p-port 18444 --rpc-port 19444 --enable-mining
./miner/target/release/gensye-solo-miner --network devnet \
  --rpc 127.0.0.1:19444 --address YOUR_DEVNET_RECEIVING_ADDRESS \
  --workers 2 --refresh-seconds 30 --report-seconds 10
```

Use a DEVNET receiving address you control if you need to spend test rewards.
No wallet needs to be open in the miner. `--max-blocks 2` stops after two
verified canonical acceptances; Ctrl-C stops at any time. The miner checks the
node's network name, network ID and genesis hash before every template, and
checks the four-byte network magic in each template. Selecting `mainnet` must
be explicit. Use the MAINNET installation guide and qualify the actual device and release before mining.

The included [`example.env`](example.env) is a sample of supported environment
variables. Set its values in your shell using your preferred method. Command
line options override environment variables. Run `--help` for the full list.

## Work and submission behavior

- Each of `N` workers checks `worker_index + k*N` for nonnegative `k`. Checked
  addition stops at `u64::MAX`, so no nonce is skipped or wrapped.
- Workers use one fixed 124-byte header buffer each. They update only bytes
  116–123 (little-endian nonce), compute SHA-256 twice, and compare the raw
  32-byte digest to the full big-endian target. The complete node-supplied
  block is retained for submission.
- The controller polls the node at the configured interval, keeps hashing an
  identical template, and cancels and joins all workers before replacing work.
  A tip change, connection loss, or malformed response stops the old search.
- Before submission the controller confirms that the parent remains the
  active tip. It handles every v1 status distinctly. `canonical` is counted
  only after `getblock`, `getblockhash`, and `status` confirm the exact bytes on
  the active chain. Ambiguous transport or node failures trigger state queries.
- The template ID is advisory. A matching ID is never treated as an
  independent freshness guarantee; every refresh also checks node status.
- This version does not mutate coinbase or timestamp. On total nonce
  exhaustion it asks the node for a fresh template. An unchanged template
  would otherwise repeat the same search; operators should stop if this rare
  condition recurs.

`submitted` counts submit calls; `accepted` counts blocks verified canonical
after submission. A later reorganization can remove an earlier acceptance,
so these are event counts rather than a live balance or chain-height claim.
Hash-rate reports are measured SHA-256d header attempts per elapsed second.

## Limits

This miner supports CPU and optional OpenCL devices. It does not implement FPGA, ASIC, pool, Stratum, remote RPC authentication, or independent transaction selection. For supported GPU operation and driver restrictions see the [installation guide](../docs/network-installation.md). Its throughput does not indicate
competitive MAINNET performance. Only the node can set the target, subsidy,
fees, transaction set and consensus timestamp bounds. The miner validates
their wire consistency but cannot independently attest to the node's monetary
policy or a remote endpoint's authenticity beyond the configured loopback
connection and reported network/genesis identity.
