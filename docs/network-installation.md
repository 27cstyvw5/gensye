# Gensye Network installation guide

**Author: L.P.A.**

## Choose and verify a package

Select Windows x64, Linux x64, macOS Apple silicon or macOS Intel. The ordinary package contains the full node, wallet CLI, CPU/OpenCL miner, DNS seeder and release-authentication tools. The cumulative package adds offline compression, historical archive and authenticated witness libraries, wallet batching and the optional hybrid encrypted transport. Both packages enforce the same MAINNET rules. The transport is a separate companion tool. Ordinary operation uses the native public peer protocol.

Authenticate the exact archive before extracting or executing it. Use a previously trusted release verifier, separately authenticated publisher public keys, and a trusted release-sequence floor. Verify the signed AEGIS manifest for the selected platform and profile. Compare the listed archive SHA-256 with the download. An unsigned manifest or checksum can detect accidental changes when obtained through a trusted channel, and provides no publisher authentication. Use the release verification procedure shipped alongside the downloads for key pinning, revocation and the exact signature command.

Check the standalone `verify-release-package.py` against the authenticated `SHA256SUMS`. Run `python verify-release-package.py ARCHIVE.tar.gz` with Python 3.11 or later and compare the reported source commit and tree with the release announcement. After successful verification, extract into a new directory. On Windows use `tar -xf ARCHIVE.tar.gz`. On Linux and macOS use `tar -xzf ARCHIVE.tar.gz`. Keep the package layout intact. Use absolute paths when calling the tools from another directory. Executables in the Windows package have the `.exe` suffix.

## Start and synchronize

Create a private data directory outside the package. Run these commands from the extracted directory on Linux or macOS. On Windows use the equivalent paths and `.exe` suffix.

```text
./bin/gensye-node --mainnet --datadir /absolute/path/gen-chain
./bin/gensye-cli --mainnet getblockchaininfo
./bin/gensye-cli --mainnet getpeerinfo
./bin/gensye-cli --mainnet discovery status
```

With the default loopback binds, a node can connect outbound and validate from genesis. The inventory in `config/mainnet-bootstrap.txt` supplies temporary routes. The node locates it relative to its executable. An existing `bin/mainnet-bootstrap.txt` takes precedence for compatibility with older installations. Replace the selected inventory atomically, retaining its opening and closing version markers and listing one host and port per line. A complete inventory containing no routes withdraws that inventory's claims. An unreadable or malformed refresh reports an error and retains the last valid snapshot in that session. Learned peers from independent sources can remain available. On a fresh node with no reachable sources, synchronization waits for a route.

Use `getblockchaininfo` for the locally validated height and hash. Compare a common-height block hash against independently operated nodes. In `getpeerinfo` the `advertised_*` fields come from the handshake. `height_source=validated_header` indicates that the node validated a header received from the session. `validated_block` identifies a body that passed full validation, and `canonical` reflects whether it is on the current active chain. `sync_status=connected` indicates a full-node connection with no block request pending at the instant sampled. Treat a connected status as a local observation.

To accept inbound MAINNET connections, use `--p2p-bind 0.0.0.0:8336` and configure the firewall and router for TCP 8336. Keep RPC on loopback. Operators can use `--no-default-bootstrap`, `--bootstrap-file PATH`, `--bootstrap HOST:PORT`, `--dns-seed HOST:PORT`, `--peer-directory LOCATION` or `--peer HOST:PORT` to choose their own discovery routes. Passing an explicit configuration file also bypasses the bundled inventory. Peer exchange, DNS, DHT and independently obtained local directory files can supply other routes. Runtime HTTP/HTTPS peer-directory fetching is disabled. Use only directories obtained through a trusted channel. Connections per source IP are bounded, so several participants sharing a VPN or gateway may need separate reachable bootstrap providers. Each node verifies its own chain from genesis.

## Create a wallet and receive GEN

Use a separate private wallet directory. The wallet prompts for passphrases using the terminal.

```text
./bin/gensye-cli wallet --mainnet --datadir /absolute/path/wallet pq create
./bin/gensye-cli wallet --mainnet --datadir /absolute/path/wallet pq addresses
./bin/gensye-cli wallet --mainnet --datadir /absolute/path/wallet pq backup /safe/offline/wallet.dat
./bin/gensye-cli wallet --mainnet --datadir /absolute/path/restore-test pq restore /safe/offline/wallet.dat
./bin/gensye-cli wallet --mainnet --datadir /absolute/path/restore-test pq addresses
./bin/gensye-cli wallet --mainnet --datadir /absolute/path/wallet pq balance
```

Verify the restored address before using the wallet. Share only the intended receive address. Protect the encrypted backups and passphrase separately. Check spendable balance before sending or using mined funds.

## Send GEN

Prepare a dry run with `gensye-cli wallet --mainnet --datadir WALLET pq send ADDRESS AMOUNT --fee FEE`. Verify the address through a separate channel and inspect the amount, change and actual fee. When ready, repeat with `--broadcast` and follow the wallet review. Use `gensye-cli wallet --mainnet --rpc-port 8337 confirm TXID` to check canonical inclusion. Amounts use decimal GEN with up to eight places. Allow confirmation depth appropriate to the payment.

Eligible repeated inputs can share authorization after height 229. Use `--ordinary-auth` to select ordinary per-input signing. GROUP exposes the shared public-key tuple in the witness and uses the same native ownership rules. Read `docs/GROUP.md` before choosing it. For offline signing and encrypted backups see the `docs/wallet-payment-workflow.md`.

## Mine with a synchronized node

Start the node with `--enable-mining` using the existing chain data directory, then run `gensye-solo-miner --network mainnet --rpc 127.0.0.1:8337 --address REWARD_ADDRESS --backend cpu --workers 1`. Supply a compatible PQ or hybrid receive address under your control. The miner takes a public reward address and connects to loopback RPC.

For OpenCL, run `gensye-solo-miner --list-devices` and `gensye-solo-miner --gpu-self-test INDEX` in a separate process before selecting `--backend opencl --device INDEX`. The Windows Intel UHD Graphics 620 driver 31.0.101.2134 combination is blocked before kernel compilation. Use CPU for that combination. GPU qualification is specific to the device and driver.
