# AEGIS ML-KEM and optional hybrid TLS tunnel

**Author: L.P.A.**

This is a local library addition and an opt-in interoperable network capability.
It does not activate a new ownership suite, change MAINNET rules, or alter the
native JANUS Version/profile/genesis handshake. Production deployment of the
new tunnel remains experimental pending independent review and multi-host
qualification. It does not provide anonymity.

`aegis_kem` wraps FIPS 203 ML-KEM-768 and ML-KEM-1024 from `fips203` 0.5.0.
Key generation and encapsulation use the provider's OS RNG. Private objects
and returned `Zeroizing` secrets wipe on drop; private key serialization,
Debug, Clone and persistence are deliberately absent. Generate a fresh pair
per key establishment. Public keys and ciphertexts have an exact 11-byte
version/algorithm/kind envelope; unknown identifiers, cross-suite messages,
noncanonical public polynomials, truncation and trailing bytes are rejected.
Full-length ciphertext corruption uses FIPS 203 implicit rejection: it yields
a different secret rather than an invalid-ciphertext oracle. The KEM alone
does not authenticate a peer. Context derivation uses HKDF-SHA256 with a
transcript salt and length-delimited network, algorithm and purpose. The TLS
tunnel uses its own standardized TLS 1.3 key schedule, not this helper.

| Suite | NIST security category | Public key | Secret key | Ciphertext | Shared secret |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-768 | 3 | 1,184 | 2,400 | 1,088 | 32 |
| ML-KEM-1024 | 5 | 1,568 | 3,168 | 1,568 | 32 |

Sizes are bytes before the local envelope. The tunnel selects the broadly
implemented X25519MLKEM768 hybrid TLS group; standalone 1024 support permits
interoperability evaluation but is not a custom tunnel group. Neither KEM is a
transaction signature. Dynamic operation costs can be measured with the
explicit ignored `kem_operation_measurements` test, 20 operations per suite.
Those elapsed times are host observations, not a consensus work schedule or
an independent constant-time/peak-memory audit.

The separate `gensye-pq-tunnel` binary is built using
`cargo build --locked --release --features aegis-transport --bin gensye-pq-tunnel`.
It uses rustls and AWS-LC with TLS 1.3, mutual certificate authentication and
network-specific ALPN. The default is X25519MLKEM768. Set
`--kem ml-kem-1024` at both ends to explicitly select pure MLKEM1024. Each
endpoint offers only the selected group. There is no plaintext
fallback, TLS 1.2, session resumption or 0-RTT. TLS authenticates the complete
handshake transcript, derives hybrid traffic keys, provides AEAD records and
rejects replayed/modified records. Authentication certificates currently use
classical signatures; this is hybrid key establishment, not a claim of PQ
certificate authentication. Ownership keys are never read.

Provision independent transport leaf certificates, PKCS#8 keys and CA DER
trust anchors through your existing secure certificate process. CA trust
grants access only to this optional listener; it grants no mining, consensus
or ownership rights. Every operator can run its own listener/trust anchors.
The native permissionless P2P port remains available. Do not use the deliberately
public test CA/key under `tests/fixtures/aegis`.

For a **new independently deployed** server node, the companion tunnel is:

```
gensye-pq-tunnel serve 0.0.0.0:8338 127.0.0.1:8336 server.der server.pk8 peer-ca.der
```

On a client machine, create an explicit local bridge:

```
gensye-pq-tunnel connect 127.0.0.1:18338 203.0.113.10:8338 peer.example client.der client.pk8 peer-ca.der
```

The server upstream is restricted in code to loopback JANUS P2P port 8336;
arbitrary loopback destinations and administrative RPC port 8337 are rejected.
This version does not support a custom upstream P2P port.
Configure the client's node to connect to `127.0.0.1:18338` as an explicit P2P
peer using its `--peer 127.0.0.1:18338` option. Replace the documentation address
and DNS name with the actual independently verified host. Never target RPC
8337 with a tunnel. Do not restart the currently running founder node to run
these examples. Peers that only support JANUS connect through the unchanged
native P2P port; a configured secure peer failing TLS is reported as failed,
never silently downgraded. Loss of a tunnel is a normal disconnection; native
node reconnection rules apply and the bridge itself requires no ledger state.

Resource limits: eight concurrent sessions/handshakes, ten-second handshake
and write deadlines, 60-second inactivity deadline, 30-minute/1-GiB session
caps and fixed 8-KiB relay buffers per direction. The public listener admits
at most ten new handshakes per second. TLS KeyUpdate is requested every
64 MiB/ten minutes; full session renewal obtains fresh ephemeral KEM material.
A close or error terminates both sides; no unbounded peer-rate map is retained.
These are process-local limits, not a substitute for OS connection/firewall
controls against volumetric attacks. A slow connection is closed, not trusted.

Known-answer fixtures are the first NIST ACVP key-generation vectors for 768
(tcId 26) and 1024 (tcId 51), distributed in the provider's NIST fixture set.
Tests compare full expected public/private bytes, run both suite roundtrips,
check context separation, malformed encodings and implicit rejection. This
checks published known answers, not a second implementation's execution.
TLS tests cover authenticated echo, explicit KeyUpdate, reconnection, wrong
identity, missing client certificate, wrong ALPN, classical-only downgrade,
invalid raw handshakes and loopback bridge constraints. Multi-host partition,
long-run resource and independent KEM interoperability remain separate work.

Primary references: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[fips203 source](https://github.com/integritychain/fips203),
[TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446),
[rustls hybrid groups](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html).
