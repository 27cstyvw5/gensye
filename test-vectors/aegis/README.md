# Independent SLH-DSA verification fixtures

**Fixture documentation and selection: L.P.A.**

Source: [NIST ACVP-Server SLH-DSA sigVer FIPS205 projection](https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json).
Retrieved 2026-12-04; complete downloaded source SHA-256:
`fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`.

These are exact extracted public fields from group 19, external interface,
pure SLH-DSA-SHA2-128s: valid `tcId=258` and invalid `tcId=256`. Secret keys
and generation randomness from the source projection are deliberately omitted.
Hex values retain NIST's spelling; each local text file states its expected
verification result. Gensye did not generate these public signatures.

`tests/aegis_crypto.rs` also contains the independent NIST keyGen known answer
group 1 case 1 distributed by the pinned `fips205 0.5.0` crate. The upstream
keyGen projection is at the corresponding `SLH-DSA-keyGen-FIPS205` directory
of the same NIST ACVP repository.

These selected examples do not constitute a complete ACVP campaign, algorithm
certification, module validation or independent implementation audit.
