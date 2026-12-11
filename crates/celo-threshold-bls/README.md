# celo-threshold-bls

Threshold BLS signatures over BLS12-377, with blind signing based on
[eprint 2018/733](https://eprint.iacr.org/2018/733.pdf). A user can get a
message signed without showing it to the signers, and a group of `n` signers
produces a signature only when `t` of them take part.

This is a beta. The API can still change before 0.3.0.

## Usage

The package is `celo-threshold-bls`; the library it provides is
`threshold_bls`. Key generation takes an RNG implementing `rand_core` 0.6,
which `rand` 0.8 provides.

```toml
[dependencies]
celo-threshold-bls = "=0.3.0-beta.1"
rand = "0.8"
```

```rust
use threshold_bls::{
    schemes::bls12_377::G2Scheme as SigScheme,
    sig::{Scheme, SignatureScheme},
};

let (private, public) = SigScheme::keypair(&mut rand::thread_rng());
let msg = b"hello";
let sig = SigScheme::sign(&private, &msg[..]).unwrap();
SigScheme::verify(&public, &msg[..], &sig).expect("signature should verify");
```

`G2Scheme` puts public keys on G2 (96 bytes) and signatures on G1 (48 bytes),
as Celo's bindings do; `G1Scheme` swaps the two. The
[crate documentation](https://docs.rs/celo-threshold-bls) has worked examples
for blind and threshold signing.

## Wire format

Keys, signatures, shares and polynomials serialize with bincode 1.x, and those
bytes are what Celo's C, WASM and JVM bindings exchange. They are documented in
[`docs/wire-format.md`](https://github.com/celo-org/celo-threshold-bls-rs/blob/main/docs/wire-format.md)
and pinned by test vectors, so a change to them is a breaking change.

RustSec lists bincode 1.x as unmaintained
([RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141)), and
`cargo deny` with its default settings reports it. The crate stays on it
because its encoding is the wire format.

## Security

- This software has not been audited. Use it at your own risk.
- The arithmetic is not constant-time. Multiplying by a private key, share or
  blinding factor branches on the scalar's bits, and arkworks, which does the
  arithmetic, makes no constant-time claims.
- Secrets are not wiped from memory when dropped. Their `Debug` and `Display`
  output is redacted.

## License

Apache-2.0
