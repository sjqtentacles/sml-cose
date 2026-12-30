# sml-cose

[![CI](https://github.com/sjqtentacles/sml-cose/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-cose/actions/workflows/ci.yml)

**COSE** — CBOR Object Signing and Encryption ([RFC 8152](https://www.rfc-editor.org/rfc/rfc8152)
/ [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)) message *structures* in pure
Standard ML, built on the vendored [`sml-cbor`](https://github.com/sjqtentacles/sml-cbor)
encoder/decoder.

This library models the **CBOR message layout** of the COSE objects and the
to-be-signed / to-be-MACed structures. It deliberately implements **no real
cryptography** — signatures, MAC tags and ciphertext are opaque byte strings that
the caller supplies and verifies out of band. The result is pure, deterministic,
and dependency-light (it vendors only `sml-cbor`), and is byte-identical under
both [MLton](http://mlton.org/) and [Poly/ML](https://www.polyml.org/).

> **Scope decision vs. the plan.** The original plan listed optional crypto
> (Ed25519 etc.). This repo keeps signing/verification out of scope and models
> signatures as opaque bytes, so `sml-cose` stays a pure structural codec over
> `sml-cbor`. A signing layer can wrap it later (e.g. via `sml-ed25519`) by
> feeding `sigStructure`'s output to a signer and storing the result in
> `signatureBytes`.

## Status

- 98 assertions, green on MLton and Poly/ML (byte-identical output).
- Vendors `sml-cbor` (Layout B), so the repo builds standalone.
- Validated against the **RFC 8152 Appendix C.2.1** COSE_Sign1 known-answer
  vector: the encoded message **and** the `Sig_structure` to-be-signed bytes are
  byte-exact, and the canonical CBOR decodes back to the typed structure.
- All output uses `Cbor.encodeCanonical` (RFC 8949 §4.2.1 core deterministic
  encoding), so map keys are sorted and lengths are shortest-form.

## Supported structures

| Type | CBOR tag | Layout |
| --- | --- | --- |
| `COSE_Sign1` | 18 | `[ protected, unprotected, payload, signature ]` |
| `COSE_Mac0` | 17 | `[ protected, unprotected, payload, tag ]` |
| `COSE_Sign` | 98 | `[ protected, unprotected, payload, [ COSE_Signature ] ]` |
| `COSE_Encrypt0` | 16 | `[ protected, unprotected, ciphertext ]` |

`protected` is a `bstr` wrapping a canonical CBOR header map (empty header → empty
byte string, per RFC 8152); `unprotected` is a bare CBOR map; `payload`/
`ciphertext` are `bstr` or CBOR `null` (modeled as `string option`).

## Install

With [`smlpkg`](https://github.com/diku-dk/smlpkg):

```
smlpkg add github.com/sjqtentacles/sml-cose
smlpkg sync
```

The library MLB (`src/cose.mlb`) pulls in the vendored `sml-cbor` and brings
`structure Cose` (alongside `Cbor`) into scope.

## Demo

`make example` runs [`examples/demo.sml`](examples/demo.sml), building the RFC
8152 C.2.1 COSE_Sign1 object and printing its canonical CBOR:

```
sml-cose demo
=============
RFC 8152 C.2.1 COSE_Sign1 (alg ES256 = -7, kid "11")

protected header (CBOR) : a10126
Sig_structure (TBS)     : 846a5369676e61747572653143a101264054546869732069732074686520636f6e74656e742e

Encoded COSE_Sign1 (canonical CBOR):
  d28443a10126a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36

Decoded back:
  alg       : -7
  kid       : 11
  payload   : This is the content.
  signature : 64 bytes
```

## API

```sml
type header =
  { alg         : IntInf.int option       (* label 1: signed-int alg id *)
  , crit        : IntInf.int list          (* label 2 *)
  , contentType : IntInf.int option        (* label 3 *)
  , kid         : string option            (* label 4: byte string *)
  , iv          : string option            (* label 5: byte string *)
  , rest        : (Cbor.t * Cbor.t) list } (* everything else, verbatim *)

exception Malformed of string                     (* a header COSE does not allow *)

val emptyHeader     : header
val headerToCbor    : header -> Cbor.t            (* unprotected map *)
val headerFromCbor  : Cbor.t -> header
val encodeProtected : header -> string            (* canonical bstr payload *)
val decodeProtected : string -> header

type sign1 = { protected : header, unprotected : header
             , payload : string option, signatureBytes : string }
type mac0  = { protected : header, unprotected : header
             , payload : string option, tag : string }
type cose_signature = { protected : header, unprotected : header
                      , signatureBytes : string }
type sign  = { protected : header, unprotected : header
             , payload : string option, signatures : cose_signature list }
type encrypt0 = { protected : header, unprotected : header
                , ciphertext : string option }

val encodeSign1    : sign1 -> string      val decodeSign1    : string -> sign1 option
val encodeMac0     : mac0 -> string       val decodeMac0     : string -> mac0 option
val encodeSign     : sign -> string       val decodeSign     : string -> sign option
val encodeEncrypt0 : encrypt0 -> string   val decodeEncrypt0 : string -> encrypt0 option

(* protected headers exactly as transmitted, for verifying *)
val receivedProtected       : string -> string option
val receivedSignerProtected : string -> string list option

(* the to-be-signed / to-be-MACed / additional-data bytes, from header bytes *)
val sigStructure1 :
  { bodyProtected : string, externalAad : string, payload : string } -> string
val sigStructureMulti :
  { bodyProtected : string, signProtected : string
  , externalAad : string, payload : string } -> string
val macStructure :
  { context : string, bodyProtected : string
  , externalAad : string, payload : string } -> string
val encStructure :
  { context : string, protected : string, externalAad : string } -> string

(* the 4-element form for a header you are sending; not for verifying *)
val sigStructure :
  { context : string, bodyProtected : header, externalAad : string, payload : string }
  -> string
```

| Function | Behavior |
| --- | --- |
| `encodeSign1 s` | canonical CBOR for the tag-18 COSE_Sign1 object |
| `decodeSign1 b` | parse a (tagged or untagged) COSE_Sign1; `NONE` on any structural mismatch |
| `encodeProtected h` | the canonical CBOR header map as the `bstr` payload (empty header → `""`) |
| `receivedProtected b` | the body's protected header bytes of an encoded message, exactly as transmitted |
| `sigStructure1`, `sigStructureMulti`, `macStructure`, `encStructure` | the `Sig_structure` (4 elements for COSE_Sign1, 5 for a COSE_Sign signer), `MAC_structure` and `Enc_structure`, built from protected header bytes |
| `sigStructure {...}` | the `["Signature1"/"MAC0"/"MAC", body_protected, external_aad, payload]` array for a typed header, canonically encoded; raises `Fail` for `"Signature"` |

### Verifying a received message

Build the bytes to verify from the message as received, not from the decoded
header:

```sml
(* bytes : string is the received COSE_Sign1; verify is your signature check *)
case (Cose.decodeSign1 bytes, Cose.receivedProtected bytes) of
  (SOME { payload = SOME payload, signatureBytes, ... }, SOME bodyProtected) =>
    verify (Cose.sigStructure1 { bodyProtected = bodyProtected
                               , externalAad = "", payload = payload }
           , signatureBytes)
| _ => false
```

| Message | Bytes to verify |
| --- | --- |
| `COSE_Sign1` | `sigStructure1` with `receivedProtected` |
| `COSE_Sign`, each signer | `sigStructureMulti` with `receivedProtected` and that signer's entry of `receivedSignerProtected` |
| `COSE_Mac0` | `macStructure` with context `"MAC0"` and `receivedProtected` |
| `COSE_Encrypt0` | `encStructure` with context `"Encrypt0"` and `receivedProtected` (the AEAD additional data) |

`sigStructure` takes a typed header and is only for messages you create.

### Conventions

- **Verifying: call `receivedProtected`, never `sigStructure`.** COSE senders
  need not encode headers canonically, and the signature or tag covers the bytes
  they sent. A decoded header no longer has those bytes: `sigStructure` and the
  encoders write it canonically, so a valid message can fail to verify. See
  [Verifying a received message](#verifying-a-received-message).
- **Malformed headers.** A repeated label, a non-map, bytes after the map, or a
  label 1-5 with a value of the wrong type (or a repeated key in a map inside a
  header value) raises `Malformed` from the header
  functions and gives `NONE` from the message decoders. COSE also allows a text
  `alg`, a text content type and text labels in `crit`; such a pair is kept in
  `rest`, with `alg` or the content type `NONE` and `crit` listing only the
  integer labels, so check `rest` before treating `alg` or `crit` as absent.
- **Bytes as `string`.** `kid`, `iv`, signatures, MAC tags, payloads and
  ciphertext are raw byte strings (one char per byte, 0–255), matching the rest
  of the sjqtentacles crypto/codec family. Tests express them as hex.
- **Signed integer labels.** Algorithm identifiers and header labels are CBOR
  signed integers, so ES256 = `-7` round-trips as `Cbor.Nint`. Those range from
  `-2^64` to `2^64 - 1`; encoding a value outside that raises `Malformed`, and a
  bignum (tag 2 or 3) in place of an integer is rejected.
- **`payload = NONE`** encodes a detached payload as CBOR `null` (`0xf6`).
- **No crypto.** This repo only lays out the COSE/CBOR structures; producing or
  verifying `signatureBytes`/`tag` is the caller's responsibility.

## Build & test

```
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run examples/demo.sml
make clean
```

## Layout

```
src/cose.{sig,sml,mlb}                     the Cose facade
lib/github.com/sjqtentacles/sml-cbor/...   vendored CBOR codec
test/                                       harness + RFC 8152 vectors
examples/                                   deterministic demo
```

## License

MIT — see [LICENSE](LICENSE).
