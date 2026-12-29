(* cbor.sig — CBOR (RFC 8949) encoder/decoder signature *)
signature CBOR =
sig
  datatype t
    = Uint   of IntInf.int
    | Nint   of IntInf.int
    | Bytes  of string
    | Text   of string
    | Array  of t list
    | Map    of (t * t) list
    | Tag    of IntInf.int * t
    | Simple of int
    | Float  of real

  (* Raised by `encode` and `encodeCanonical` for a value CBOR cannot
     represent: a `Uint`, `Nint` or `Tag` argument outside 0 .. 2^64-1, or a
     `Simple` outside 0..23 and 32..255. *)
  exception EncodeError of string

  (* Raised by `decode` on malformed or truncated input. *)
  exception DecodeError of string

  (* Definite lengths, shortest-form heads, and each float in the shortest of
     half, single or double precision that holds its exact value (every NaN
     is written as f9 7e 00). Map entries keep their order. *)
  val encode : t -> string

  (* Encode using RFC 8949 Section 4.2.1 Core Deterministic Encoding:
     shortest-form integers/lengths/floats, definite-length items only, and
     map keys sorted in bytewise lexicographic order of their
     canonical-encoded key bytes. Recurses into nested arrays and maps.
     Raises `EncodeError` if two keys of one map encode identically. *)
  val encodeCanonical : t -> string

  val decode : string -> t
end
