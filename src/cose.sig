(* cose.sig

   COSE — CBOR Object Signing and Encryption (RFC 8152 / RFC 9052) message
   *structures*, built on the vendored sml-cbor encoder/decoder.

   Scope: this library models the CBOR message layout of the COSE objects and
   the to-be-signed / to-be-MACed structures. It deliberately implements NO real
   cryptography — signatures, MAC tags and ciphertext are treated as opaque byte
   strings that the caller supplies and verifies out of band. This keeps the
   library pure, deterministic and dependency-light (it vendors only sml-cbor).

   All encoders emit RFC 8949 core-deterministic ("canonical") CBOR via
   Cbor.encodeCanonical, so output is stable and byte-identical across MLton and
   Poly/ML. Integer header labels and algorithm identifiers are signed CBOR
   integers (e.g. ES256 = -7). *)

signature COSE =
sig
  (* A COSE header parameter set. Common labels are surfaced as typed fields;
     any other label/value pairs are preserved verbatim in `rest`.
       1 = alg          (signed int algorithm identifier)
       2 = crit         (array of labels)
       3 = content type (int here; RFC also allows tstr)
       4 = kid          (byte string)
       5 = IV           (byte string)                                        *)
  type header =
    { alg         : IntInf.int option
    , crit        : IntInf.int list
    , contentType : IntInf.int option
    , kid         : string option
    , iv          : string option
    , rest        : (Cbor.t * Cbor.t) list }

  val emptyHeader : header

  (* Header parameter map as an unprotected header (a bare CBOR map). *)
  val headerToCbor   : header -> Cbor.t
  val headerFromCbor : Cbor.t -> header

  (* Protected header serialization: the canonical CBOR map wrapped as the
     bstr payload that COSE structures embed. Per RFC 8152, an empty header
     serializes to a zero-length byte string (not an encoded empty map). *)
  val encodeProtected : header -> string
  val decodeProtected : string -> header

  (* ---- message structures ----------------------------------------------- *)

  (* COSE_Sign1, CBOR tag 18:
       [ protected : bstr, unprotected : map, payload : bstr / nil, signature : bstr ] *)
  type sign1 =
    { protected     : header
    , unprotected   : header
    , payload       : string option   (* NONE encodes CBOR null *)
    , signatureBytes : string }

  (* COSE_Mac0, CBOR tag 17:
       [ protected, unprotected, payload : bstr / nil, tag : bstr ] *)
  type mac0 =
    { protected   : header
    , unprotected : header
    , payload     : string option
    , tag         : string }

  (* A single COSE_Signature inside a COSE_Sign:
       [ protected : bstr, unprotected : map, signature : bstr ] *)
  type cose_signature =
    { protected      : header
    , unprotected    : header
    , signatureBytes : string }

  (* COSE_Sign, CBOR tag 98:
       [ protected, unprotected, payload : bstr / nil, [ + COSE_Signature ] ] *)
  type sign =
    { protected   : header
    , unprotected : header
    , payload     : string option
    , signatures  : cose_signature list }

  (* COSE_Encrypt0, CBOR tag 16:
       [ protected, unprotected, ciphertext : bstr / nil ] *)
  type encrypt0 =
    { protected   : header
    , unprotected : header
    , ciphertext  : string option }

  val encodeSign1 : sign1 -> string
  val decodeSign1 : string -> sign1 option

  val encodeMac0 : mac0 -> string
  val decodeMac0 : string -> mac0 option

  val encodeSign : sign -> string
  val decodeSign : string -> sign option

  val encodeEncrypt0 : encrypt0 -> string
  val decodeEncrypt0 : string -> encrypt0 option

  (* The Sig_structure / MAC_structure that gets serialized to bstr as the
     to-be-signed / to-be-MACed bytes:
       [ context, body_protected : bstr, external_aad : bstr, payload : bstr ]
     `context` is "Signature1" (COSE_Sign1), "MAC0" (COSE_Mac0), "Signature" /
     "MAC" for the multi-recipient variants. Returns canonical CBOR bytes. *)
  val sigStructure :
    { context : string, bodyProtected : header, externalAad : string, payload : string }
    -> string
end
