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
  (* Raised by the header functions below, and by every encoder, for a header
     that COSE does not allow; the string says why. The message decoders return
     NONE instead. *)
  exception Malformed of string

  (* A COSE header parameter set. Common labels are surfaced as typed fields;
     any other label/value pairs are preserved verbatim in `rest`.
       1 = alg          (signed int algorithm identifier)
       2 = crit         (array of labels)
       3 = content type (int)
       4 = kid          (byte string)
       5 = IV           (byte string)
     COSE also allows a text alg, a text content type and text labels in crit.
     The typed fields cannot hold those, so when one is received the whole pair
     is in `rest`, alg or contentType is NONE, and crit has only the integer
     labels ([] if there are none): check `rest` too before treating alg or
     crit as absent. To encode such a header leave its crit as it was. *)
  type header =
    { alg         : IntInf.int option
    , crit        : IntInf.int list
    , contentType : IntInf.int option
    , kid         : string option
    , iv          : string option
    , rest        : (Cbor.t * Cbor.t) list }

  val emptyHeader : header

  (* Header parameter map as an unprotected header (a bare CBOR map).
     headerToCbor raises Malformed if a label occurs twice, counting the typed
     fields, or a value has no CBOR encoding. headerFromCbor raises Malformed if
     the item is not a map, a label occurs twice, or a label 1-5 has a value of a
     type COSE does not allow. A map inside a value may not repeat a key either. *)
  val headerToCbor   : header -> Cbor.t
  val headerFromCbor : Cbor.t -> header

  (* Protected header serialization: the canonical CBOR map wrapped as the
     bstr payload that COSE structures embed. Per RFC 8152, an empty header
     serializes to a zero-length byte string (not an encoded empty map).
     decodeProtected raises Malformed for invalid CBOR, for bytes after the map,
     and wherever headerFromCbor does. *)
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

  (* Each decoder takes the tagged or the bare message and returns NONE for
     anything malformed, including bytes left over after the message. Encoding a
     decoded message writes its protected headers canonically, which may differ
     from the bytes that were signed; see receivedProtected. *)
  val encodeSign1 : sign1 -> string
  val decodeSign1 : string -> sign1 option

  val encodeMac0 : mac0 -> string
  val decodeMac0 : string -> mac0 option

  val encodeSign : sign -> string
  val decodeSign : string -> sign option

  val encodeEncrypt0 : encrypt0 -> string
  val decodeEncrypt0 : string -> encrypt0 option

  (* The body's protected header exactly as transmitted, from an encoded message
     of any of the four types; NONE if no decoder above accepts it. Senders need
     not encode headers canonically, and signatures and tags cover the bytes they
     sent, so pass these bytes (not a re-encoded header) to the structure
     builders below when verifying. *)
  val receivedProtected : string -> string option

  (* The same for each COSE_Signature of a COSE_Sign message, in order. *)
  val receivedSignerProtected : string -> string list option

  (* The structures that get signed, MACed or used as AEAD additional data, as
     canonical CBOR bytes. Protected headers are given as bytes, from
     encodeProtected or receivedProtected; an encoded empty map (h'a0') is
     replaced by the zero-length string these structures call for.

       sigStructure1      COSE_Sign1:
         [ "Signature1", body_protected, external_aad, payload ]
       sigStructureMulti  one signer of a COSE_Sign:
         [ "Signature", body_protected, sign_protected, external_aad, payload ]
       macStructure       context "MAC0" or "MAC":
         [ context, body_protected, external_aad, payload ]
       encStructure       context "Encrypt0", "Encrypt", "Enc_Recipient", ...:
         [ context, protected, external_aad ] *)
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

  (* For SENDING only. The 4-element Sig_structure / MAC_structure for a header:
       [ context, body_protected : bstr, external_aad : bstr, payload : bstr ]
     `context` is "Signature1", "MAC0" or "MAC". The header is encoded
     canonically, so a valid message from another sender can fail to verify
     against it: to verify, use sigStructure1 or macStructure with
     receivedProtected. Raises Fail for "Signature", whose
     structure has a fifth element: use sigStructureMulti. *)
  val sigStructure :
    { context : string, bodyProtected : header, externalAad : string, payload : string }
    -> string
end
