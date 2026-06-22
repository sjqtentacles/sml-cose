(* Tests for sml-cose: COSE message structure encode/decode against the RFC 8152
   Appendix C.2.1 COSE_Sign1 known-answer vector, the C.2.1 Sig_structure, header
   map handling, and deterministic canonical round-trips for the other types.

   Byte strings are written as hex and converted with the helpers below. *)

structure Tests =
struct
  open Harness
  structure C = Cose

  (* ---- hex <-> bytes ----------------------------------------------------- *)

  fun hexDigit c =
    if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
    else if c >= #"a" andalso c <= #"f" then Char.ord c - Char.ord #"a" + 10
    else if c >= #"A" andalso c <= #"F" then Char.ord c - Char.ord #"A" + 10
    else raise Fail "bad hex"

  fun hexToBytes s =
    let
      val cs = String.explode s
      fun go [] = []
        | go (a :: b :: rest) =
            Char.chr (hexDigit a * 16 + hexDigit b) :: go rest
        | go _ = raise Fail "odd hex length"
    in String.implode (go cs) end

  fun bytesToHex s =
    String.concat (List.map (fn c =>
      let val v = Char.ord c
          fun d x = String.str (String.sub ("0123456789abcdef", x))
      in d (v div 16) ^ d (v mod 16) end) (String.explode s))

  (* ---- RFC 8152 Appendix C.2.1 ------------------------------------------- *)

  val sigHex =
    "8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e\
    \2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36"

  (* the full tagged COSE_Sign1 message *)
  val sign1Hex =
    "d28443a10126a10442313154546869732069732074686520636f6e74656e742e\
    \58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b01\
    \17e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36"

  (* Sig_structure ["Signature1", h'a10126', h'', 'This is the content.'] *)
  val sigStructHex =
    "846a5369676e61747572653143a101264054546869732069732074686520636f\
    \6e74656e742e"

  val payload = "This is the content."

  val protected : C.header =
    { alg = SOME (IntInf.fromInt ~7), crit = [], contentType = NONE
    , kid = NONE, iv = NONE, rest = [] }

  val unprotected : C.header =
    { alg = NONE, crit = [], contentType = NONE
    , kid = SOME (hexToBytes "3131"), iv = NONE, rest = [] }

  val sign1 : C.sign1 =
    { protected = protected
    , unprotected = unprotected
    , payload = SOME payload
    , signatureBytes = hexToBytes sigHex }

  fun runAll () =
    let
      (* ---- header serialization --------------------------------------- *)
      val () = section "protected header (RFC 8152 C.2.1)"
      val () = checkString "encode {1:-7} -> a10126"
                 ("a10126", bytesToHex (C.encodeProtected protected))
      val () = checkString "empty protected header -> empty bstr"
                 ("", bytesToHex (C.encodeProtected C.emptyHeader))
      val dec = C.decodeProtected (hexToBytes "a10126")
      val () = checkBool "decode protected alg = -7"
                 (true, #alg dec = SOME (IntInf.fromInt ~7))

      val () = section "unprotected header map"
      val uhdr = C.headerFromCbor (C.headerToCbor unprotected)
      val () = checkBool "kid round-trips" (true, #kid uhdr = SOME "11")

      (* ---- COSE_Sign1 known-answer ------------------------------------ *)
      val () = section "COSE_Sign1 encode (RFC 8152 C.2.1)"
      val () = checkString "canonical CBOR == RFC bytes"
                 (sign1Hex, bytesToHex (C.encodeSign1 sign1))

      val () = section "Sig_structure (RFC 8152 C.2.1)"
      val ss = C.sigStructure
                 { context = "Signature1", bodyProtected = protected
                 , externalAad = "", payload = payload }
      val () = checkString "to-be-signed bytes == RFC bytes"
                 (sigStructHex, bytesToHex ss)

      val () = section "COSE_Sign1 decode (RFC 8152 C.2.1)"
      val () = case C.decodeSign1 (hexToBytes sign1Hex) of
                 NONE => check "decodes" false
               | SOME s =>
                   ( check "decodes" true
                   ; checkBool "alg = -7"
                       (true, #alg (#protected s) = SOME (IntInf.fromInt ~7))
                   ; checkBool "kid = '11'"
                       (true, #kid (#unprotected s) = SOME "11")
                   ; checkBool "payload"
                       (true, #payload s = SOME payload)
                   ; checkString "signature bytes" (sigHex, bytesToHex (#signatureBytes s))
                   ; checkString "re-encode == RFC bytes"
                       (sign1Hex, bytesToHex (C.encodeSign1 s)) )
      val () = checkBool "decode garbage -> NONE"
                 (true, not (Option.isSome (C.decodeSign1 "not cbor")))

      (* ---- COSE_Mac0 round-trip --------------------------------------- *)
      val () = section "COSE_Mac0 round-trip (tag 17)"
      val mac0 : C.mac0 =
        { protected = protected, unprotected = C.emptyHeader
        , payload = SOME payload, tag = hexToBytes "726043745027214f" }
      val mEnc = C.encodeMac0 mac0
      val () = checkString "tag 17 prefix" ("d1", String.substring (bytesToHex mEnc, 0, 2))
      val () = case C.decodeMac0 mEnc of
                 NONE => check "Mac0 decodes" false
               | SOME m =>
                   ( check "Mac0 decodes" true
                   ; checkBool "Mac0 payload" (true, #payload m = SOME payload)
                   ; checkString "Mac0 tag" ("726043745027214f", bytesToHex (#tag m))
                   ; checkString "Mac0 re-encode stable" (bytesToHex mEnc, bytesToHex (C.encodeMac0 m)) )

      (* ---- COSE_Sign round-trip --------------------------------------- *)
      val () = section "COSE_Sign round-trip (tag 98)"
      val cosesig : C.cose_signature =
        { protected = protected, unprotected = unprotected
        , signatureBytes = hexToBytes sigHex }
      val signMsg : C.sign =
        { protected = C.emptyHeader, unprotected = C.emptyHeader
        , payload = SOME payload, signatures = [cosesig] }
      val sEnc = C.encodeSign signMsg
      val () = checkString "tag 98 prefix" ("d862", String.substring (bytesToHex sEnc, 0, 4))
      val () = case C.decodeSign sEnc of
                 NONE => check "Sign decodes" false
               | SOME s =>
                   ( check "Sign decodes" true
                   ; checkInt "one signature" (1, List.length (#signatures s))
                   ; checkBool "Sign payload" (true, #payload s = SOME payload)
                   ; checkString "Sign re-encode stable" (bytesToHex sEnc, bytesToHex (C.encodeSign s)) )

      (* ---- COSE_Encrypt0 round-trip ----------------------------------- *)
      val () = section "COSE_Encrypt0 round-trip (tag 16)"
      val enc0 : C.encrypt0 =
        { protected = protected
        , unprotected = { alg = NONE, crit = [], contentType = NONE
                        , kid = NONE, iv = SOME (hexToBytes "89f52f65a1c580933b5261a7"), rest = [] }
        , ciphertext = SOME (hexToBytes "deadbeef") }
      val eEnc = C.encodeEncrypt0 enc0
      val () = checkString "tag 16 prefix" ("d0", String.substring (bytesToHex eEnc, 0, 2))
      val () = case C.decodeEncrypt0 eEnc of
                 NONE => check "Encrypt0 decodes" false
               | SOME e =>
                   ( check "Encrypt0 decodes" true
                   ; checkBool "Encrypt0 IV" (true, #iv (#unprotected e) = SOME (hexToBytes "89f52f65a1c580933b5261a7"))
                   ; checkBool "Encrypt0 ciphertext" (true, #ciphertext e = SOME (hexToBytes "deadbeef"))
                   ; checkString "Encrypt0 re-encode stable" (bytesToHex eEnc, bytesToHex (C.encodeEncrypt0 e)) )

      (* ---- nil payload ------------------------------------------------- *)
      val () = section "detached (nil) payload"
      val detached : C.sign1 =
        { protected = protected, unprotected = unprotected
        , payload = NONE, signatureBytes = hexToBytes sigHex }
      val () = case C.decodeSign1 (C.encodeSign1 detached) of
                 SOME s => checkBool "nil payload round-trips" (true, #payload s = NONE)
               | NONE => check "nil payload round-trips" false
    in
      Harness.run ()
    end

  val run = runAll
end
