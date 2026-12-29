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

      (* ---- received messages -------------------------------------------- *)
      fun hexOpt NONE = "NONE"
        | hexOpt (SOME s) = bytesToHex s
      fun hexList NONE = "NONE"
        | hexList (SOME l) = String.concatWith "," (List.map bytesToHex l)
      fun malformed f = (ignore (f ()); false) handle C.Malformed _ => true
      fun badProtected h = malformed (fn () => C.decodeProtected (hexToBytes h))
      fun isSign1 h = Option.isSome (C.decodeSign1 (hexToBytes h))
      fun header rest : C.header =
        { alg = NONE, crit = [], contentType = NONE, kid = NONE, iv = NONE
        , rest = rest }
      fun lbl n = Cbor.Uint (IntInf.fromInt n)
      fun roundTrip pairs =
        bytesToHex (Cbor.encodeCanonical
          (C.headerToCbor (C.headerFromCbor (Cbor.Map pairs))))

      val () = section "protected header bytes as received"
      (* {1: -7} with -7 as 38 06, and an unsorted {4: '1', 1: -7} *)
      val nonCanon = hexToBytes "8444a1013806a0f640"
      val () = checkBool "non-canonical message decodes"
                 (true, Option.isSome (C.decodeSign1 nonCanon))
      val () = checkString "non-canonical integer kept"
                 ("a1013806", hexOpt (C.receivedProtected nonCanon))
      val () = checkString "map order kept"
                 ("a20441310126",
                  hexOpt (C.receivedProtected (hexToBytes "d28446a20441310126a0f640")))
      val () = checkString "its Sig_structure covers those bytes"
                 ("846a5369676e61747572653144a10138064043616263",
                  bytesToHex (C.sigStructure1
                    { bodyProtected = valOf (C.receivedProtected nonCanon)
                    , externalAad = "", payload = "abc" }))
      val () = checkString "Encrypt0" ("a10126", hexOpt (C.receivedProtected eEnc))
      val () = checkString "Sign: body" ("", hexOpt (C.receivedProtected sEnc))
      val () = checkString "Sign: signers"
                 ("a10126", hexList (C.receivedSignerProtected sEnc))
      val () = checkString "Sign: signer bytes kept"
                 ("a1013806,",
                  hexList (C.receivedSignerProtected
                    (hexToBytes "8440a0f6828344a1013806a0408340a040")))
      val () = checkString "Sign1 has no signers" ("NONE",
                  hexList (C.receivedSignerProtected nonCanon))
      val () = checkString "trailing byte -> NONE" ("NONE",
                  hexOpt (C.receivedProtected (nonCanon ^ "x")))
      val () = checkString "other tag -> NONE" ("NONE",
                  hexOpt (C.receivedProtected (hexToBytes "c18440a0f640")))

      val () = checkString "unprotected field not a map -> NONE" ("NONE",
                  hexOpt (C.receivedProtected (hexToBytes "844005f640")))

      val () = section "structures by message type"
      (* RFC 8152 C.1.1: one signer, empty body header *)
      val () = checkString "Signature (5 elements)"
                 ("85695369676e61747572654043a1012640\
                  \54546869732069732074686520636f6e74656e742e",
                  bytesToHex (C.sigStructureMulti
                    { bodyProtected = "", signProtected = hexToBytes "a10126"
                    , externalAad = "", payload = payload }))
      val () = checkString "Signature1 == sigStructure"
                 (sigStructHex, bytesToHex (C.sigStructure1
                    { bodyProtected = hexToBytes "a10126", externalAad = ""
                    , payload = payload }))
      val () = checkString "MAC0 == sigStructure"
                 (bytesToHex (C.sigStructure
                    { context = "MAC0", bodyProtected = protected
                    , externalAad = "x", payload = payload }),
                  bytesToHex (C.macStructure
                    { context = "MAC0", bodyProtected = hexToBytes "a10126"
                    , externalAad = "x", payload = payload }))
      val () = checkString "Encrypt0 (3 elements)"
                 ("8368456e63727970743043a101014178",
                  bytesToHex (C.encStructure
                    { context = "Encrypt0", protected = hexToBytes "a10101"
                    , externalAad = "x" }))
      val () = checkString "h'a0' becomes a zero-length bstr"
                 ("8368456e6372797074304040",
                  bytesToHex (C.encStructure
                    { context = "Encrypt0", protected = "\160", externalAad = "" }))
      val () = checkString "so does an empty map with a long count"
                 ("8368456e6372797074304040",
                  bytesToHex (C.encStructure
                    { context = "Encrypt0", protected = hexToBytes "b90000"
                    , externalAad = "" }))
      val () = checkBool "sigStructure rejects \"Signature\""
                 (true, (ignore (C.sigStructure
                    { context = "Signature", bodyProtected = C.emptyHeader
                    , externalAad = "", payload = payload }); false)
                  handle Fail _ => true)

      val () = section "text values for labels 1-3"
      val () = checkString "text content type kept" ("a103626162",
                 roundTrip [(lbl 3, Cbor.Text "ab")])
      val () = checkString "text alg kept" ("a101626162",
                 roundTrip [(lbl 1, Cbor.Text "ab")])
      val () = checkString "crit with a text label kept" ("a1028201626162",
                 roundTrip [(lbl 2, Cbor.Array [lbl 1, Cbor.Text "ab"])])
      val textual = C.headerFromCbor
                      (Cbor.Map [(lbl 3, Cbor.Text "ab"), (lbl 1, lbl 5)])
      val () = checkBool "text pair is in rest"
                 (true, #contentType textual = NONE
                        andalso #alg textual = SOME (IntInf.fromInt 5)
                        andalso List.length (#rest textual) = 1)

      (* a verifier that rejects unknown crit labels must still see the 5 *)
      val mixed = C.headerFromCbor
                    (Cbor.Map [(lbl 2, Cbor.Array [lbl 5, Cbor.Text "ab"])])
      val () = checkBool "crit keeps its integer labels"
                 (true, #crit mixed = [IntInf.fromInt 5]
                        andalso List.length (#rest mixed) = 1)
      val () = checkString "and still encodes as received" ("a1028205626162",
                 bytesToHex (C.encodeProtected mixed))
      val () = checkBool "crit and rest that disagree"
                 (true, malformed (fn () => C.encodeProtected
                    { alg = NONE, crit = [IntInf.fromInt 6], contentType = NONE
                    , kid = NONE, iv = NONE, rest = #rest mixed }))

      val () = section "invalid values for labels 1-5"
      val () = checkBool "bstr alg" (true, badProtected "a10140")
      val () = checkBool "crit not an array" (true, badProtected "a10201")
      val () = checkBool "empty crit" (true, badProtected "a10280")
      val () = checkBool "bstr in crit" (true, badProtected "a1028140")
      val () = checkBool "bstr content type" (true, badProtected "a10340")
      val () = checkBool "integer kid" (true, badProtected "a10401")
      val () = checkBool "text IV" (true, badProtected "a10560")
      val () = checkBool "in a message -> NONE" (false, isSign1 "8440a10401f640")

      val () = section "duplicate labels"
      val () = checkBool "typed label" (true, badProtected "a201260127")
      val () = checkBool "other label, two encodings"
                 (true, badProtected "a30901613100190009f6")
      val () = checkBool "in a message -> NONE" (false, isSign1 "8440a201260127f640")
      val () = checkBool "distinct labels accepted"
                 (false, badProtected "a4012620012101613100")
      val () = checkBool "encode: rest repeats alg"
                 (true, malformed (fn () => C.encodeProtected
                    { alg = SOME (IntInf.fromInt ~7), crit = [], contentType = NONE
                    , kid = NONE, iv = NONE, rest = [(lbl 1, lbl 7)] }))
      val () = checkBool "encode: rest repeats itself"
                 (true, malformed (fn () => C.headerToCbor
                    (header [(lbl 9, lbl 1), (lbl 8, lbl 1), (lbl 9, lbl 2)])))

      val () = checkBool "unprotected header -> NONE" (false, isSign1 "8440a209010902f640")
      (* {7: {1: 0, 1: 1}}, {7: [{...}]}, {7: 1({...})}: decodes, cannot encode *)
      val () = checkBool "map in a value" (true, badProtected "a107a201000101")
      val () = checkBool "map in an array" (true, badProtected "a10781a201000101")
      val () = checkBool "map in a tag" (true, badProtected "a107c1a201000101")
      val () = checkBool "map in a value -> NONE" (false, isSign1 "8440a107a201000101f640")
      val () = checkBool "map in a value, distinct keys"
                 (false, badProtected "a107a201000200")
      val () = checkBool "encode: map in a value"
                 (true, malformed (fn () => C.headerToCbor
                    (header [(lbl 7, Cbor.Map [(lbl 1, lbl 0), (lbl 1, lbl 1)])])))

      (* {1: 0, 1: 1} as the protected header; {9: 0, 1: 1} must pass *)
      fun decodes protected =
        let
          val p = "45" ^ protected
          fun ok f hex = Option.isSome (f (hexToBytes hex))
        in
          [ ok C.decodeSign1 ("84" ^ p ^ "a0f640"), ok C.decodeMac0 ("84" ^ p ^ "a0f640")
          , ok C.decodeEncrypt0 ("83" ^ p ^ "a0f6"), ok C.decodeSign ("84" ^ p ^ "a0f680")
          , ok C.decodeSign ("8440a0f68183" ^ p ^ "a040") ]
        end
      val () = checkBool "protected header, every message type -> NONE"
                 (true, decodes "a201000101" = [false, false, false, false, false])
      val () = checkBool "distinct labels, every message type"
                 (true, decodes "a209000101" = [true, true, true, true, true])
      (* the same label in a longer encoding is still the same label *)
      val () = checkBool "label repeated as 01 and 1801" (true, badProtected "a20100180101")

      val () = section "64-bit integer limits"
      val two64 = IntInf.pow (IntInf.fromInt 2, 64)
      fun algOf hex = Option.map IntInf.toString (#alg (C.decodeProtected (hexToBytes hex)))
      fun withAlg n : C.header =
        { alg = SOME n, crit = [], contentType = NONE, kid = NONE, iv = NONE, rest = [] }
      val () = checkBool "decode alg 2^64 - 1"
                 (true, algOf "a1011bffffffffffffffff" = SOME "18446744073709551615")
      val () = checkBool "decode alg -2^64"
                 (true, algOf "a1013bffffffffffffffff" = SOME "~18446744073709551616")
      val () = checkString "encode alg 2^64 - 1" ("a1011bffffffffffffffff",
                 bytesToHex (C.encodeProtected (withAlg (two64 - IntInf.fromInt 1))))
      val () = checkString "encode alg -2^64" ("a1013bffffffffffffffff",
                 bytesToHex (C.encodeProtected (withAlg (IntInf.~ two64))))
      (* no CBOR integer holds these; the old sml-cbor wrote alg 0 *)
      val () = checkBool "encode alg 2^64" (true, malformed (fn () => C.encodeProtected (withAlg two64)))
      val () = checkBool "encode alg -2^64 - 1"
                 (true, malformed (fn () => C.encodeProtected
                                       (withAlg (IntInf.~ two64 - IntInf.fromInt 1))))
      (* a bignum (tag 2) is not the CBOR integer that RFC 9052 asks for *)
      val () = checkBool "bignum alg" (true, badProtected "a101c249010000000000000000")

      val () = section "trailing bytes"
      val () = checkBool "message alone" (true, isSign1 "8440a0f640")
      val () = checkBool "message + 00ff" (false, isSign1 "8440a0f64000ff")
      val () = checkBool "tagged message + 00" (false, isSign1 (sign1Hex ^ "00"))
      val () = checkBool "protected map + ff" (true, badProtected "a10126ff")
      (* every head width, nesting, tags, simple values and floats *)
      val wide = "a80901\
                 \0a1b8000000000000000\
                 \0b5803616263\
                 \0c59000161\
                 \0d7a0000000161\
                 \0e8401c10282f6f8ff80\
                 \0fa201a00280\
                 \10fb3ff0000000000000"
      val () = checkBool "all head forms measured" (false, badProtected wide)
      val () = checkBool "all head forms + 00" (true, badProtected (wide ^ "00"))

      val () = section "headers that are not maps"
      val () = checkBool "invalid CBOR" (true, badProtected "ff")
      val () = checkBool "truncated map" (true, badProtected "a101")
      val () = checkBool "protected integer" (true, badProtected "05")
      val () = checkBool "headerFromCbor" (true, malformed (fn () => C.headerFromCbor (lbl 5)))
      val () = checkBool "unprotected integer -> NONE" (false, isSign1 "844005f640")
      val () = checkBool "h'a0' is an empty header" (false, badProtected "a0")
    in
      Harness.run ()
    end

  val run = runAll
end
