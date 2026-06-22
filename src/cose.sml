(* cose.sml

   COSE (RFC 8152 / RFC 9052) message *structures* over the vendored sml-cbor.
   No real cryptography: signatures, MAC tags and ciphertext are opaque byte
   strings. All output is RFC 8949 core-deterministic CBOR (Cbor.encodeCanonical),
   so it is stable and byte-identical under MLton and Poly/ML. *)

structure Cose :> COSE =
struct
  type header =
    { alg         : IntInf.int option
    , crit        : IntInf.int list
    , contentType : IntInf.int option
    , kid         : string option
    , iv          : string option
    , rest        : (Cbor.t * Cbor.t) list }

  val emptyHeader : header =
    { alg = NONE, crit = [], contentType = NONE
    , kid = NONE, iv = NONE, rest = [] }

  (* ---- signed-integer <-> CBOR ------------------------------------------- *)

  val zero = IntInf.fromInt 0
  val one  = IntInf.fromInt 1

  fun intToCbor (n : IntInf.int) : Cbor.t =
    if n >= zero then Cbor.Uint n else Cbor.Nint (IntInf.~ n - one)

  fun cborToInt (Cbor.Uint n) = SOME n
    | cborToInt (Cbor.Nint n) = SOME (IntInf.~ one - n)
    | cborToInt _ = NONE

  fun lbl n = Cbor.Uint (IntInf.fromInt n)
  fun isLbl n (Cbor.Uint m, _) = m = IntInf.fromInt n
    | isLbl _ _ = false

  (* ---- header map <-> CBOR ----------------------------------------------- *)

  fun headerToPairs (h : header) : (Cbor.t * Cbor.t) list =
    (case #alg h of SOME a => [(lbl 1, intToCbor a)] | NONE => [])
    @ (case #crit h of [] => [] | cs => [(lbl 2, Cbor.Array (List.map intToCbor cs))])
    @ (case #contentType h of SOME c => [(lbl 3, intToCbor c)] | NONE => [])
    @ (case #kid h of SOME k => [(lbl 4, Cbor.Bytes k)] | NONE => [])
    @ (case #iv h of SOME v => [(lbl 5, Cbor.Bytes v)] | NONE => [])
    @ #rest h

  fun headerToCbor h = Cbor.Map (headerToPairs h)

  fun headerFromCbor (Cbor.Map pairs) : header =
    let
      fun valOfLbl n = Option.map #2 (List.find (isLbl n) pairs)
      val alg = case valOfLbl 1 of SOME v => cborToInt v | NONE => NONE
      val crit = case valOfLbl 2 of
                   SOME (Cbor.Array xs) => List.mapPartial cborToInt xs
                 | _ => []
      val ct = case valOfLbl 3 of SOME v => cborToInt v | NONE => NONE
      val kid = case valOfLbl 4 of SOME (Cbor.Bytes s) => SOME s | _ => NONE
      val iv = case valOfLbl 5 of SOME (Cbor.Bytes s) => SOME s | _ => NONE
      val known = [1, 2, 3, 4, 5]
      val rest = List.filter
                   (fn p => not (List.exists (fn n => isLbl n p) known)) pairs
    in
      { alg = alg, crit = crit, contentType = ct, kid = kid, iv = iv, rest = rest }
    end
    | headerFromCbor _ = emptyHeader

  (* Protected header: empty -> empty bstr; otherwise canonical CBOR map. *)
  fun encodeProtected (h : header) : string =
    case headerToPairs h of
      [] => ""
    | pairs => Cbor.encodeCanonical (Cbor.Map pairs)

  fun decodeProtected (s : string) : header =
    if s = "" then emptyHeader
    else headerFromCbor (Cbor.decode s)

  (* ---- shared field encoders --------------------------------------------- *)

  fun protectedField h = Cbor.Bytes (encodeProtected h)
  fun unprotField h = headerToCbor h

  val cborNull = Cbor.Simple 22   (* CBOR null (0xf6) *)

  fun payloadField NONE = cborNull
    | payloadField (SOME s) = Cbor.Bytes s

  fun bstrVal (Cbor.Bytes s) = s
    | bstrVal _ = raise Fail "expected a byte string"

  fun payloadVal (Cbor.Simple 22) = NONE
    | payloadVal (Cbor.Bytes s) = SOME s
    | payloadVal _ = raise Fail "expected bstr or nil payload"

  (* Accept the value tagged with `tag`, or the bare item (untagged), and apply
     `f` to the inner CBOR; any structural mismatch yields NONE. *)
  fun decodeTagged tag f bytes =
    (case Cbor.decode bytes of
       Cbor.Tag (t, inner) =>
         if t = IntInf.fromInt tag then SOME (f inner) else NONE
     | other => SOME (f other))
    handle _ => NONE

  (* ---- COSE_Sign1 (tag 18) ----------------------------------------------- *)

  type sign1 =
    { protected      : header
    , unprotected    : header
    , payload        : string option
    , signatureBytes : string }

  fun sign1ToCbor (s : sign1) =
    Cbor.Tag (IntInf.fromInt 18,
      Cbor.Array
        [ protectedField (#protected s)
        , unprotField (#unprotected s)
        , payloadField (#payload s)
        , Cbor.Bytes (#signatureBytes s) ])

  fun encodeSign1 s = Cbor.encodeCanonical (sign1ToCbor s)

  fun decodeSign1 bytes =
    decodeTagged 18
      (fn Cbor.Array [p, u, pl, sg] =>
            { protected = decodeProtected (bstrVal p)
            , unprotected = headerFromCbor u
            , payload = payloadVal pl
            , signatureBytes = bstrVal sg }
        | _ => raise Fail "bad COSE_Sign1")
      bytes

  (* ---- COSE_Mac0 (tag 17) ------------------------------------------------ *)

  type mac0 =
    { protected   : header
    , unprotected : header
    , payload     : string option
    , tag         : string }

  fun mac0ToCbor (m : mac0) =
    Cbor.Tag (IntInf.fromInt 17,
      Cbor.Array
        [ protectedField (#protected m)
        , unprotField (#unprotected m)
        , payloadField (#payload m)
        , Cbor.Bytes (#tag m) ])

  fun encodeMac0 m = Cbor.encodeCanonical (mac0ToCbor m)

  fun decodeMac0 bytes =
    decodeTagged 17
      (fn Cbor.Array [p, u, pl, tg] =>
            { protected = decodeProtected (bstrVal p)
            , unprotected = headerFromCbor u
            , payload = payloadVal pl
            , tag = bstrVal tg }
        | _ => raise Fail "bad COSE_Mac0")
      bytes

  (* ---- COSE_Sign (tag 98) ------------------------------------------------ *)

  type cose_signature =
    { protected      : header
    , unprotected    : header
    , signatureBytes : string }

  type sign =
    { protected   : header
    , unprotected : header
    , payload     : string option
    , signatures  : cose_signature list }

  fun cosesigToCbor (cs : cose_signature) =
    Cbor.Array
      [ protectedField (#protected cs)
      , unprotField (#unprotected cs)
      , Cbor.Bytes (#signatureBytes cs) ]

  fun cosesigFromCbor (Cbor.Array [p, u, sg]) : cose_signature =
        { protected = decodeProtected (bstrVal p)
        , unprotected = headerFromCbor u
        , signatureBytes = bstrVal sg }
    | cosesigFromCbor _ = raise Fail "bad COSE_Signature"

  fun signToCbor (s : sign) =
    Cbor.Tag (IntInf.fromInt 98,
      Cbor.Array
        [ protectedField (#protected s)
        , unprotField (#unprotected s)
        , payloadField (#payload s)
        , Cbor.Array (List.map cosesigToCbor (#signatures s)) ])

  fun encodeSign s = Cbor.encodeCanonical (signToCbor s)

  fun decodeSign bytes =
    decodeTagged 98
      (fn Cbor.Array [p, u, pl, Cbor.Array sigs] =>
            { protected = decodeProtected (bstrVal p)
            , unprotected = headerFromCbor u
            , payload = payloadVal pl
            , signatures = List.map cosesigFromCbor sigs }
        | _ => raise Fail "bad COSE_Sign")
      bytes

  (* ---- COSE_Encrypt0 (tag 16) -------------------------------------------- *)

  type encrypt0 =
    { protected   : header
    , unprotected : header
    , ciphertext  : string option }

  fun encrypt0ToCbor (e : encrypt0) =
    Cbor.Tag (IntInf.fromInt 16,
      Cbor.Array
        [ protectedField (#protected e)
        , unprotField (#unprotected e)
        , payloadField (#ciphertext e) ])

  fun encodeEncrypt0 e = Cbor.encodeCanonical (encrypt0ToCbor e)

  fun decodeEncrypt0 bytes =
    decodeTagged 16
      (fn Cbor.Array [p, u, ct] =>
            { protected = decodeProtected (bstrVal p)
            , unprotected = headerFromCbor u
            , ciphertext = payloadVal ct }
        | _ => raise Fail "bad COSE_Encrypt0")
      bytes

  (* ---- Sig_structure / MAC_structure ------------------------------------- *)

  fun sigStructure { context, bodyProtected, externalAad, payload } =
    Cbor.encodeCanonical
      (Cbor.Array
        [ Cbor.Text context
        , Cbor.Bytes (encodeProtected bodyProtected)
        , Cbor.Bytes externalAad
        , Cbor.Bytes payload ])
end
