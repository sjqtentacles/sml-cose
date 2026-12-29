(* cose.sml

   COSE (RFC 8152 / RFC 9052) message *structures* over the vendored sml-cbor.
   No real cryptography: signatures, MAC tags and ciphertext are opaque byte
   strings. All output is RFC 8949 core-deterministic CBOR (Cbor.encodeCanonical),
   so it is stable and byte-identical under MLton and Poly/ML. *)

structure Cose :> COSE =
struct
  exception Malformed of string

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

  (* ---- whole-input decoding ---------------------------------------------- *)

  (* Offset just past the first CBOR item of `s`. Only called on input that
     Cbor.decode has accepted, so every head and length is known to be good. *)
  fun itemEnd s =
    let
      fun byte i = Char.ord (String.sub (s, i))
      fun number (i, n, acc) =
        if n = 0 then acc else number (i + 1, n - 1, acc * 256 + byte i)
      fun items (i, 0) = i
        | items (i, n) = items (item i, n - 1)
      and item i =
        let
          val major = byte i div 32
          val info = byte i mod 32
          val width = case info of 24 => 1 | 25 => 2 | 26 => 4 | 27 => 8 | _ => 0
          val next = i + 1 + width
          (* a length or count; other arguments may not fit in an int *)
          fun arg () = if info < 24 then info else number (i + 1, width, 0)
        in
          case major of
            2 => next + arg ()
          | 3 => next + arg ()
          | 4 => items (next, arg ())
          | 5 => items (items (next, arg ()), arg ())
          | 6 => item next
          | _ => next
        end
    in
      item 0
    end

  (* Decode exactly one item: bytes left over after it are an error. *)
  fun decodeWhole s =
    let
      val v = Cbor.decode s
              handle _ => raise Malformed "invalid or unsupported CBOR"
    in
      if itemEnd s = String.size s then v
      else raise Malformed "trailing bytes after the CBOR item"
    end

  (* ---- header map <-> CBOR ----------------------------------------------- *)

  (* Are two of these strings equal? A merge sort, since a received header may
     hold any number of labels. *)
  fun hasDuplicate (xs : string list) =
    let
      exception Dup
      fun merge ([], ys, acc) = List.revAppend (acc, ys)
        | merge (xs, [], acc) = List.revAppend (acc, xs)
        | merge (x :: xs, y :: ys, acc) =
            (case String.compare (x, y) of
               LESS => merge (xs, y :: ys, x :: acc)
             | GREATER => merge (x :: xs, ys, y :: acc)
             | EQUAL => raise Dup)
      fun split ([], a, b) = (a, b)
        | split (x :: xs, a, b) = split (xs, b, x :: a)
      fun sort [] = []
        | sort [x] = [x]
        | sort xs =
            let val (a, b) = split (xs, [], []) in merge (sort a, sort b, []) end
    in
      (ignore (sort xs); false) handle Dup => true
    end

  fun checkLabels pairs =
    if hasDuplicate (List.map (fn (k, _) => Cbor.encodeCanonical k) pairs)
    then raise Malformed "duplicate header label"
    else pairs

  fun headerToPairs (h : header) : (Cbor.t * Cbor.t) list =
    checkLabels
    ((case #alg h of SOME a => [(lbl 1, intToCbor a)] | NONE => [])
    @ (case #crit h of [] => [] | cs => [(lbl 2, Cbor.Array (List.map intToCbor cs))])
    @ (case #contentType h of SOME c => [(lbl 3, intToCbor c)] | NONE => [])
    @ (case #kid h of SOME k => [(lbl 4, Cbor.Bytes k)] | NONE => [])
    @ (case #iv h of SOME v => [(lbl 5, Cbor.Bytes v)] | NONE => [])
    @ #rest h)

  fun headerToCbor h = Cbor.Map (headerToPairs h)

  (* Labels 1 and 3 may also be text, and crit may list text labels. The typed
     fields cannot hold those, so such a pair stays in `rest`, as received. Any
     other type for labels 1-5 is an error. *)
  fun headerFromCbor (Cbor.Map pairs) : header =
    let
      val _ = checkLabels pairs
      fun bad what = raise Malformed ("bad value for header " ^ what)
      fun valOfLbl n = Option.map #2 (List.find (isLbl n) pairs)
      fun intOrText (n, what) =
        case valOfLbl n of
          NONE => NONE
        | SOME (Cbor.Text _) => NONE
        | SOME v => (case cborToInt v of NONE => bad what | i => i)
      fun bytes (n, what) =
        case valOfLbl n of
          NONE => NONE
        | SOME (Cbor.Bytes s) => SOME s
        | SOME _ => bad what
      fun isText (Cbor.Text _) = true
        | isText _ = false
      val crit =
        case valOfLbl 2 of
          NONE => []
        | SOME (Cbor.Array (xs as _ :: _)) =>
            let
              val ints = List.mapPartial cborToInt xs
              val texts = List.filter isText xs
            in
              if List.length ints + List.length texts <> List.length xs
              then bad "crit"
              else if List.null texts then ints else []
            end
        | SOME _ => bad "crit"
      val alg = intOrText (1, "alg")
      val ct = intOrText (3, "content type")
      val kid = bytes (4, "kid")
      val iv = bytes (5, "IV")
      fun typed p =
        (isLbl 1 p andalso Option.isSome alg)
        orelse (isLbl 2 p andalso not (List.null crit))
        orelse (isLbl 3 p andalso Option.isSome ct)
        orelse isLbl 4 p orelse isLbl 5 p
    in
      { alg = alg, crit = crit, contentType = ct, kid = kid, iv = iv
      , rest = List.filter (not o typed) pairs }
    end
    | headerFromCbor _ = raise Malformed "header is not a map"

  (* Protected header: empty -> empty bstr; otherwise canonical CBOR map. *)
  fun encodeProtected (h : header) : string =
    case headerToPairs h of
      [] => ""
    | pairs => Cbor.encodeCanonical (Cbor.Map pairs)

  fun decodeProtected (s : string) : header =
    if s = "" then emptyHeader
    else headerFromCbor (decodeWhole s)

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
    (case decodeWhole bytes of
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

  (* ---- protected headers as received ------------------------------------- *)

  fun messageFields bytes =
    case decodeWhole bytes of
      Cbor.Tag (t, Cbor.Array xs) =>
        if List.exists (fn n => t = IntInf.fromInt n) [16, 17, 18, 98] then xs
        else raise Fail "not a COSE message"
    | Cbor.Array xs => xs
    | _ => raise Fail "not a COSE message"

  fun receivedProtected bytes =
    (case messageFields bytes of
       p :: _ :: _ :: _ => SOME (bstrVal p)
     | _ => NONE)
    handle _ => NONE

  fun receivedSignerProtected bytes =
    (case messageFields bytes of
       [_, _, _, Cbor.Array sigs] =>
         SOME (List.map (fn Cbor.Array [p, _, _] => bstrVal p
                          | _ => raise Fail "bad COSE_Signature") sigs)
     | _ => NONE)
    handle _ => NONE

  (* ---- Sig_structure / MAC_structure / Enc_structure --------------------- *)

  (* An empty map may be sent as h'a0' or as a zero-length bstr; the structures
     use the zero-length form for both. *)
  fun protectedBytes s = Cbor.Bytes (if s = "\160" then "" else s)

  fun structureBytes (context, fields) =
    Cbor.encodeCanonical (Cbor.Array (Cbor.Text context :: fields))

  fun macStructure { context, bodyProtected, externalAad, payload } =
    structureBytes (context,
      [ protectedBytes bodyProtected, Cbor.Bytes externalAad, Cbor.Bytes payload ])

  fun sigStructure1 { bodyProtected, externalAad, payload } =
    macStructure { context = "Signature1", bodyProtected = bodyProtected
                 , externalAad = externalAad, payload = payload }

  fun sigStructureMulti { bodyProtected, signProtected, externalAad, payload } =
    structureBytes ("Signature",
      [ protectedBytes bodyProtected, protectedBytes signProtected
      , Cbor.Bytes externalAad, Cbor.Bytes payload ])

  fun encStructure { context, protected, externalAad } =
    structureBytes (context, [ protectedBytes protected, Cbor.Bytes externalAad ])

  fun sigStructure { context, bodyProtected, externalAad, payload } =
    if context = "Signature" then
      raise Fail "Cose.sigStructure: \"Signature\" needs sigStructureMulti"
    else
      macStructure { context = context
                   , bodyProtected = encodeProtected bodyProtected
                   , externalAad = externalAad, payload = payload }
end
