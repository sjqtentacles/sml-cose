(* sml-cose demo: build the RFC 8152 Appendix C.2.1 COSE_Sign1 object from its
   typed parts, print the canonical CBOR as hex, show the Sig_structure (the
   to-be-signed bytes), then decode the message back. All inputs are fixed, so
   the output is fully deterministic and byte-identical across MLton and Poly/ML.
   No real cryptography: the signature is an opaque byte string. *)

fun line s = print (s ^ "\n")

fun bytesToHex s =
  String.concat (List.map (fn c =>
    let val v = Char.ord c
        fun d x = String.str (String.sub ("0123456789abcdef", x))
    in d (v div 16) ^ d (v mod 16) end) (String.explode s))

fun fmtInt (n : IntInf.int) =
  let val s = IntInf.toString n
  in if String.isPrefix "~" s then "-" ^ String.extract (s, 1, NONE) else s end

fun hexToBytes s =
  let
    fun dig c =
      if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0"
      else Char.ord c - Char.ord #"a" + 10
    fun go [] = []
      | go (a :: b :: r) = Char.chr (dig a * 16 + dig b) :: go r
      | go _ = []
  in String.implode (go (String.explode s)) end

val sigHex =
  "8eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4d25a91aef0b0117e\
  \2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36"

val protected : Cose.header =
  { alg = SOME (IntInf.fromInt ~7)   (* ES256 *)
  , crit = [], contentType = NONE, kid = NONE, iv = NONE, rest = [] }

val unprotected : Cose.header =
  { alg = NONE, crit = [], contentType = NONE
  , kid = SOME "11", iv = NONE, rest = [] }

val msg : Cose.sign1 =
  { protected = protected
  , unprotected = unprotected
  , payload = SOME "This is the content."
  , signatureBytes = hexToBytes sigHex }

val () = line "sml-cose demo"
val () = line "============="
val () = line "RFC 8152 C.2.1 COSE_Sign1 (alg ES256 = -7, kid \"11\")"
val () = line ""
val () = line ("protected header (CBOR) : " ^ bytesToHex (Cose.encodeProtected protected))
val () = line ("Sig_structure (TBS)     : " ^ bytesToHex (Cose.sigStructure
                 { context = "Signature1", bodyProtected = protected
                 , externalAad = "", payload = "This is the content." }))
val () = line ""
val () = line "Encoded COSE_Sign1 (canonical CBOR):"
val () = line ("  " ^ bytesToHex (Cose.encodeSign1 msg))
val () = line ""
val () =
  case Cose.decodeSign1 (Cose.encodeSign1 msg) of
    SOME s =>
      ( line "Decoded back:"
      ; line ("  alg       : " ^ (case #alg (#protected s) of
                                    SOME a => fmtInt a | NONE => "(none)"))
      ; line ("  kid       : " ^ (case #kid (#unprotected s) of
                                    SOME k => k | NONE => "-"))
      ; line ("  payload   : " ^ (case #payload s of
                                    SOME p => p | NONE => "(detached)"))
      ; line ("  signature : " ^ Int.toString (String.size (#signatureBytes s)) ^ " bytes") )
  | NONE => line "decode failed"
