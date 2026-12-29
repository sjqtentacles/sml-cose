(* cbor.sml — CBOR (RFC 8949) encoder/decoder implementation *)
structure Cbor :> CBOR =
struct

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

  exception EncodeError of string
  exception DecodeError of string

  (* ------------------------------------------------------------------ *)
  (* Helpers                                                              *)
  (* ------------------------------------------------------------------ *)

  val zero   = IntInf.fromInt 0
  val one    = IntInf.fromInt 1
  val i256   = IntInf.fromInt 256
  val i65536 = IntInf.fromInt 65536
  val i32    = IntInf.fromInt 32
  val maxArg = IntInf.pow (IntInf.fromInt 2, 64) - one

  fun byteStr (n : IntInf.int) : string =
    String.str (Char.chr (IntInf.toInt n))

  (* Encode a CBOR head: major type mt (0-7) and unsigned value n, which must
     fit in 64 bits *)
  fun encodeHead (mt : int) (n : IntInf.int) : string =
    let
      val base = IntInf.fromInt (mt * 32)  (* major type in top 3 bits *)
      fun hd ai = byteStr (base + IntInf.fromInt ai)
      fun extract8 v = byteStr (IntInf.mod (v, i256))
      fun div256 v   = IntInf.div (v, i256)
      fun be2 v =
        let val lo = extract8 v
            val hi = extract8 (div256 v)
        in hi ^ lo end
      fun be4 v =
        let val b3 = extract8 v         val r1 = div256 v
            val b2 = extract8 r1        val r2 = div256 r1
            val b1 = extract8 r2        val b0 = extract8 (div256 r2)
        in b0 ^ b1 ^ b2 ^ b3 end
      fun be8 v =
        let val b7 = extract8 v         val r1 = div256 v
            val b6 = extract8 r1        val r2 = div256 r1
            val b5 = extract8 r2        val r3 = div256 r2
            val b4 = extract8 r3        val r4 = div256 r3
            val b3 = extract8 r4        val r5 = div256 r4
            val b2 = extract8 r5        val r6 = div256 r5
            val b1 = extract8 r6        val b0 = extract8 (div256 r6)
        in b0 ^ b1 ^ b2 ^ b3 ^ b4 ^ b5 ^ b6 ^ b7 end
    in
      if n < zero orelse n > maxArg then
        raise EncodeError ("argument out of range: " ^ IntInf.toString n)
      else if n <= IntInf.fromInt 23 then
        byteStr (base + n)
      else if n <= IntInf.fromInt 255 then
        hd 24 ^ extract8 n
      else if n <= IntInf.fromInt 65535 then
        hd 25 ^ be2 n
      else if n <= IntInf.* (IntInf.fromInt 65536, IntInf.fromInt 65536) - one then
        hd 26 ^ be4 n
      else
        hd 27 ^ be8 n
    end

  (* The low 8*n bits of v as n big-endian bytes *)
  fun beBytes (n : int) (v : IntInf.int) : string =
    if n = 0 then ""
    else beBytes (n - 1) (IntInf.div (v, i256)) ^ byteStr (IntInf.mod (v, i256))

  fun pow2 (k : int) : IntInf.int = IntInf.pow (IntInf.fromInt 2, k)

  (* Encode a float, head included, in the shortest of half (f9), single (fa)
     and double (fb) precision that represents it exactly. The bits are
     computed manually via Real.toManExp and IntInf arithmetic. *)
  fun encodeFloat (r : real) : string =
    let
      val neg = Real.signBit r

      (* A float with `eb` exponent bits and `mb` fraction bits, given its
         exponent and fraction fields as one number *)
      fun pack (head, eb, mb) (magnitude : IntInf.int) : string =
        byteStr (IntInf.fromInt head) ^
        beBytes ((1 + eb + mb) div 8)
          (if neg then pow2 (eb + mb) + magnitude else magnitude)

      val half   = (0xf9, 5, 10)
      val single = (0xfa, 8, 23)
      val double = (0xfb, 11, 52)

      (* Narrow the normal double sig * 2^(e-52), 2^52 <= sig < 2^53, to a
         format with bias `bias` and `mb` fraction bits, if that is exact *)
      fun narrow (bias, mb) (e : int, sig52 : IntInf.int) : IntInf.int option =
        let
          val subnormal = e < 1 - bias
          (* low bits of sig that the narrower format has no room for *)
          val drop = 52 - mb + (if subnormal then 1 - bias - e else 0)
        in
          if e > bias orelse drop > 52 then NONE
          else if IntInf.mod (sig52, pow2 drop) <> zero then NONE
          else
            let val kept = IntInf.div (sig52, pow2 drop)
            in
              (* a normal `kept` includes the implicit leading 1, which adds
                 one to the exponent field *)
              SOME (if subnormal then kept
                    else IntInf.fromInt (e + bias - 1) * pow2 mb + kept)
            end
        end
    in
      if Real.isNan r then "\249\126\000"                (* f9 7e 00 *)
      else if not (Real.isFinite r) then
        pack half (IntInf.fromInt 31 * pow2 10)
      else if Real.== (r, 0.0) then pack half zero
      else
        let
          (* r = man * 2^exp with |man| in [0.5, 1.0) *)
          val {man = m, exp = ex} = Real.toManExp r
          val e = ex - 1
        in
          if e < ~1022 then
            (* subnormal double: exponent field 0, no implicit leading 1, the
               fraction counts units of 2^-1074. Scaling by 2^1074 in two
               steps is exact and stays in range. *)
            let val scale = Math.pow (2.0, 537.0)
            in pack double
                 (Real.toLargeInt IEEEReal.TO_ZERO (Real.abs r * scale * scale))
            end
          else
            let
              val sig52 : IntInf.int =
                Real.toLargeInt IEEEReal.TO_ZERO
                  (Real.abs m * 2.0 * Real.fromLargeInt (pow2 52))
            in
              case narrow (15, 10) (e, sig52) of
                SOME bits => pack half bits
              | NONE =>
                  (case narrow (127, 23) (e, sig52) of
                     SOME bits => pack single bits
                   | NONE =>
                       pack double (IntInf.fromInt (e + 1022) * pow2 52 + sig52))
            end
        end
    end

  (* ------------------------------------------------------------------ *)
  (* Encoder                                                              *)
  (* ------------------------------------------------------------------ *)

  fun encode (item : t) : string =
    case item of
      Uint nv =>
        encodeHead 0 nv
    | Nint nv =>
        encodeHead 1 nv
    | Bytes bv =>
        encodeHead 2 (IntInf.fromInt (String.size bv)) ^ bv
    | Text tv =>
        encodeHead 3 (IntInf.fromInt (String.size tv)) ^ tv
    | Array elems =>
        encodeHead 4 (IntInf.fromInt (List.length elems)) ^
        String.concat (List.map encode elems)
    | Map pairs =>
        encodeHead 5 (IntInf.fromInt (List.length pairs)) ^
        String.concat (List.map (fn (k, v) => encode k ^ encode v) pairs)
    | Tag (tagNum, child) =>
        encodeHead 6 tagNum ^ encode child
    | Simple sv =>
        (* simple value: major type 7. 24..31 have no well-formed encoding
           (RFC 8949 Section 3.3). *)
        if sv < 0 orelse sv > 255 orelse (sv >= 24 andalso sv <= 31) then
          raise EncodeError ("simple value out of range: " ^ Int.toString sv)
        else if sv <= 23 then
          byteStr (IntInf.fromInt (0xe0 + sv))  (* 0xe0 = 7*32 *)
        else
          byteStr (IntInf.fromInt 0xf8) ^ byteStr (IntInf.fromInt sv)
    | Float rv =>
        encodeFloat rv

  (* ------------------------------------------------------------------ *)
  (* Canonical (RFC 8949 Section 4.2.1) encoder                           *)
  (* ------------------------------------------------------------------ *)

  (* Stable merge sort by an order comparator; deterministic and identical
     on both compilers (avoids relying on ListMergeSort). *)
  fun sortBy (cmp : 'a * 'a -> order) (xs : 'a list) : 'a list =
    let
      fun merge ([], ys) = ys
        | merge (xs, []) = xs
        | merge (x :: xs', y :: ys') =
            (case cmp (x, y) of
               GREATER => y :: merge (x :: xs', ys')
             | _       => x :: merge (xs', y :: ys'))
      fun split [] = ([], [])
        | split [z] = ([z], [])
        | split (z :: w :: rest) =
            let val (a, b) = split rest in (z :: a, w :: b) end
      fun ms [] = []
        | ms [x] = [x]
        | ms xs = let val (a, b) = split xs in merge (ms a, ms b) end
    in ms xs end

  (* Encode deterministically. Integers/lengths use the shortest form
     (reusing encode/encodeHead), all lengths are definite, and map entries
     are emitted with keys sorted by the bytewise lexicographic order of
     their canonical-encoded key bytes (String.compare is exactly this:
     byte-by-byte, with a shorter prefix sorting first). Equal keys end up
     next to each other and are rejected: their order would depend on the
     input, and RFC 8949 Section 5.6 makes such a map invalid. *)
  fun encodeCanonical (item : t) : string =
    case item of
      Array elems =>
        encodeHead 4 (IntInf.fromInt (List.length elems)) ^
        String.concat (List.map encodeCanonical elems)
    | Map pairs =>
        let
          val entries = List.map (fn (k, v) => (encodeCanonical k, v)) pairs
          val sorted  = sortBy (fn ((ka, _), (kb, _)) => String.compare (ka, kb)) entries
          fun checkKeys ((ka, _) :: (rest as (kb, _) :: _)) =
                if ka = kb then raise EncodeError "duplicate map key"
                else checkKeys rest
            | checkKeys _ = ()
          val () = checkKeys sorted
        in
          encodeHead 5 (IntInf.fromInt (List.length pairs)) ^
          String.concat (List.map (fn (kb, v) => kb ^ encodeCanonical v) sorted)
        end
    | Tag (tagNum, child) =>
        encodeHead 6 tagNum ^ encodeCanonical child
    | other =>
        (* Uint, Nint, Bytes, Text, Simple, Float: encode already emits the
           shortest, definite-length form. *)
        encode other

  (* ------------------------------------------------------------------ *)
  (* Decoder                                                              *)
  (* ------------------------------------------------------------------ *)

  fun decodeFrom (src : string) (pos : int ref) : t =
    let
      val len = String.size src

      fun peekByte () =
        if !pos >= len then raise DecodeError "unexpected end of input"
        else Char.ord (String.sub (src, !pos))

      fun readByte () =
        let val b = peekByte ()
        in pos := !pos + 1; b end

      fun readN (n : int) : string =
        if n > len - !pos then raise DecodeError "truncated input"
        else
          let val s = String.substring (src, !pos, n)
          in pos := !pos + n; s end

      fun bytesToIntInf (bs : string) : IntInf.int =
        let
          fun go (acc, i) =
            if i >= String.size bs then acc
            else go (acc * i256 + IntInf.fromInt (Char.ord (String.sub (bs, i))), i + 1)
        in go (zero, 0) end

      fun readArg (addInfo : int) : IntInf.int =
        if addInfo <= 23 then IntInf.fromInt addInfo
        else if addInfo = 24 then IntInf.fromInt (readByte ())
        else if addInfo = 25 then bytesToIntInf (readN 2)
        else if addInfo = 26 then bytesToIntInf (readN 4)
        else if addInfo = 27 then bytesToIntInf (readN 8)
        else raise DecodeError ("unsupported additional info: " ^ Int.toString addInfo)

      (* The head's argument as a length or item count. It is compared with
         the remaining input before the conversion to `int`, which would
         overflow on a hostile length; `unit` is the least number of bytes
         each counted thing takes. *)
      fun readCount (unit : int) (addInfo : int) : int =
        let val n = readArg addInfo
        in
          if n * IntInf.fromInt unit > IntInf.fromInt (len - !pos)
          then raise DecodeError "truncated input"
          else IntInf.toInt n
        end

      val firstByte = readByte ()
      val mt        = firstByte div 32    (* top 3 bits *)
      val addInfo   = firstByte mod 32    (* bottom 5 bits *)
    in
      case mt of
        0 => Uint (readArg addInfo)
      | 1 => Nint (readArg addInfo)
      | 2 =>
          let val sz  = readCount 1 addInfo
          in Bytes (readN sz) end
      | 3 =>
          let val sz  = readCount 1 addInfo
          in Text (readN sz) end
      | 4 =>
          let
            val count = readCount 1 addInfo
            fun readElems 0 = []
              | readElems remaining =
                  let val elem = decodeFrom src pos
                  in elem :: readElems (remaining - 1) end
          in Array (readElems count) end
      | 5 =>
          let
            val count = readCount 2 addInfo
            fun readPairs 0 = []
              | readPairs remaining =
                  let val k = decodeFrom src pos
                      val v = decodeFrom src pos
                  in (k, v) :: readPairs (remaining - 1) end
          in Map (readPairs count) end
      | 6 =>
          let
            val tagNum = readArg addInfo
            val child  = decodeFrom src pos
          in Tag (tagNum, child) end
      | 7 =>
          (* Simple values and floats *)
          if addInfo <= 19 then
            Simple addInfo
          else if addInfo = 20 then Simple 20   (* false *)
          else if addInfo = 21 then Simple 21   (* true *)
          else if addInfo = 22 then Simple 22   (* null *)
          else if addInfo = 23 then Simple 23   (* undefined *)
          else if addInfo = 24 then
            let val sv = readByte ()
            in
              if sv < 32 then
                raise DecodeError ("simple value " ^ Int.toString sv ^
                                   " in two-byte form")
              else Simple sv
            end
          else if addInfo = 25 then
            (* float16: read 2 bytes and decode *)
            let
              val b0  = readByte ()
              val b1  = readByte ()
              val sign  = if b0 >= 128 then ~1.0 else 1.0
              val exp16 = (b0 mod 128) div 4
              val mant  = (b0 mod 4) * 256 + b1
            in
              if exp16 = 0 then
                Float (sign * Real.fromInt mant * Math.pow (2.0, ~24.0))
              else if exp16 = 31 then
                if mant = 0 then Float (sign * Real.posInf)
                else Float (0.0 / 0.0)
              else
                Float (sign * (1.0 + Real.fromInt mant / 1024.0) *
                       Math.pow (2.0, Real.fromInt (exp16 - 15)))
            end
          else if addInfo = 26 then
            (* float32: decode IEEE 754 single from 4 bytes big-endian *)
            let
              val bs     = readN 4
              fun ob i   = Char.ord (String.sub (bs, i))
              val b0 = ob 0  val b1 = ob 1  val b2 = ob 2  val b3 = ob 3
              val sign32  = if b0 >= 128 then ~1.0 else 1.0
              val exp32   = (b0 mod 128) * 2 + b1 div 128
              val mant32  = ((b1 mod 128) * 65536) + b2 * 256 + b3
            in
              if exp32 = 0 then
                Float (sign32 * Real.fromInt mant32 * Math.pow (2.0, ~149.0))
              else if exp32 = 255 then
                if mant32 = 0 then Float (sign32 * Real.posInf)
                else Float (0.0 / 0.0)
              else
                Float (sign32 * (1.0 + Real.fromInt mant32 / 8388608.0) *
                       Math.pow (2.0, Real.fromInt (exp32 - 127)))
            end
          else if addInfo = 27 then
            (* float64: decode IEEE 754 double from 8 bytes big-endian *)
            let
              val bs     = readN 8
              fun ob i   = Char.ord (String.sub (bs, i))
              val b0 = ob 0  val b1 = ob 1  val b2 = ob 2  val b3 = ob 3
              val b4 = ob 4  val b5 = ob 5  val b6 = ob 6  val b7 = ob 7
              val sign64 = if b0 >= 128 then ~1.0 else 1.0
              val exp64  = (b0 mod 128) * 16 + b1 div 16
              (* 52-bit mantissa from b1[3:0] b2 b3 b4 b5 b6 b7. `b4 *
                 16777216` alone overflows MLton's 32-bit default Int
                 whenever b4's top bit is set (roughly half of all encoded
                 floats), even though the identical int expression never
                 overflows Poly/ML's 63-bit default Int -- the same hazard
                 already documented and fixed in sml-msgpack's float64
                 decoder. Word32 is explicit-width and identical on both
                 compilers. *)
              val mHi    = (b1 mod 16) * 65536 + b2 * 256 + b3   (* 20 bits *)
              val mLoW =
                Word32.orb (Word32.<< (Word32.fromInt b4, 0w24),
                Word32.orb (Word32.<< (Word32.fromInt b5, 0w16),
                Word32.orb (Word32.<< (Word32.fromInt b6, 0w8), Word32.fromInt b7)))
              val mLo : LargeInt.int = Word32.toLargeInt mLoW
              val mantR  = Real.fromInt mHi * 4294967296.0 + Real.fromLargeInt mLo
            in
              if exp64 = 0 then
                Float (sign64 * mantR * Math.pow (2.0, ~1074.0))
              else if exp64 = 2047 then
                if mHi = 0 andalso mLo = 0 then Float (sign64 * Real.posInf)
                else Float (0.0 / 0.0)
              else
                Float (sign64 * (1.0 + mantR / 4503599627370496.0) *
                       Math.pow (2.0, Real.fromInt (exp64 - 1023)))
            end
          else
            raise DecodeError ("unsupported additional info in major 7: " ^ Int.toString addInfo)
      | _ => raise DecodeError ("unexpected major type: " ^ Int.toString mt)
    end

  fun decode (src : string) : t =
    let val pos = ref 0
    in decodeFrom src pos end

end
