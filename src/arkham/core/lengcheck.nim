#
#           Arkham — Leng operand-type census
#        (c) Copyright 2026 Andreas Rumpf
#
#    See the file "license.txt", included in this distribution.
#

## Leng has no implicit integer conversions: `(add (i 64) a b)` does not mean
## "promote `a` and `b` to `(i 64)` the way C would". A width or signedness change
## is a `conv` (value preserving) or a `cast` (bit reinterpreting), and a node whose
## operand is of another scalar type is ill-typed. lengc hides such a node because
## C applies its usual arithmetic conversions to it; arkham gives it whatever its
## register happens to hold.
##
## This module enforces that rule: it walks a proc body after `symType` has been
## filled and rejects every operand whose scalar type differs from the type the node
## states (or, for a comparison / assignment / argument / return, from the other
## side). Literals take their context's type and are never judged; neither are a
## shift amount nor an index, whose width C and Leng leave free.
##
## INERT for now: it runs only under `-d:lengCheck` (reject) or `-d:lengCensus`
## (report). The producer side is clean — a self-hosting build and the native
## suite pass under `-d:lengCheck` — but 201 of arkham's own 530 hand-written
## `tests/**/*.c.nif` fixtures are not, mostly `(call exit.0 x)` with an `i64`
## `x`; flipping it on waits for those.
##
## `-d:lengCensus` reports every violation on stderr and goes on instead of
## stopping at the first, which is how the producer side was measured: 820 sites
## in a self-hosting build, all from three spots in nimony's hexer (set
## `incl`/`in`, index checks, the synthesized `main`'s return).

import std / [syncio, assertions]
import nifcore, nifcdecl
import asmslots, programs, typenav, typeutil, diag

proc scalarDesc(p: var Program; t: Cursor): string =
  ## `i32`, `u8`, `c8`, `bool`, `f64`… for a scalar type; "" for anything else
  ## (pointers, aggregates, proc types), which this census does not judge.
  if cursorIsNil(t): return ""
  let r = resolveType(p, t)
  if isPtrType(r): return ""
  if r.kind == TagLit and r.typeKind == CT: return "c" & $intTypeWidth(r)
  let s = slotOf(p, t)
  case s.kind
  of AInt: result = "i" & $(s.size * 8)
  of AUInt: result = "u" & $(s.size * 8)
  of ABool: result = "bool"
  of AFloat: result = "f" & $(s.size * 8)
  else: result = ""

proc isLiteral(c: Cursor): bool =
  ## A literal takes the type its context gives it; it is never a mismatch.
  case c.kind
  of IntLit, UIntLit, CharLit, FloatLit, StrLit: true
  of TagLit:
    case c.exprKind
    of SufC, NilC, TrueC, FalseC, InfC, NeginfC, NanC, SizeofC, AlignofC: true
    of ParC:
      var t = c; inc t
      isLiteral(t)
    else: false
  else: false

type
  Checker = object
    tc: TypeCtx
    procName: string           ## for a node that carries no line info

proc report(k: Checker; at: Cursor; what, want, got: string) =
  when defined(lengCensus):
    stderr.writeLine "LENGCENSUS " & what & " want=" & want & " got=" & got &
                     " at=" & lengInfo(at) & " proc=" & k.procName
  else:
    lengError at, "ill-typed Leng: `" & what & "` wants a `" & want &
              "` operand, got a `" & got & "`. Leng has no implicit integer " &
              "conversion; the producer must state it with `(conv …)` or `(cast …)`.",
              "in proc `" & userName(k.procName) & "`"

proc checkOperand(k: Checker; what: string; want: string; opnd: Cursor) =
  let tc = k.tc
  if want.len == 0 or isLiteral(opnd): return
  let got = scalarDesc(tc.prog[], tc.getType(opnd))
  if got.len > 0 and got != want:
    report(k, opnd, what, want, got)

proc checkPair(k: Checker; what: string; a, b: Cursor) =
  let tc = k.tc
  if isLiteral(a) or isLiteral(b): return
  let da = scalarDesc(tc.prog[], tc.getType(a))
  let db = scalarDesc(tc.prog[], tc.getType(b))
  if da.len > 0 and db.len > 0 and da != db:
    report(k, a, what, da, db)

proc calleeProctype(tc: TypeCtx; target: Cursor): Cursor =
  result = resolveType(tc.prog[], tc.getType(target))
  if result.kind == TagLit and result.typeKind != ProctypeT:
    var inner = result; inc inner              # `(ptr proctype)` → proctype
    result = resolveType(tc.prog[], inner)

proc checkCall(k: Checker; c: Cursor) =
  let tc = k.tc
  var t = c
  t.into:
    let pt = calleeProctype(tc, t)
    skip t
    if pt.kind != TagLit or pt.typeKind != ProctypeT:
      while t.hasMore: skip t
    else:
      var q = pt
      q.into:
        skip q                                 # name slot
        if q.kind == TagLit and q.typeKind == ParamsT:
          var ps = q
          ps.into:
            while ps.hasMore and t.hasMore:
              var pc = ps
              var ptype: Cursor
              pc.into:
                inc pc; skip pc                # :name, pragmas
                ptype = pc
                while pc.hasMore: skip pc
              if ptype.kind == TagLit and ptype.typeKind == VarargsT:
                break
              checkOperand(k, "arg", scalarDesc(tc.prog[], ptype), t)
              skip ps
              skip t
            while ps.hasMore: skip ps
        while q.hasMore: skip q
      while t.hasMore: skip t

proc walk(k: Checker; c: Cursor; retType: Cursor) =
  let tc = k.tc
  if c.kind != TagLit: return
  case c.stmtKind
  of AsgnS:
    var t = c
    t.into:
      let lhs = t; skip t
      checkOperand(k, "asgn", scalarDesc(tc.prog[], tc.getType(lhs)), t)
      while t.hasMore: skip t
  of VarS:
    var t = c
    t.into:
      inc t; skip t                            # :name, pragmas
      let typ = t; skip t
      if t.hasMore and t.kind != DotToken and typ.kind != DotToken:
        checkOperand(k, "var", scalarDesc(tc.prog[], typ), t)
      while t.hasMore: skip t
  of RetS:
    var t = c
    t.into:
      if t.hasMore and t.kind != DotToken and not cursorIsNil(retType) and
          retType.kind != DotToken:
        checkOperand(k, "ret", scalarDesc(tc.prog[], retType), t)
      while t.hasMore: skip t
  of ProcS, TypeS: return
  else: discard
  case c.exprKind
  of AddC, SubC, MulC, DivC, ModC, BitandC, BitorC, BitxorC:
    var t = c
    t.into:
      let want = scalarDesc(tc.prog[], t); skip t
      let what = $c.exprKind
      checkOperand(k, what, want, t); skip t
      checkOperand(k, what, want, t)
      while t.hasMore: skip t
  of ShlC, ShrC, NegC, BitnotC:
    var t = c
    t.into:
      let want = scalarDesc(tc.prog[], t); skip t
      checkOperand(k, $c.exprKind, want, t)  # the shift amount is not judged
      while t.hasMore: skip t
  of EqC, NeqC, LtC, LeC:
    var t = c
    t.into:
      let a = t; skip t
      checkPair(k, $c.exprKind, a, t)
      while t.hasMore: skip t
  of CallC:
    checkCall(k, c)
  else: discard
  var t = c
  t.into:
    while t.hasMore:
      walk(k, t, retType)
      skip t

proc checkOperandTypes*(tc: TypeCtx; decl: Cursor) =
  ## Reject (or, under `-d:lengCensus`, report) every operand-type mismatch in the
  ## body of `(proc …)` `decl`. Needs `symType` filled for the proc's locals.
  var c = decl
  var k = Checker(tc: tc)
  c.into:
    k.procName = symString(tc.prog[].pool, c.symId)
    inc c                                      # name
    skip c                                     # params
    let retType = c; skip c
    skip c                                     # pragmas
    while c.hasMore:
      walk(k, c, retType)
      skip c
