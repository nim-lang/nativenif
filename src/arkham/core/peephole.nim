#
#           Arkham — native code generator for Leng
#        (c) Copyright 2026 Andreas Rumpf
#
#    See the file "license.txt", included in this distribution.
#

## A peephole pass over the FINISHED asm-NIF, run between the emitters and
## `render`.
##
## Why here and not in the emitters: the shapes below are produced by half a
## dozen unrelated paths (a store's rhs, an argument's marshalling, a `(var …)`
## initializer), each of which asks for a value in a register because that is
## almost always what it needs. Teaching every one of them the exception is six
## edits and a seventh path tomorrow; recognising the finished shape is one.
##
## Why it is safe: the pass rewrites the very NIF that nifasm then type-checks.
## It cannot produce a silent miscompile of the kind a bit-level peephole can —
## an operand it types wrongly is an assembly-time ERROR, naming the proc and
## the node. Every rule below is therefore stated as "this node is exactly that
## node with one operand substituted", never as a machine-level equivalence.
##
## The value table follows `shoggoth/trackers.nim`: facts are recorded per
## symbol and INVALIDATED at every point that could change them, and nothing is
## carried across a boundary where control flow could rejoin. This pass is the
## degenerate (straight-line) case of that — it never merges branches — so a
## fact lives only inside one sibling list, and the liveness question it needs
## is answered from the whole proc, not from the window.
##
## "From the whole PROC" is load-bearing and was not free: the scratch names are
## `tmpN.0`, and the counter behind them RESTARTS in every proc, so one SymId is
## every proc's `tmp0.0` at once. Answered from the whole buffer, `deadAfter`
## reads the next proc's `(rebind :tmp0.0 …)` — a definition, therefore benign —
## as proof that THIS proc's `tmp0.0` is dead, and folds away a store the value
## is still read from. `procLimit` is what confines the answer; see it for what
## that miscompiled.

import std / [tables, assertions, strutils]
import nifcore
import "../../nifasm/core" / tags

when defined(arkhamPeepDbg):
  import std / syncio
  var dbgCand*, dbgPair*: int

type
  Occ = object
    pos: int         ## token index of a mention of the symbol
    benign: bool     ## a `(kill …)` operand or a definition — i.e. NOT a read

  Occs = Table[SymId, seq[Occ]]

proc collectOccs(buf: var TokenBuf; c: var Cursor; parentIsKill: bool; occs: var Occs) =
  ## Every mention of every symbol, in token order, tagged with whether it is a
  ## READ. `(kill x)` and a definition are not reads, and they are what lets a
  ## value be declared dead without a liveness analysis of our own: arkham kills
  ## each scratch binding at its last use, so the kill IS the liveness statement.
  case c.kind
  of Symbol:
    occs.mgetOrPut(c.symId, @[]).add Occ(pos: cursorToPosition(buf, c), benign: parentIsKill)
    inc c
  of SymbolDef:
    occs.mgetOrPut(c.symId, @[]).add Occ(pos: cursorToPosition(buf, c), benign: true)
    inc c
  of TagLit:
    let isKill = buf.tags.tagName(c.cursorTagId) == "kill"
    c.loopInto:
      collectOccs(buf, c, isKill, occs)
  else:
    inc c

proc deadAfter(occs: Occs; s: SymId; pos, limit: int): bool =
  ## Is `s` dead after token `pos`, asking only up to `limit` (the end of the
  ## enclosing proc)? True when its next mention there is not a read.
  ## Conservative by construction: an unknown symbol, one whose next mention is
  ## a plain operand, and one with no further mention IN THIS PROC all answer
  ## false.
  let lst = occs.getOrDefault(s)
  for o in lst:
    if o.pos > pos: return o.pos < limit and o.benign
  false                       # nothing follows: the binding outlives the proc's
                              # view here, so do not assume it is dead

proc movImmDest(buf: var TokenBuf; c: Cursor; dst: var SymId; imm: var Cursor): bool =
  ## Is `c` a `(mov <symbol> <immediate>)`? `imm` is left at the value node so the
  ## caller can copy it verbatim — an `(intlit)`, or `(nil)`, whose *type* is the
  ## whole point of copying rather than re-synthesizing it.
  if c.kind != TagLit or buf.tags.tagName(c.cursorTagId) != "mov": return false
  var b = sub(c)
  if not b.hasMore or b.kind != Symbol: return false
  dst = b.symId
  skip b
  if not b.hasMore: return false
  if b.kind == IntLit or b.kind == UIntLit or
     (b.kind == TagLit and buf.tags.tagName(b.cursorTagId) == "nil"):
    imm = b
    skip b
    result = not b.hasMore   # exactly two children
  else:
    result = false

proc immFoldable(imm: Cursor): bool =
  ## x86 carries an immediate into MEMORY only as a sign-extended imm32
  ## (`mov r/m64, imm32`), and whether a destination IS memory is not readable
  ## from the node: a bare symbol is a stack slot or a register home depending on
  ## a `(var …)` far above. So the width rule is applied unconditionally — a
  ## 64-bit constant keeps its materializing `mov`, which is one instruction
  ## either way. (Learned from nifasm: "Immediate too large for memory move".)
  case imm.kind
  of IntLit: imm.intVal >= low(int32).int64 and imm.intVal <= high(int32).int64
  of UIntLit: imm.intVal >= 0 and imm.intVal <= high(int32).int64
  else: true                       # `(nil)` is a zero

proc movFromSym(buf: var TokenBuf; c: Cursor; src: SymId; destNode: var Cursor): bool =
  ## Is `c` a `(mov <anything> src)` whose SOURCE is exactly the symbol `src`?
  ## `destNode` is left at the destination operand. "Exactly" matters: a source
  ## wrapped in a `(cast …)` is a different node and is left alone.
  if c.kind != TagLit or buf.tags.tagName(c.cursorTagId) != "mov": return false
  var b = sub(c)
  if not b.hasMore: return false
  destNode = b
  skip b
  if not b.hasMore or b.kind != Symbol or b.symId != src: return false
  skip b
  result = not b.hasMore

proc matchArithCarry(buf: TokenBuf; c: Cursor; dst: var Cursor; rhs: var Cursor;
                     isSub: var bool): bool =
  ## Is `c` the destructive `(add d K)` / `(sub d K)`? `dst` is left at `d`.
  if c.kind != TagLit: return false
  let nm = buf.tags.tagName(c.cursorTagId)
  if nm != "add" and nm != "sub": return false
  var b = sub(c)
  if not b.hasMore or b.kind != Symbol: return false
  dst = b
  skip b
  if not b.hasMore: return false
  rhs = b
  skip b
  isSub = nm == "sub"
  result = not b.hasMore

proc cmpZero(buf: TokenBuf; c: Cursor; d: SymId): bool =
  ## Is `c` `(cmp d 0)`?
  if c.kind != TagLit or buf.tags.tagName(c.cursorTagId) != "cmp": return false
  var b = sub(c)
  if not b.hasMore or b.kind != Symbol or b.symId != d: return false
  skip b
  if not b.hasMore or b.kind != IntLit or b.intVal != 0: return false
  skip b
  not b.hasMore

proc zBranch(buf: TokenBuf; c: Cursor): bool =
  ## A branch on the zero flag. `adds`/`subs` set Z exactly like the `cmp 0`
  ## they replace; the other conditions also read C/V/N, which differ.
  c.kind == TagLit and buf.tags.tagName(c.cursorTagId) in ["beq", "bne"]

proc readsFlags(buf: TokenBuf; c: Cursor): bool =
  ## Anything reading the condition flags: a conditional branch or a
  ## condition-select/set/inc/inv/neg.
  if c.kind != TagLit: return false
  let nm = buf.tags.tagName(c.cursorTagId)
  (nm.len > 1 and nm[0] == 'b' and nm notin ["bl", "br", "bx", "blx", "bkpt"]) or
    nm.startsWith("cs")

proc trList(buf: var TokenBuf; c: var Cursor; dest: var TokenBuf; occs: Occs;
            limit: int; folded: var int; immAnyDest, fuseFlags: bool)

proc trNode(buf: var TokenBuf; c: var Cursor; dest: var TokenBuf; occs: Occs;
            limit: int; folded: var int; immAnyDest, fuseFlags: bool)

proc trLoopFuse(buf: var TokenBuf; c: var Cursor; dest: var TokenBuf;
                occs: Occs; limit: int; folded: var int; immAnyDest: bool): bool =
  ## `(loop (stmts … (add|sub d d K) (cmp d 0)) (b<z>))` -- the rotated loop,
  ## whose back-edge branch reads the compare's flags. Rewriting the arithmetic
  ## to `adds3`/`subs3` and dropping the compare is exact for Z-based branches:
  ## both set Z from the same result word.
  if c.kind != TagLit or buf.tags.tagName(c.cursorTagId) != "loop": return false
  var body = c
  var branch = c
  var nkid = 0
  var it = c
  it.loopInto:
    if nkid == 0: body = it
    elif nkid == 1: branch = it
    inc nkid
    skip it
  if nkid != 2 or body.kind != TagLit or buf.tags.tagName(body.cursorTagId) != "stmts":
    return false
  if not zBranch(buf, branch): return false
  var prev = body
  var last = body
  var cnt = 0
  var bw = body
  bw.loopInto:
    prev = last
    last = bw
    inc cnt
    skip bw
  if cnt < 2: return false
  var d = c
  var k = c
  var isSub = false
  if not matchArithCarry(buf, prev, d, k, isSub): return false
  if not cmpZero(buf, last, d.symId): return false
  dest.openTag c.cursorTagId
  dest.openTag body.cursorTagId
  var rem = cnt - 2
  var emitBody = body
  emitBody.into:
    while rem > 0:
      trList(buf, emitBody, dest, occs, limit, folded, immAnyDest, true)
      dec rem
    while emitBody.hasMore: skip emitBody
  dest.openTag(TagId(ord(if isSub: Subs3TagId else: Adds3TagId)))
  dest.addSubtree d
  dest.addSubtree d
  dest.addSubtree k
  dest.closeTag()
  dest.closeTag()                            # the body stmts
  trNode(buf, branch, dest, occs, limit, folded, immAnyDest, true)
  dest.closeTag()                            # the loop
  skip c                                     # the whole loop is consumed
  inc folded
  result = true

proc trNode(buf: var TokenBuf; c: var Cursor; dest: var TokenBuf; occs: Occs;
            limit: int; folded: var int; immAnyDest, fuseFlags: bool) =
  if fuseFlags and trLoopFuse(buf, c, dest, occs, limit, folded, immAnyDest): return
  if c.kind == TagLit:
    # A `(proc …)` head is where the scratch-name counter restarts, so it is
    # also where the liveness question has to stop looking: everything inside
    # this subtree asks about `tmp0.0` and means THIS proc's.
    let inner =
      if buf.tags.tagName(c.cursorTagId) == "proc":
        cursorToPosition(buf, c) + subtreeWidth(c)
      else: limit
    dest.openTag c.cursorTagId
    c.loopInto:
      trList(buf, c, dest, occs, inner, folded, immAnyDest, fuseFlags)
    dest.closeTag()
  else:
    dest.addSubtree c
    inc c

proc trList(buf: var TokenBuf; c: var Cursor; dest: var TokenBuf; occs: Occs;
            limit: int; folded: var int; immAnyDest, fuseFlags: bool) =
  ## One step of a sibling walk, with the lookahead the rules need.
  var dst = SymId(0)
  var immNode = c
  if immAnyDest and movImmDest(buf, c, dst, immNode):
    when defined(arkhamPeepDbg): inc dbgCand
    var la = c
    skip la
    var destNode = la
    when defined(arkhamPeepDbg):
      if la.hasMore and movFromSym(buf, la, dst, destNode): inc dbgPair
    if la.hasMore and movFromSym(buf, la, dst, destNode) and
       immFoldable(immNode) and
       # PAST the consumer, not at it: the consumer's own source operand is a
       # mention of `dst`, and asking from its start position finds that one.
       deadAfter(occs, dst, cursorToPosition(buf, la) + subtreeWidth(la) - 1, limit):
      # `(mov D imm)` + `(mov X D)` with D dead ⇒ `(mov X imm)`. The scratch
      # register's `(rebind …)` above stays: it is a naming directive, costs no
      # machine code, and its `(kill …)` below still balances it.
      dest.openTag la.cursorTagId
      dest.addSubtree destNode
      dest.addSubtree immNode
      dest.closeTag()
      inc folded
      skip c                 # the materializing mov
      skip c                 # the consumer
      return
  if fuseFlags:
    var d = c
    var k = c
    var isSub = false
    if matchArithCarry(buf, c, d, k, isSub):
      var after = c
      skip after                              # past the arithmetic
      if after.hasMore and cmpZero(buf, after, d.symId):
        skip after                            # past the compare
        if after.hasMore and zBranch(buf, after):
          var nxt = after
          skip nxt                            # past the branch
          # The flags this branch leaves behind are the arithmetic's, not the
          # compare's: a following flag reader would see different C/V.
          if not (nxt.hasMore and readsFlags(buf, nxt)):
            dest.openTag(TagId(ord(if isSub: Subs3TagId else: Adds3TagId)))
            dest.addSubtree d
            dest.addSubtree d
            dest.addSubtree k
            dest.closeTag()
            inc folded
            skip c                            # the arithmetic
            skip c                            # the compare
            trNode(buf, c, dest, occs, limit, folded, immAnyDest, fuseFlags)
            return
  trNode(buf, c, dest, occs, limit, folded, immAnyDest, fuseFlags)

proc peephole*(buf: var TokenBuf; immAnyDest, fuseFlags: bool): int =
  ## Rewrite `buf` in place; returns the number of instructions removed.
  ##
  ## `immAnyDest` states that the target can carry an immediate into ANY `mov`
  ## destination. x86-64 can (`mov r/m, imm32`); AArch64 cannot — a store there
  ## is `str <reg>, [addr]` with no immediate form, so the constant has to reach
  ## a register regardless and folding would only move the work, not remove it.
  ## Since a bare-symbol destination is a stack slot or a register home depending
  ## on a `(var …)` far above, the two cannot be told apart HERE; the target
  ## answers for both.
  var occs = initTable[SymId, seq[Occ]]()
  block:
    var c = beginRead(buf)
    while c.hasMore:
      collectOccs(buf, c, false, occs)
    endRead c
  var res = createTokenBuf(buf.len, buf.pool, buf.tags)
  result = 0
  block:
    var c = beginRead(buf)
    while c.hasMore:
      trList(buf, c, res, occs, buf.len, result, immAnyDest, fuseFlags)
    endRead c
  buf = ensureMove res
  when defined(arkhamPeepDbg):
    stderr.writeLine "PEEP cand=" & $dbgCand & " pair=" & $dbgPair & " folded=" & $result
