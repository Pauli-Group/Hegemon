import Hegemon.Consensus.FlyClient
import Lean.Data.Json

open Lean Hegemon.Consensus.FlyClient Hegemon.Consensus.Asert

/-- Compute target and work for every height independently of Rust's run
compression, using the pinned deployed integer ASERT function. -/
private def vector (bits height : Nat) (times : List Nat) (after : Nat) : Option Json := do
  let targets ← times.zipIdx.mapM fun (time,i) =>
    (nextBits (atParent 1 0 bits (height+i) time)).toOption
  let work ← targets.mapM nativeWork
  return Json.mkObj [
    ("bits", toJson bits), ("height", toJson height), ("times",toJson times),
    ("after",toJson after), ("first_bits",toJson (← targets.head?)),
    ("last_bits",toJson (← targets.getLast?)), ("work",toJson (toString work.sum))]

def main : IO Unit := do
  let cases : List (Nat × Nat × List Nat × Nat) := [
    (0x1e10c6f7, 3, [180,240,241,242],244),
    (0x1e10c6f7, 3, [180,240,241,243],244),
    (0x1e10c6f7, 3, [180,240,242,243],244),
    (0x1e10c6f7, 31, [2061],2102),
    (0x207fffff, 3, [120,121,22000,22001,22002],22003),
    (0x01010000, 10, [15,16,17,18],24),
    (0x1e10c6f7, 90, (List.range 48).map (fun i => 180+60*i+i%2), 3061),
    (0x1e10c6f7, 4, (List.range 56).map (fun i => 280+61*i), 3700)]
  let some rows := cases.mapM fun (bits,h,times,last) => vector bits h times last
    | throw (IO.userError "invalid mathematical test vector")
  IO.println (toJson rows).compress
