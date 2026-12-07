import SmzaRp05MerkleFrameCertificate
import SmzaRp05Components
import SmzaRp05DirectCsrCertificate
import SmzaRp05LocalCertificate
import SmzaRp05SupplyClosureCsrChunks

/-!
# Selected RP05 fixture Merkle-frame certificate candidate

This instantiates the finite source certificate against the generated
`SmzaRp05Components.program`, whose source artifact is SHA-512 pinned in that
module. The exact membership and realization checks below use kernel reduction
and indexed lookup certificates. This file is source-only until the serial Lean runner
checks it and retains a receipt; it is not yet production evidence.
-/

namespace HegemonCrypto.SmallWood.SmzaRp05MerkleFrameInstance

open Hegemon.Transaction.Poseidon2V8RelationProgram
open HegemonCrypto.SmallWood.SmzaRp05MerkleFrameCertificate
open HegemonCrypto.SmallWood.SmzaRp05CurrentMerklePublic
open HegemonCrypto.SmallWood.SmzaRp05TypedRelation
open HegemonCrypto.SmallWood.SmzaRp05Components
open Hegemon.Transaction.Poseidon2V8DecoderRefinement (hashFinalIndex)

set_option autoImplicit false
set_option maxRecDepth 1000000
set_option maxHeartbeats 1000000

def exactInitial (cell : InitialCell) : CsrExecutableAttempt where
  globalIndex := initialGlobal cell.1.val cell.2.val
  family := 16
  localIndex := 16 * cell.1.val + cell.2.val
  emission := 0
  terms := initialTerms cell
  targetRoot := initialTarget cell

def exactCurrent (cell : CopyCell) : CsrExecutableAttempt where
  globalIndex := currentGlobal cell.1.val cell.2.val
  family := 17
  localIndex := 7 * cell.1.val + cell.2.val
  emission := 0
  terms := currentTerms cell
  targetRoot := 0

def exactDirection (cell : CopyCell) : CsrExecutableAttempt where
  globalIndex := directionGlobal cell.1.val cell.2.val
  family := 18
  localIndex := 7 * cell.1.val + cell.2.val
  emission := 0
  terms := directionTerms cell
  targetRoot := 0

/-- Look up the exact record by its global index, rather than scanning
    whole CSR lists or trying several chunks in every proof branch. -/
private def attemptAt (index : Nat) : Option CsrExecutableAttempt :=
  ((SmzaRp05SupplyClosureCsrChunks.csrChunks.getD (index / 32) [])[index % 32]?)

private theorem member_of_attemptAt (attempt : CsrExecutableAttempt)
    (bound : attempt.globalIndex / 32 < 644)
    (found : attemptAt attempt.globalIndex = some attempt) :
    attempt ∈ program.csrAttempts := by
  let index := attempt.globalIndex / 32
  have h : index < SmzaRp05SupplyClosureCsrChunks.csrChunks.length := by
    rw [SmzaRp05SupplyClosureCsrChunks.csr_chunks_length]
    exact bound
  apply SmzaRp05SupplyClosureCsrChunks.chunk_member (chunk := index) bound
  apply List.mem_of_getElem? (i := attempt.globalIndex % 32)
  unfold attemptAt at found
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h, Option.getD_some] at found
  exact found

private def blockStep (block : Fin 16) (within : Fin 4) : Fin 64 :=
  ⟨4 * block.val + within.val, by omega⟩

private theorem blockStep_reassemble (step : Fin 64) :
    blockStep ⟨step.val / 4, by omega⟩ ⟨step.val % 4, by omega⟩ = step := by
  apply Fin.ext
  unfold blockStep
  simp only
  omega

/-- Bounded exact lookup checks for the initial CSR family. -/
private theorem initial_lookup_00 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 0 within, lane)).globalIndex =
      some (exactInitial (blockStep 0 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_01 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 1 within, lane)).globalIndex =
      some (exactInitial (blockStep 1 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_02 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 2 within, lane)).globalIndex =
      some (exactInitial (blockStep 2 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_03 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 3 within, lane)).globalIndex =
      some (exactInitial (blockStep 3 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_04 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 4 within, lane)).globalIndex =
      some (exactInitial (blockStep 4 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_05 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 5 within, lane)).globalIndex =
      some (exactInitial (blockStep 5 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_06 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 6 within, lane)).globalIndex =
      some (exactInitial (blockStep 6 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_07 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 7 within, lane)).globalIndex =
      some (exactInitial (blockStep 7 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_08 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 8 within, lane)).globalIndex =
      some (exactInitial (blockStep 8 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_09 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 9 within, lane)).globalIndex =
      some (exactInitial (blockStep 9 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_10 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 10 within, lane)).globalIndex =
      some (exactInitial (blockStep 10 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_11 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 11 within, lane)).globalIndex =
      some (exactInitial (blockStep 11 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_12 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 12 within, lane)).globalIndex =
      some (exactInitial (blockStep 12 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_13 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 13 within, lane)).globalIndex =
      some (exactInitial (blockStep 13 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_14 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 14 within, lane)).globalIndex =
      some (exactInitial (blockStep 14 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem initial_lookup_15 (within : Fin 4) (lane : Fin 16) :
    attemptAt (exactInitial (blockStep 15 within, lane)).globalIndex =
      some (exactInitial (blockStep 15 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem exact_initial_member :
    ∀ cell : InitialCell,
      exactInitial cell ∈
        HegemonCrypto.SmallWood.SmzaRp05Components.program.csrAttempts := by
  rintro ⟨step, lane⟩
  apply member_of_attemptAt
  · have hs := step.isLt
    have hl := lane.isLt
    simp only [exactInitial, initialGlobal]
    omega
  · rw [← blockStep_reassemble step]
    generalize hb : (⟨step.val / 4, by omega⟩ : Fin 16) = block
    fin_cases block
    · exact initial_lookup_00 _ lane
    · exact initial_lookup_01 _ lane
    · exact initial_lookup_02 _ lane
    · exact initial_lookup_03 _ lane
    · exact initial_lookup_04 _ lane
    · exact initial_lookup_05 _ lane
    · exact initial_lookup_06 _ lane
    · exact initial_lookup_07 _ lane
    · exact initial_lookup_08 _ lane
    · exact initial_lookup_09 _ lane
    · exact initial_lookup_10 _ lane
    · exact initial_lookup_11 _ lane
    · exact initial_lookup_12 _ lane
    · exact initial_lookup_13 _ lane
    · exact initial_lookup_14 _ lane
    · exact initial_lookup_15 _ lane

/-- Bounded exact lookup checks for the current CSR family. -/
private theorem current_lookup_00 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 0 within, lane)).globalIndex =
      some (exactCurrent (blockStep 0 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_01 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 1 within, lane)).globalIndex =
      some (exactCurrent (blockStep 1 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_02 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 2 within, lane)).globalIndex =
      some (exactCurrent (blockStep 2 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_03 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 3 within, lane)).globalIndex =
      some (exactCurrent (blockStep 3 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_04 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 4 within, lane)).globalIndex =
      some (exactCurrent (blockStep 4 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_05 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 5 within, lane)).globalIndex =
      some (exactCurrent (blockStep 5 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_06 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 6 within, lane)).globalIndex =
      some (exactCurrent (blockStep 6 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_07 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 7 within, lane)).globalIndex =
      some (exactCurrent (blockStep 7 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_08 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 8 within, lane)).globalIndex =
      some (exactCurrent (blockStep 8 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_09 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 9 within, lane)).globalIndex =
      some (exactCurrent (blockStep 9 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_10 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 10 within, lane)).globalIndex =
      some (exactCurrent (blockStep 10 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_11 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 11 within, lane)).globalIndex =
      some (exactCurrent (blockStep 11 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_12 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 12 within, lane)).globalIndex =
      some (exactCurrent (blockStep 12 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_13 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 13 within, lane)).globalIndex =
      some (exactCurrent (blockStep 13 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_14 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 14 within, lane)).globalIndex =
      some (exactCurrent (blockStep 14 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem current_lookup_15 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactCurrent (blockStep 15 within, lane)).globalIndex =
      some (exactCurrent (blockStep 15 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem exact_current_member :
    ∀ cell : CopyCell,
      exactCurrent cell ∈
        HegemonCrypto.SmallWood.SmzaRp05Components.program.csrAttempts := by
  rintro ⟨step, lane⟩
  apply member_of_attemptAt
  · have hs := step.isLt
    have hl := lane.isLt
    simp only [exactCurrent, currentGlobal]
    omega
  · rw [← blockStep_reassemble step]
    generalize hb : (⟨step.val / 4, by omega⟩ : Fin 16) = block
    fin_cases block
    · exact current_lookup_00 _ lane
    · exact current_lookup_01 _ lane
    · exact current_lookup_02 _ lane
    · exact current_lookup_03 _ lane
    · exact current_lookup_04 _ lane
    · exact current_lookup_05 _ lane
    · exact current_lookup_06 _ lane
    · exact current_lookup_07 _ lane
    · exact current_lookup_08 _ lane
    · exact current_lookup_09 _ lane
    · exact current_lookup_10 _ lane
    · exact current_lookup_11 _ lane
    · exact current_lookup_12 _ lane
    · exact current_lookup_13 _ lane
    · exact current_lookup_14 _ lane
    · exact current_lookup_15 _ lane

/-- Bounded exact lookup checks for the direction CSR family. -/
private theorem direction_lookup_00 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 0 within, lane)).globalIndex =
      some (exactDirection (blockStep 0 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_01 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 1 within, lane)).globalIndex =
      some (exactDirection (blockStep 1 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_02 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 2 within, lane)).globalIndex =
      some (exactDirection (blockStep 2 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_03 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 3 within, lane)).globalIndex =
      some (exactDirection (blockStep 3 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_04 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 4 within, lane)).globalIndex =
      some (exactDirection (blockStep 4 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_05 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 5 within, lane)).globalIndex =
      some (exactDirection (blockStep 5 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_06 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 6 within, lane)).globalIndex =
      some (exactDirection (blockStep 6 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_07 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 7 within, lane)).globalIndex =
      some (exactDirection (blockStep 7 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_08 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 8 within, lane)).globalIndex =
      some (exactDirection (blockStep 8 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_09 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 9 within, lane)).globalIndex =
      some (exactDirection (blockStep 9 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_10 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 10 within, lane)).globalIndex =
      some (exactDirection (blockStep 10 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_11 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 11 within, lane)).globalIndex =
      some (exactDirection (blockStep 11 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_12 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 12 within, lane)).globalIndex =
      some (exactDirection (blockStep 12 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_13 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 13 within, lane)).globalIndex =
      some (exactDirection (blockStep 13 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_14 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 14 within, lane)).globalIndex =
      some (exactDirection (blockStep 14 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem direction_lookup_15 (within : Fin 4) (lane : Fin 7) :
    attemptAt (exactDirection (blockStep 15 within, lane)).globalIndex =
      some (exactDirection (blockStep 15 within, lane)) := by
  fin_cases within <;> fin_cases lane <;> rfl

private theorem exact_direction_member :
    ∀ cell : CopyCell,
      exactDirection cell ∈
        HegemonCrypto.SmallWood.SmzaRp05Components.program.csrAttempts := by
  rintro ⟨step, lane⟩
  apply member_of_attemptAt
  · have hs := step.isLt
    have hl := lane.isLt
    simp only [exactDirection, directionGlobal]
    omega
  · rw [← blockStep_reassemble step]
    generalize hb : (⟨step.val / 4, by omega⟩ : Fin 16) = block
    fin_cases block
    · exact direction_lookup_00 _ lane
    · exact direction_lookup_01 _ lane
    · exact direction_lookup_02 _ lane
    · exact direction_lookup_03 _ lane
    · exact direction_lookup_04 _ lane
    · exact direction_lookup_05 _ lane
    · exact direction_lookup_06 _ lane
    · exact direction_lookup_07 _ lane
    · exact direction_lookup_08 _ lane
    · exact direction_lookup_09 _ lane
    · exact direction_lookup_10 _ lane
    · exact direction_lookup_11 _ lane
    · exact direction_lookup_12 _ lane
    · exact direction_lookup_13 _ lane
    · exact direction_lookup_14 _ lane
    · exact direction_lookup_15 _ lane

def certificate : FrameCertificate
    HegemonCrypto.SmallWood.SmzaRp05Components.program where
  canonical := SmzaRp05DirectCsrCertificate.certificate.csrCanonicalWithRows
  zero := SmzaRp05DirectCsrCertificate.certificate.zeroRealizes
  one := SmzaRp05DirectCsrCertificate.certificate.oneRealizes
  negative := SmzaRp05DirectCsrCertificate.certificate.derivedMinusOneRealizes
  domain := Realizes.constant (by decide)
  suite := Realizes.constant (by decide)
  initial := exactInitial
  initialMember := exact_initial_member
  initialIdentity := by intro cell; exact ⟨rfl, rfl, rfl, rfl⟩
  initialExact := by intro cell; exact ⟨rfl, rfl⟩
  current := exactCurrent
  currentMember := exact_current_member
  currentIdentity := by intro cell; exact ⟨rfl, rfl, rfl, rfl⟩
  currentExact := by intro cell; exact ⟨rfl, rfl⟩
  direction := exactDirection
  directionMember := exact_direction_member
  directionIdentity := by intro cell; exact ⟨rfl, rfl, rfl, rfl⟩
  directionExact := by intro cell; exact ⟨rfl, rfl⟩

-- Isolate exact expression lookups from the realization proof.
private theorem orientation_root_node (group : Fin 7) :
    program.nonlinearExecutable.expressions[1207 + 4 * group.val]? = some (.sub (376 + 4 * group.val) (1206 + 4 * group.val)) := by
  change exactNonlinearExpressions[1207 + 4 * group.val]? = some (.sub (376 + 4 * group.val) (1206 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_add_node (group : Fin 7) :
    program.nonlinearExecutable.expressions[1206 + 4 * group.val]? = some (.add (377 + 4 * group.val) (1205 + 4 * group.val)) := by
  change exactNonlinearExpressions[1206 + 4 * group.val]? = some (.add (377 + 4 * group.val) (1205 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_mul_node (group : Fin 7) :
    program.nonlinearExecutable.expressions[1205 + 4 * group.val]? = some (.mul (379 + 4 * group.val) (1204 + 4 * group.val)) := by
  change exactNonlinearExpressions[1205 + 4 * group.val]? = some (.mul (379 + 4 * group.val) (1204 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_delta_node (group : Fin 7) :
    program.nonlinearExecutable.expressions[1204 + 4 * group.val]? = some (.sub (378 + 4 * group.val) (377 + 4 * group.val)) := by
  change exactNonlinearExpressions[1204 + 4 * group.val]? = some (.sub (378 + 4 * group.val) (377 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_witness_0 (group : Fin 7) :
    program.nonlinearExecutable.expressions[376 + 4 * group.val]? = some (.witnessRow (252 + 4 * group.val)) := by
  change exactNonlinearExpressions[376 + 4 * group.val]? = some (.witnessRow (252 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_witness_1 (group : Fin 7) :
    program.nonlinearExecutable.expressions[377 + 4 * group.val]? = some (.witnessRow (253 + 4 * group.val)) := by
  change exactNonlinearExpressions[377 + 4 * group.val]? = some (.witnessRow (253 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_witness_2 (group : Fin 7) :
    program.nonlinearExecutable.expressions[378 + 4 * group.val]? = some (.witnessRow (254 + 4 * group.val)) := by
  change exactNonlinearExpressions[378 + 4 * group.val]? = some (.witnessRow (254 + 4 * group.val))
  fin_cases group <;> rfl

private theorem orientation_witness_3 (group : Fin 7) :
    program.nonlinearExecutable.expressions[379 + 4 * group.val]? = some (.witnessRow (255 + 4 * group.val)) := by
  change exactNonlinearExpressions[379 + 4 * group.val]? = some (.witnessRow (255 + 4 * group.val))
  fin_cases group <;> rfl

/-- Parsed roots 1207,1211,...,1231 remain source-live in RP05. -/
private theorem orientation_realizes (group : Fin 7) :
    Realizes program.nonlinearExecutable.expressions (1207 + 4 * group.val)
      (.sub (.witness (252 + 4 * group.val))
        (.add (.witness (253 + 4 * group.val))
          (.mul (.witness (255 + 4 * group.val))
            (.sub (.witness (254 + 4 * group.val))
              (.witness (253 + 4 * group.val)))))) := by
  apply Realizes.sub (leftNode := 376 + 4 * group.val)
    (rightNode := 1206 + 4 * group.val)
  · exact orientation_root_node group
  · omega
  · omega
  · exact Realizes.witness (orientation_witness_0 group)
  · apply Realizes.add (leftNode := 377 + 4 * group.val)
      (rightNode := 1205 + 4 * group.val)
    · exact orientation_add_node group
    · omega
    · omega
    · exact Realizes.witness (orientation_witness_1 group)
    · apply Realizes.mul (leftNode := 379 + 4 * group.val)
        (rightNode := 1204 + 4 * group.val)
      · exact orientation_mul_node group
      · omega
      · omega
      · exact Realizes.witness (orientation_witness_3 group)
      · apply Realizes.sub (leftNode := 378 + 4 * group.val)
          (rightNode := 377 + 4 * group.val)
        · exact orientation_delta_node group
        · omega
        · omega
        · exact Realizes.witness (orientation_witness_2 group)
        · exact Realizes.witness (orientation_witness_1 group)

def orientationCertificate : OrientationCertificate
    HegemonCrypto.SmallWood.SmzaRp05Components.program where
  canonical := SmzaRp05LocalCertificate.certificate.canonical
  root := fun group => 1207 + 4 * group.val
  member := by
    intro group
    have bound : 121 + group.val < exactNonlinearRoots.length := by
      have lengthBound : 128 ≤ exactNonlinearRoots.length := by decide
      have groupBound := group.isLt
      omega
    change 1207 + 4 * group.val ∈ exactNonlinearRoots
    have found : exactNonlinearRoots[121 + group.val] = 1207 + 4 * group.val := by
      fin_cases group <;> rfl
    rw [← found]
    exact List.getElem_mem bound
  realizes := orientation_realizes

/-- The fourteen family20 rows bind the active final call (35 or 72) to
public anchor words 47..53. Parsed CSR targets are nodes 196..202 for input0
and 271..277 for input1; each is the active public bit multiplied by that
root word. -/
def exactPublicRoot (cell : PublicRootCell) : CsrExecutableAttempt where
  globalIndex := 18241 + 7 * cell.1.val + cell.2.val
  family := 20
  localIndex := 7 * cell.1.val + cell.2.val
  emission := 1
  terms := [(hashFinalIndex
    (currentMerkleCall cell.1 ⟨31, by decide⟩) cell.2.val,
      4 + cell.1.val)]
  targetRoot := if cell.1.val = 0 then 196 + cell.2.val
    else 271 + cell.2.val

theorem exact_public_root_member :
    ∀ cell : PublicRootCell,
      exactPublicRoot cell ∈
        HegemonCrypto.SmallWood.SmzaRp05Components.program.csrAttempts := by
  rintro ⟨input, limb⟩
  apply member_of_attemptAt
  · have hi := input.isLt
    have hl := limb.isLt
    simp only [exactPublicRoot]
    omega
  · fin_cases input <;> fin_cases limb <;> rfl

private theorem public_active_lookup (input : Fin 2) :
    program.csrExpressions[4 + input.val]? = some (.publicWord input.val) := by
  change exactCsrExpressions[4 + input.val]? = some (.publicWord input.val)
  fin_cases input <;> rfl

private theorem public_word_lookup (limb : Fin 7) :
    program.csrExpressions[51 + limb.val]? = some (.publicWord (47 + limb.val)) := by
  change exactCsrExpressions[51 + limb.val]? = some (.publicWord (47 + limb.val))
  fin_cases limb <;> rfl

private theorem public_target_lookup (input : Fin 2) (limb : Fin 7) :
    program.csrExpressions[(if input.val = 0 then 196 + limb.val else 271 + limb.val)]? = some (.mul (4 + input.val) (51 + limb.val)) := by
  change exactCsrExpressions[(if input.val = 0 then 196 + limb.val else 271 + limb.val)]? = some (.mul (4 + input.val) (51 + limb.val))
  fin_cases input <;> fin_cases limb <;> rfl

private theorem public_target_realizes (input : Fin 2) (limb : Fin 7) :
    Realizes program.csrExpressions
      (if input.val = 0 then 196 + limb.val else 271 + limb.val)
      (.mul (.publicInput input.val) (.publicInput (47 + limb.val))) := by
  apply Realizes.mul (leftNode := 4 + input.val)
    (rightNode := 51 + limb.val)
  · exact public_target_lookup input limb
  · have limbBound := limb.isLt
    fin_cases input <;> norm_num <;> omega
  · have limbBound := limb.isLt
    fin_cases input <;> norm_num
  · exact Realizes.publicInput (public_active_lookup input)
  · exact Realizes.publicInput (public_word_lookup limb)

def publicRootCertificate : PublicRootCertificate
    HegemonCrypto.SmallWood.SmzaRp05Components.program where
  canonical := certificate.canonical
  activeNode := fun input => 4 + input.val
  targetNode := fun cell => if cell.1.val = 0 then 196 + cell.2.val
    else 271 + cell.2.val
  activeRealizes := by
    intro input
    exact Realizes.publicInput (public_active_lookup input)
  targetRealizes := fun cell => public_target_realizes cell.1 cell.2
  attempt := exactPublicRoot
  member := exact_public_root_member
  attemptTerms := by intro cell; rfl
  attemptTarget := by intro cell; rfl

end HegemonCrypto.SmallWood.SmzaRp05MerkleFrameInstance
