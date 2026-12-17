import Lean.Elab.Command
import Lean.Meta.Eqns
import Lean.Util.CollectAxioms
import Stub
import Wave2Theorems
import Wave4Theorems

#print axioms Slh.checkedOfBounds
#print axioms Slh.addSafe
#print axioms Slh.mulSafe
#print axioms Slh.divSafe
#print axioms Slh.remSafe
#print axioms Slh.rejectedOperations
#print axioms Slh.byteExact
#print axioms Slh.appendByte
#print axioms Slh.treeExact
#print axioms Slh.leafExact
#print axioms Slh.packedExact
#print axioms Slh.splitExact
#print axioms Slh.ascendExact
#print axioms Slh.initialExact
#print axioms Slh.pathEnds
#print axioms Slh.layerExact
#print axioms Slh.windowExact
#print axioms Slh.forsExact
#print axioms Slh.dropSuffix
#print axioms Slh.digitExact
#print axioms Slh.indexedBaseExact
#print axioms Slh.lengthExact
#print axioms Slh.boundsExact
#print axioms Slh.slotInjective
#print axioms Slh.slotComplete
#print axioms Slh.coversExact
#print axioms Slh.signaturePartition
#print axioms Slh.outsideSignature
#print axioms Slh.subSafe
#print axioms Slh.wotsStepExact
#print axioms Slh.messageDigitsExact
#print axioms Slh.wotsFoldExact
#print axioms Slh.wotsSuffixExact
#print axioms Slh.wotsExact
#print axioms Slh.stepsExact
#print axioms Slh.stepBounds
#print axioms Slh.wotsSchedules
#print axioms Slh.compressionExact
#print axioms Slh.intBytesExact
#print axioms Slh.layerByteExact
#print axioms Slh.addressExact
#print axioms Slh.layerAddressExact
#print axioms Slh.inputExact
#print axioms Slh.runChainExact
#print axioms Slh.pieceExact
#print axioms Slh.collectExact
#print axioms Slh.nodeAddressExact
#print axioms Slh.nodeWidth
#print axioms Slh.nodeInputLength
#print axioms Slh.nodeHashExact
#print axioms Slh.endpointExact
#print axioms Slh.wotsKeyExact
#print axioms Slh.orderedFold
#print axioms Slh.pathParity
#print axioms Slh.siblingExact
#print axioms Slh.pathExact
#print axioms Slh.bindKnown
#print axioms Slh.forsRootExact
#print axioms Slh.forsKeyExact
#print axioms Slh.layerStepExact
#print axioms Slh.hypertreeExact
#print axioms Slh.rootSlice
#print axioms Slh.blockExact
#print axioms Slh.digestFields
#print axioms Slh.trimDigest
#print axioms Slh.rebuildExact
#print axioms Slh.verifyExact
#print axioms Slh.Bounds.inputs
#print axioms Slh.Bounds.dataInputs
#print axioms Slh.Bounds.outputs
#print axioms Slh.Bounds.height
#print axioms Slh.Bounds.selfBorn
#print axioms Slh.Bounds.firstBorn
#print axioms Slh.Bounds.value
#print axioms Slh.Bounds.size
#print axioms Slh.domainExact
#print axioms Slh.countExact
#print axioms Slh.messageWidth
#print axioms Slh.messageExact
#print axioms Slh.batchExact
#print axioms Slh.firstCannotDelegate
#print axioms Slh.refreshArithmetic
#print axioms Slh.feeHashExact
#print axioms Slh.successorExact
#print axioms Slh.renewalExact
#print axioms Slh.batchCannotRenew
#print axioms Slh.choiceExact
#print axioms Slh.choiceSizes
#print axioms Slh.routeExact
#print axioms Slh.checkedRoute
#print axioms Slh.firstBatchRoute
#print axioms Slh.vaultExact
#print axioms Slh.hybridOrdinaryWithoutDlog
#print axioms Slh.hybridRecoveryWithoutDlog
#print axioms Slh.stubDispatch
#print axioms Slh.stubMissing
#print axioms Slh.stubMismatch
#print axioms Slh.stubMatch
#print axioms Slh.stubVaultExact
#print axioms Slh.stubAlternative
#print axioms Slh.stubHybridOrdinaryWithoutDlog
#print axioms Slh.wotsDigitOrder
#print axioms Slh.wotsChecksumDominance
#print axioms Slh.wotsChecksumFitsFips205
#print axioms Slh.wotsChecksumFitsOracle48
#print axioms Slh.wotsChecksumFitsOracle64
#print axioms Slh.wotsOracleStepLaw
#print axioms Slh.wotsOracleStepsDivisible
#print axioms Slh.slhTotalStepsAligned
#print axioms Slh.slhWotsStepLaw
#print axioms Slh.slhWotsStepsDivisible
#print axioms Slh.slhWotsStepBounds
#print axioms Slh.slhWotsGap285
#print axioms Slh.slhWotsGap285Unique
#print axioms Slh.domainTagInjective
#print axioms Slh.p2mrDomainTags
#print axioms Slh.storageRentLeaderGuard
#print axioms Slh.variantCByteMaskExact
#print axioms Slh.variantCByteStepDivRem
#print axioms Slh.p6OptionC3DutyCycle

#print axioms Slh.wotsCSpernerAntichain
#print axioms Slh.wotsCStrictIncreaseExists
#print axioms Slh.wotsCConstantVerifierSteps
#print axioms Slh.wotsCVerifierSteps32
#print axioms Slh.wotsCWordsExact
#print axioms Slh.wotsCSumsSucc
#print axioms Slh.wotsCSumsLength
#print axioms Slh.wotsCSumsBound
#print axioms Slh.wotsCWeightSplit
#print axioms Slh.wotsCWeightDigit
#print axioms Slh.wotsCWeightPower
#print axioms Slh.wotsCCountExact
#print axioms Slh.wotsCCountTotal
#print axioms Slh.wotsCSumsReverse
#print axioms Slh.wotsCCountSymmetry
#print axioms Slh.wotsCCountSucc
#print axioms Slh.wotsCCounts32
#print axioms Slh.wotsCCountMirror32
#print axioms Slh.wotsCTrials240
#print axioms Slh.wotsCTrials280
#print axioms Slh.wotsCTrials300
#print axioms Slh.wotsCTrials320
#print axioms Slh.wotsCEntropy320
#print axioms Slh.guardStepMono
#print axioms Slh.skipDeltaBound
#print axioms Slh.guardTraceBounded
#print axioms Slh.guardTraceNoDuplicateLeaf
#print axioms Slh.fastCostLimits
#print axioms Slh.zeroForkFixedThreshold
#print axioms Slh.nativeFixedThreshold
#print axioms Slh.zeroForkCostLimit
#print axioms Slh.nativeCostLimit
#print axioms Slh.maximumAtCostLimit
#print axioms Slh.zeroForkUniformParity
#print axioms Slh.nativeUniformParity
#print axioms Slh.zeroForkFallbackParity
#print axioms Slh.nativeFallbackParity
#print axioms Slh.fallbackBoundaryCapacities
#print axioms Slh.revealAndExpireDisjoint
#print axioms Slh.slhDsaOnlyAbsorbing
#print axioms Slh.slhDsaOnlyIrreversible
#print axioms Slh.burnOnExpirePrincipalGain
#print axioms Slh.burnOnExpireReachable

open Lean

run_cmd do
  let env ← getEnv
  let lines := (← getFileMap).source.splitOn "\n" |>.map String.trim
  let allowed := [`propext, `Classical.choice, `Quot.sound]
  let mut count := 0
  for moduleName in [`Prim, `Gen, `Proof, `Layout, `Wots, `Chain, `CoreGen, `Assembly, `Paths, `Verifier,
      `Vault, `PolicyGen, `Policy, `StubGen, `Stub, `Wave2Theorems, `Wave4Theorems] do
    let some index := env.getModuleIdx? moduleName | throwError "Missing module {moduleName}"
    for info in env.header.moduleData[index.toNat]!.constants do
      if let .axiomInfo decl := info then
        throwError "Unexpected axiom declaration {decl.name}"
      for dependency in ← collectAxioms info.name do
        unless allowed.contains dependency do
          throwError "Unexpected dependency {dependency} in {info.name}"
      if let .thmInfo decl := info then
        let constructorLemma := match decl.name with
          | .str parent suffix => env.isConstructor parent && ["sizeOf_spec", "inj", "injEq"].contains suffix
          | _ => false
        -- Lean generates these recursion theorems for the two inductive predicates.
        -- Their dependencies are checked above, alongside every other declaration.
        let traceRecursor := [``Slh.GuardTrace.brecOn, ``Slh.VaultTrace.brecOn].contains decl.name
        unless constructorLemma || traceRecursor || decl.name.isInternal ||
            (Meta.declFromEqLikeName env decl.name).isSome do
          unless lines.contains s!"#print axioms {decl.name}" do
            throwError "Missing audit entry for {decl.name}"
          count := count + 1
  unless count > 0 && count == (lines.filter (·.startsWith "#print axioms ")).length do
    throwError "Mismatch between theorems and audit entries"
