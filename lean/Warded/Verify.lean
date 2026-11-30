import Warded.Types
import Warded.Spec
import Warded.Eval
import Warded.Proofs
import Warded.Partial
import Warded.Stripes

/-!
  Axiom audit for all required LDD obligations (O1–O20).
  Every theorem below must depend only on Lean's standard foundational axioms:
  `propext`, `Classical.choice`, `Quot.sound` (no `sorryAx`, no custom axioms).
-/

#print axioms Warded.Spec.allows_denies_disjoint
#print axioms Warded.Spec.allows_monotone_positive
#print axioms Warded.Proofs.evalCheck_sound_allowed
#print axioms Warded.Proofs.evalCheck_sound_denied
#print axioms Warded.Proofs.check_sound
#print axioms Warded.Proofs.evalCheck_complete_allows
#print axioms Warded.Proofs.evalCheck_complete_denies
#print axioms Warded.Proofs.exclusion_cycle_safe
#print axioms Warded.Proofs.exclusion_depth_safe
#print axioms Warded.Proofs.exclusion_condError_safe
#print axioms Warded.Proofs.true_butnot_cycle_returns_false
#print axioms Warded.Proofs.listObjects_iff_check
#print axioms Warded.Proofs.listUsersConcrete_iff_check
#print axioms Warded.Proofs.tenant_isolation_write
#print axioms Warded.Proofs.tenant_isolation_delete
#print axioms Warded.Proofs.tenant_isolation_batch
#print axioms Warded.Proofs.tenant_isolation_listObjects_write
#print axioms Warded.Proofs.tenant_isolation_listUsers_write
#print axioms Warded.Proofs.direct_write_grants_and_delete_revokes
#print axioms Warded.Proofs.invalid_direct_tuple_no_escalation
#print axioms Warded.Proofs.versioned_commit_increases_iff
#print axioms Warded.Proofs.versioned_duplicate_write_noop
#print axioms Warded.Proofs.versioned_missing_delete_noop
#print axioms Warded.Proofs.versioned_empty_batch_noop
#print axioms Warded.Proofs.versioned_commit_preserves_validity
#print axioms Warded.Proofs.versioned_write_strictly_increases
#print axioms Warded.Proofs.versioned_delete_strictly_increases
#print axioms Warded.Proofs.versioned_batch_strictly_increases
#print axioms Warded.Proofs.versioned_cache_no_stale_read
#print axioms Warded.Proofs.versioned_cache_invalidated_after_delete
#print axioms Warded.Proofs.expand_direct_leaf_sound
#print axioms Warded.Proofs.evalCheckIndexed_eq_evalCheck
#print axioms Warded.Proofs.purge_tenant_clears_target
#print axioms Warded.Proofs.purge_tenant_isolation
#print axioms Warded.Proofs.tenant_isolation_purge_check
#print axioms Warded.Proofs.versioned_purge_strictly_increases
#print axioms Warded.Proofs.batchCheck_item_sound_allowed
#print axioms Warded.Proofs.batchCheck_eq_full_map
#print axioms Warded.Proofs.contextual_check_sound_allowed
#print axioms Warded.Proofs.contextual_check_tenant_isolated
#print axioms Warded.Partial.evalFiltered_eq_evalCheck
#print axioms Warded.Partial.evalPartial_sound
#print axioms Warded.Partial.timeOp_constant_in_window
#print axioms Warded.Partial.windowed_verdict_sound
#print axioms Warded.Partial.lookupWindowed_hit
#print axioms Warded.Partial.lookupWindowed_earlier_miss
#print axioms Warded.Partial.lookupWindowed_expired_miss
#print axioms Warded.Stripes.version_eq_length
#print axioms Warded.Stripes.striped_equal_version_same_history
#print axioms Warded.Stripes.striped_commit_adds_one
#print axioms Warded.Stripes.striped_token_covered
#print axioms Warded.Stripes.late_commit_not_skipped
#print axioms Warded.Stripes.unread_row_not_skipped
#print axioms Warded.Stripes.single_position_skips
