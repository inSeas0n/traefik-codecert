/-
  VerifyAxioms.lean — Pure-Init `#print axioms` Lock across all TraefikCodeCert theorems.
  Axiom ceiling: strictly <= {propext} (ZERO Classical.choice, ZERO Quot.sound, ZERO sorryAx).
-/
import TraefikCodeCert

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_loadCaFiles_preserves_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_loadCaFiles_preserves_length

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_hasRetainedUnreadable_iff_hasUnreadable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_hasRetainedUnreadable_iff_hasUnreadable

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_file_ca_fail_closed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_file_ca_fail_closed_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_unreadable_never_accepts_open' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_unreadable_never_accepts_open

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_all_readable_nonempty_enforces_mtls' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_all_readable_nonempty_enforces_mtls

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t01_empty_cas_no_client_auth' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t01_empty_cas_no_client_auth

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t02_epTlsInv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t02_epTlsInv_preserved

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t02_entrypoint_tls_isolation_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t02_entrypoint_tls_isolation_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t02_single_write_preserves_r1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t02_single_write_preserves_r1

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t02_single_write_updates_r2' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t02_single_write_updates_r2

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t02_model_opt_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t02_model_opt_preserved

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_natListEq_refl' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_natListEq_refl

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_natListEq_eq' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_natListEq_eq

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_canonicalize_idempotent' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_canonicalize_idempotent

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_canonicalize_ignores_trailing_dot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_canonicalize_ignores_trailing_dot

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_trailing_dot_conflict_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_trailing_dot_conflict_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_same_tls_option_no_conflict' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_same_tls_option_no_conflict

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t03_conflict_symmetric_labels' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t03_conflict_symmetric_labels

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t04_tcp_tls_handshake_bounded_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t04_tcp_tls_handshake_bounded_sound

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t04_fast_handshake_completes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t04_fast_handshake_completes

/-- info: 'TraefikCodeCert.Proofs.TlsIsolationProofs.t04_https_forwarder_preserves_zero_timeout' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.TlsIsolationProofs.t04_https_forwarder_preserves_zero_timeout

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_all_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_all_empty

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_preserves_names' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_preserves_names

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_preserves_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_preserves_length

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_idempotent' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_stripOutTrailers_idempotent

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_member_value_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_member_value_empty

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_request_trailers_stripped_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t05_request_trailers_stripped_sound

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_ingress_auth_identity_derived_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_ingress_auth_identity_derived_sound

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_original_uri_preserved_after_rewrite' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_original_uri_preserved_after_rewrite

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_realIp_uses_trusted_xff_when_present' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_realIp_uses_trusted_xff_when_present

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_realIp_falls_back_to_remote_when_untrusted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_realIp_falls_back_to_remote_when_untrusted

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_scheme_ignores_ws_upgrade_proto' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_scheme_ignores_ws_upgrade_proto

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_scheme_uses_trusted_https' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_scheme_uses_trusted_https

/-- info: 'TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_withRequestUri_first_kept_wins' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.HeaderFirewallProofs.t06_withRequestUri_first_kept_wins

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_proxy_auth_connection_bound_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_proxy_auth_connection_bound_sound

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_already_stuck_stays_dedicated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_already_stuck_stays_dedicated

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_non_connbound_uses_shared' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_non_connbound_uses_shared

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_ntlm_head_detected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_ntlm_head_detected

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_negotiate_head_detected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_negotiate_head_detected

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t07_basic_bearer_not_connbound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t07_basic_bearer_not_connbound

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fastPoolInv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fastPoolInv_preserved

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fast_proxy_pool_isolation_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_fast_proxy_pool_isolation_sound

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_ntlm_request_never_grows_shared_pool' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_ntlm_request_never_grows_shared_pool

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_ntlm_request_sticks_frontend' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_ntlm_request_sticks_frontend

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_subsequent_req_on_stuck_frontend_isolated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_subsequent_req_on_stuck_frontend_isolated

/-- info: 'TraefikCodeCert.Proofs.NtlmPoolProofs.t08_allSocketsUntaintedBool_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.NtlmPoolProofs.t08_allSocketsUntaintedBool_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_parseQValueMilli_le_1000' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_parseQValueMilli_le_1000

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_accept_encoding_bounded_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_accept_encoding_bounded_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_default_four_encodings_cap' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_default_four_encodings_cap

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_invalid_qvalue_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t09_invalid_qvalue_rejected

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_compress_memory_capped_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_compress_memory_capped_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_brotli_options_within_cap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_brotli_options_within_cap

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_zstd_options_within_cap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t10_zstd_options_within_cap

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_wasm_root_confinement_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_wasm_root_confinement_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_parent_escape_from_root_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_parent_escape_from_root_rejected

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_absolute_symlink_target_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t11_absolute_symlink_target_rejected

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_k8s_empty_cross_provider_deny_all_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_k8s_empty_cross_provider_deny_all_sound

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_unset_allows_all' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_unset_allows_all

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_explicit_list_membership_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_explicit_list_membership_exact

/-- info: 'TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_explicit_list_head_allowed' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.BoundsSandboxProofs.t12_explicit_list_head_allowed

/-- info: 'TraefikCodeCert.Proofs.MasterSoundness.traefik_v3_8_3_master_soundness' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.Proofs.MasterSoundness.traefik_v3_8_3_master_soundness

/-- info: 'TraefikCodeCert.BugInjection.Historical.T01.t01_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T01.t01_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T01.t01_buggy_drops_unreadable_ca' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T01.t01_buggy_drops_unreadable_ca

/-- info: 'TraefikCodeCert.BugInjection.Historical.T01.t01_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T01.t01_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T02.t02_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T02.t02_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T02.t02_buggy_aliases_r1_tls_opt' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T02.t02_buggy_aliases_r1_tls_opt

/-- info: 'TraefikCodeCert.BugInjection.Historical.T02.t02_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T02.t02_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T03.t03_non_vacuity' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T03.t03_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T03.t03_buggy_misses_trailing_dot_conflict' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T03.t03_buggy_misses_trailing_dot_conflict

/-- info: 'TraefikCodeCert.BugInjection.Historical.T03.t03_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T03.t03_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T04.t04_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T04.t04_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T04.t04_buggy_hangs_unbounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T04.t04_buggy_hangs_unbounded

/-- info: 'TraefikCodeCert.BugInjection.Historical.T04.t04_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T04.t04_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T05.t05_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T05.t05_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T05.t05_buggy_forwards_trailer_values' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T05.t05_buggy_forwards_trailer_values

/-- info: 'TraefikCodeCert.BugInjection.Historical.T05.t05_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T05.t05_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T06.t06_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T06.t06_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T06.t06_buggy_accepts_forged_headers' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T06.t06_buggy_accepts_forged_headers

/-- info: 'TraefikCodeCert.BugInjection.Historical.T06.t06_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T06.t06_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T07.t07_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T07.t07_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T07.t07_buggy_routes_proxy_auth_shared' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T07.t07_buggy_routes_proxy_auth_shared

/-- info: 'TraefikCodeCert.BugInjection.Historical.T07.t07_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T07.t07_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T08.t08_non_vacuity' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T08.t08_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T08.t08_buggy_taints_shared_idle_pool' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T08.t08_buggy_taints_shared_idle_pool

/-- info: 'TraefikCodeCert.BugInjection.Historical.T08.t08_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T08.t08_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T09.t09_non_vacuity' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T09.t09_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T09.t09_buggy_exceeds_supported_len' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T09.t09_buggy_exceeds_supported_len

/-- info: 'TraefikCodeCert.BugInjection.Historical.T09.t09_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T09.t09_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T10.t10_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T10.t10_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T10.t10a_buggy_brotli_exceeds_mem_cap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T10.t10a_buggy_brotli_exceeds_mem_cap

/-- info: 'TraefikCodeCert.BugInjection.Historical.T10.t10b_buggy_zstd_exceeds_mem_cap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T10.t10b_buggy_zstd_exceeds_mem_cap

/-- info: 'TraefikCodeCert.BugInjection.Historical.T10.t10_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T10.t10_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T11.t11_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T11.t11_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T11.t11_buggy_escapes_host_mount' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T11.t11_buggy_escapes_host_mount

/-- info: 'TraefikCodeCert.BugInjection.Historical.T11.t11_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T11.t11_disproof_buggy_violates_spec

/-- info: 'TraefikCodeCert.BugInjection.Historical.T12.t12_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T12.t12_non_vacuity

/-- info: 'TraefikCodeCert.BugInjection.Historical.T12.t12_buggy_allows_namespace_when_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T12.t12_buggy_allows_namespace_when_empty

/-- info: 'TraefikCodeCert.BugInjection.Historical.T12.t12_disproof_buggy_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms TraefikCodeCert.BugInjection.Historical.T12.t12_disproof_buggy_violates_spec
