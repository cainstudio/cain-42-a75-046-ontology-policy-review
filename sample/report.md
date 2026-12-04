# Ontology & Policy Review

**SKU:** CAIN-A75-046  
**Development:** #46 Business ontologies for regulated-industry agents  
**Product status:** DELIVERABLE  
**Engine:** `ontology_policy` (`cain_a75_engines/ontologypolicy/engine.py`)  
**Profile:** `kyc_ontology`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: ontology version hashes and chain, independent review of regulated changes, version-bound decisions and re-evaluation after material change recomputed; 20/20 ontology-failure cases as expected

- **kyc_ontology**: VERIFIED
- **honest_ontology**: SOUND
- **silent_relationship_edit**: UNSOUND
- **regulated_change_unreviewed**: UNSOUND
- **owner_reviews_own_change**: UNSOUND
- **review_after_effect**: UNSOUND
- **owner_not_human**: UNSOUND
- **broken_chain**: UNSOUND
- **version_effective_out_of_order**: UNSOUND
- **decision_wrong_hash**: UNSOUND
- **decision_stale_version**: UNSOUND
- **decision_relies_on_missing**: UNSOUND
- **regulated_decision_on_unregulated**: UNSOUND
- **open_decision_not_reevaluated**: UNSOUND
- **reevaluation_before_change**: UNSOUND
- **reevaluation_by_agent**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **closed_decision_needs_no_reevaluation**: SOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the ontology and decision record. It does not judge whether the relationships are true in the business or whether a decision was right. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
