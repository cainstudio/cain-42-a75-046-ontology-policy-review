# CAIN-A75-046 Ontology & Policy Review

**Verdict:** VERIFIED

> Recomputes a governed ontology: version hashes and chain, independent review of regulated relationship changes, decisions bound to the version in effect, and re-evaluation after material change. It does not judge the relationships' business truth.

| Ontology | Verdict | Versions | Decisions | Failed checks |
|---|---|---|---|---|
| 0 kyc-ontology | SOUND | 2 | 2 |  |

## What this proves and what it does not
- Proves: each ontology version's hash equals SHA-256 of its relationship set and chains to its predecessor; each has a named human owner; regulated relationship changes were approved by another named human before they took effect; every decision is bound to the hash of the version in effect when it was made and relies only on relationships in that version; open decisions were re-evaluated after a later version changed what they relied on; and the package's claims match.
- Does not prove: that the relationships are true, that the reviewers were competent, or that the decision outcome was correct. It is a record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key /POEDRaK82/85O4ztksUmSg2oevhi700WSmUljY2FxA=`
