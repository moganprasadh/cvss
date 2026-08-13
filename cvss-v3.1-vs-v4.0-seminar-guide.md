# CVSS v3.1 vs v4.0 — Seminar Guide

A teaching reference for presenting the differences between CVSS v3.1 and v4.0 to a security team. Structured so you can lift sections straight into slides, and includes discussion prompts and a worked example for a hands-on segment.

Sources: [CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document), [CVSS v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document), [NVD Vulnerability Metrics](https://nvd.nist.gov/vuln-metrics/cvss)

---

## 1. Why this matters

CVSS v4.0 (released Nov 2023, now in general use) is the biggest revision since v3.0 in 2015. It isn't a patch — it changes the metric set, the vector string format, the default assumptions, and *how the score itself is computed*. A team that keeps treating v4.0 like "v3.1 with a couple extra fields" will misread scores and misconfigure automation. That's the core message to land in the seminar.

**Headline framing for the room:** v3.1 asks "how bad is this vulnerability, intrinsically?" and treats Temporal/Environmental context as optional seasoning. v4.0 insists that a score always reflects Base *and* Threat *and* Environmental context — even if that context is just a default assumption — and it labels the score accordingly (`CVSS-B`, `CVSS-BE`, `CVSS-BT`, `CVSS-BTE`).

---

## 2. Orientation table

| | CVSS v3.1 | CVSS v4.0 |
|---|---|---|
| Metric groups | 3: Base, Temporal, Environmental | 4: Base, Threat, Environmental, Supplemental |
| Base impact model | Confidentiality/Integrity/Availability + a binary Scope (Unchanged/Changed) | Split into Vulnerable System impact (VC/VI/VA) and Subsequent System impact (SC/SI/SA) — 6 metrics, no Scope field |
| Attack complexity | One metric (AC) blending attacker skill, race conditions, on-path requirements | Split into AC (security controls to defeat, e.g. ASLR/DEP) and a new Attack Requirements (AT) metric (deployment conditions, e.g. race conditions, on-path position) |
| User Interaction | 2 values: None, Required | 3 values: None, Passive, Active |
| Time-based group | Temporal: Exploit Code Maturity (5 values) + Remediation Level + Report Confidence | Threat: Exploit Maturity only (4 values) — Remediation Level and Report Confidence removed entirely |
| New group | — | Supplemental: Safety, Automatable, Recovery, Value Density, Vulnerability Response Effort, Provider Urgency — **never affects the numeric score** |
| Environmental defaults | Not Defined = Medium (neutral) | Not Defined = High (worst case) |
| Vector string order | Recommended order; other orderings are valid | Mandatory strict order; any other order is an invalid vector |
| Scoring math | Closed-form weighted equations, published in the spec, hand-computable | MacroVector equivalence classes + lookup table + interpolation — no closed-form formula; you need the reference calculator or `cvss_lookup.js` |
| Severity bands | None/Low/Medium/High/Critical, 0.0 / 0.1–3.9 / 4.0–6.9 / 7.0–8.9 / 9.0–10.0 | Identical bands and thresholds |
| Nomenclature | Just "CVSS score" | CVSS-B, CVSS-BE, CVSS-BT, CVSS-BTE — labels which groups fed the number |

---

## 3. The structural change: Scope → Vulnerable/Subsequent System

This is the single change worth spending the most seminar time on, because it touches almost every downstream metric.

**v3.1's Scope (S)** was a boolean: did the exploited component's impact stay inside the same "security authority," or spill into a different one? If it spilled, `Scope: Changed`, and the whole scoring formula switched to a different (steeper) branch. In practice, analysts found "security authority" genuinely hard to apply consistently — is a sandboxed plugin a different authority from its host app? Reasonable people disagreed, and Scope became one of the most contested fields in v3.1 scoring, both in this team's day-to-day triage and industry-wide.

**v4.0 drops Scope entirely** and instead asks the analyst to score impact twice: once for the **Vulnerable System** (the thing with the bug) and once for the **Subsequent System** (anything downstream that suffers as a result — another host, a service, or per the Environmental group, even human safety). That gives six impact metrics instead of three:

- `VC` / `VI` / `VA` — Confidentiality/Integrity/Availability impact to the vulnerable system
- `SC` / `SI` / `SA` — Confidentiality/Integrity/Availability impact to the subsequent system (`None` if there's no spillover)

The underlying question is the same one Scope was trying to capture, but instead of a single "did it spread" toggle, you now describe *what* spread and *how badly* — which is closer to how analysts actually reason about it and tends to produce more consistent scores across a team.

---

## 4. Base metric changes, one by one

**Attack Vector (AV)** — essentially unchanged: Network/Adjacent/Local/Physical. v4.0's Adjacent description explicitly folds in NFC alongside Bluetooth/Wi-Fi, and Local now explicitly covers terminal emulation (SSH), but the scoring logic is the same.

**Attack Complexity (AC) — redefined, not just renamed.** In v3.1, AC:High covered a grab-bag: needing to win a race condition, needing to be on-path (MITM), needing to gather target-specific recon, *and* needing to defeat security mitigations like ASLR/DEP — all folded into one metric. v4.0 splits this cleanly:
- **AC** now covers only *security-enhancing mechanisms the attacker must defeat* (ASLR, DEP, obtaining a target-specific secret).
- **AT (Attack Requirements)** — new metric — covers *deployment/execution conditions that aren't security controls but still gate success*: winning a race condition, needing to be positioned on-path.

This split is worth a slide on its own — teams that scored race conditions as `AC:H` in v3.1 need to re-map that to `AT:P` in v4.0, not `AC:H`.

**Privileges Required (PR)** — same three values (None/Low/High). v4.0 adds explicit guidance that self-service-provisioned accounts (e.g. free trial signups) don't count as a privilege requirement if the attacker can grant themselves access as part of the attack, and treats unchanged default credentials the same as hard-coded credentials (`PR:N`).

**User Interaction (UI) — more granular.** v3.1 had only None/Required. v4.0 splits Required into:
- **Passive (P)** — involuntary interaction that doesn't require the user to subvert protections (viewing a page with stored XSS, an app calling a planted malicious binary).
- **Active (A)** — the user must consciously act in a way that itself weakens protection (importing a file in a specific way, dismissing a security warning, submitting a crafted string).

This distinction matters for phishing-adjacent vulnerabilities your team scores often — a stored-XSS-via-page-view is now clearly `UI:P`, while a "user must click through this security warning" flow is `UI:A`, and the two score differently.

**Impact metrics (C/I/A)** — see Section 3 above; now six metrics (VC/VI/VA + SC/SI/SA) instead of three plus Scope.

---

## 5. Temporal → Threat: a simplification, not an expansion

v3.1's Temporal group had three metrics: Exploit Code Maturity, Remediation Level, and Report Confidence. In practice, almost no one populated Remediation Level or Report Confidence — most published scores were Base-only, and even Temporal-aware consumers mostly cared about exploit availability. v4.0 responds by cutting the group down to one metric:

**Exploit Maturity (E)** — four values instead of five:
- `Not Defined (X)` — default, treated as worst case (`Attacked`)
- `Attacked (A)` — either active in-the-wild attacks reported, or ready-made exploit toolkits are available (this merges what used to be split across v3.1's "High" and "Functional")
- `Proof-of-Concept (P)` — PoC code public, no reports of real attacks or toolkits
- `Unreported (U)` — no PoC, no reported attacks, no toolkits

Remediation Level and Report Confidence are gone. If your team relied on those fields for prioritization, that logic needs to move elsewhere — most teams fold patch availability into their own ticketing/SLA process rather than into CVSS itself now.

---

## 6. Environmental metrics

Confidentiality/Integrity/Availability Requirements (CR/IR/AR) are conceptually unchanged, but note the **default flipped**: in v3.1, `Not Defined` defaults to Medium (neutral); in v4.0, `Not Defined` defaults to High (worst case). That's consistent with v4.0's general "assume worst case when data is missing" philosophy — worth flagging so the team doesn't assume an unset Environmental field is neutral the way it used to be.

The Modified Base metrics expand to mirror the new Base structure: `MAV, MAC, MAT, MPR, MUI, MVC, MVI, MVA, MSC, MSI, MSA` (11 fields, up from 8 in v3.1's `MAV, MAC, MPR, MUI, MS, MC, MI, MA`).

**New: Safety (S) as a Modified Subsequent System value.** `MSI` and `MSA` can be set to a special value `Safety (S)` — above High — when exploiting the vulnerability could plausibly cause human injury (using IEC 61508 severity categories: Marginal/Critical/Catastrophic). This is aimed squarely at OT/ICS/medical-device environments and didn't exist in v3.1 at all.

---

## 7. New: Supplemental metrics (never affect the score)

This is a genuinely new group with no v3.1 analog. Six optional metrics, each purely informational — **none of them change the numeric CVSS score**, ever. It's up to your own risk process to decide how much weight to give them:

| Metric | Question it answers |
|---|---|
| Safety (S) | Could exploitation plausibly injure someone? |
| Automatable (AU) | Can an attacker script recon → weaponize → deliver → exploit across many targets at once (i.e., is this wormable)? |
| Recovery (R) | Does the system recover automatically, need manual user action, or is it irrecoverable? |
| Value Density (V) | Diffuse (e.g. one email client) or concentrated (e.g. a central mail server) resource under attacker control? |
| Vulnerability Response Effort (RE) | How hard is it for consumers to respond — trivial config change vs. scheduled outage vs. physical hardware replacement? |
| Provider Urgency (U) | A vendor-supplied urgency flag (Red/Amber/Green/Clear) passed through the supply chain |

Good discussion point for the seminar: Automatable is arguably the field your team should care about most day to day, since it's the closest thing CVSS now has to a "could this become the next mass-exploited CVE" flag — but it still won't move the number.

---

## 8. Nomenclature: CVSS-B / CVSS-BE / CVSS-BT / CVSS-BTE

v3.1 never had a labeling convention — "the CVSS score" was ambiguous about whether Temporal/Environmental were folded in. v4.0 fixes this explicitly:

- **CVSS-B** — Base metrics only (this is almost always what you see in NVD and vendor advisories)
- **CVSS-BE** — Base + Environmental
- **CVSS-BT** — Base + Threat
- **CVSS-BTE** — all three

Crucially, in v4.0, Threat and Environmental values are **always** part of the calculation — if you don't supply them, they default to `Not Defined`, which the spec explicitly treats as the worst-case value for scoring purposes. So a "CVSS-B" score isn't "just the base metrics with everything else ignored" the way v3.1's Base Score was; it's "Base metrics, with Threat/Environmental assumed worst-case." Make sure the team understands they should always state which nomenclature a score uses when reporting it internally.

---

## 9. Scoring methodology — the part most teams miss

This is the change with zero visible surface area (the number still lands between 0 and 10) but the biggest internal difference, and it's worth its own slide.

**v3.1**: published, closed-form equations. Impact and Exploitability sub-scores are computed from documented constants (e.g. `AttackVector: Network = 0.85`), combined via a documented formula, and rounded with a specified algorithm. Anyone can reimplement it from the spec text and reproduce identical scores. The weights themselves were tuned by the CVSS SIG in collaboration with Deloitte & Touche against ~expert-labeled severity rankings.

**v4.0**: no closed-form formula at all. The SIG took roughly 15 million possible CVSS-BTE vectors, grouped them into 270 **equivalence sets** ("MacroVectors") using six equivalence-class sub-groupings (EQ1–EQ6, covering things like AV/PR/UI jointly, AC/AT jointly, impact levels, exploit maturity, etc.), had experts pairwise-rank the MacroVectors by severity, and derived a lookup table of MacroVector scores from that ranking. An individual vector's score is then the score of its MacroVector's highest-severity vector, minus an interpolated distance based on how far that vector sits from the top of its MacroVector.

**Practical takeaway for the team:** you cannot hand-verify a v4.0 score by re-deriving it from the spec the way you could with v3.1 — you need the official calculator or the `cvss_lookup.js` reference table on GitHub. If your team has any homegrown scoring tools or spreadsheets that reimplement the v3.1 formula, they cannot simply be "updated" for v4.0 — they need to ingest the lookup table.

---

## 10. Vector string differences

- v3.1: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N` — 8 mandatory Base fields, order recommended but not enforced.
- v4.0: `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N` — 11 mandatory Base fields, order is **mandatory**; any other ordering is an invalid vector string.

If your team has scripts that parse vector strings positionally rather than by key, this is a hard break, not a soft one — v4.0 vectors are both longer and stricter.

---

## 11. Why FIRST made these changes (framing for skeptical attendees)

Someone in the room will ask "why fix what wasn't broken?" Have these ready:

- **Scope was the most-disputed v3.1 field.** "Security authority" boundaries were genuinely ambiguous, and it silently flipped which scoring equation branch applied — small disagreements produced disproportionate score swings.
- **Attack Complexity conflated unrelated concepts** (attacker skill, race conditions, MITM position, security-mitigation bypass) into one Low/High toggle, losing information analysts actually had.
- **Temporal metrics were mostly unused** — publishers overwhelmingly shipped Base-only scores, so Remediation Level and Report Confidence added spec complexity without adding real-world signal.
- **No way to flag safety-critical or mass-exploitable vulnerabilities** — OT/ICS and IoT vulnerabilities didn't have a home for "this could hurt someone" or "this is wormable," so v4.0 added Safety and Automatable.
- **Ambiguity about what a "CVSS score" actually included** — the new CVSS-B/BE/BT/BTE nomenclature forces explicit labeling.

---

## 12. Operational impact for your team

- **NVD status (current as of 2026):** NVD supports v2.0 (retired for new CVE records), v3.x, and v4.0 simultaneously. For newly published CVEs it now publishes CVSS v4.0 scores alongside v3.1. It has **not** committed to retroactively rescoring the existing CVE backlog under v4.0 — older CVEs keep v3.1 as their primary score. NVD itself only assesses and publishes Base scores (CVSS-B); Threat/Environmental/Supplemental scoring remains the consumer's responsibility either way.
- **Scores are not directly comparable across versions.** A v3.1 7.5 and a v4.0 7.5 for what looks like "the same" vulnerability class are not interchangeable — different metrics went in, different math produced them. Don't diff or average across versions in dashboards or SLA rules.
- **Automation/tooling needs updates**, not just a version bump: new mandatory vector fields, strict field ordering, and a lookup-table-based scorer instead of a formula.
- **Expect a multi-year transition.** Scanner vendors, CNAs, and your own advisories will likely carry both v3.1 and v4.0 scores side by side for some time — plan ticketing rules to handle either.

---

## 13. Worked example for the live demo

Scenario: an authenticated file-upload endpoint lets a low-privileged user upload a crafted file that, when processed by an internal image-conversion service on a separate host, achieves code execution on that second host.

| Metric | v3.1 | v4.0 |
|---|---|---|
| Attack Vector | AV:N | AV:N |
| Attack Complexity | AC:L | AC:L |
| Attack Requirements | *(doesn't exist)* | AT:N |
| Privileges Required | PR:L | PR:L |
| User Interaction | UI:N | UI:N |
| Scope | S:C *(impact crosses to another host)* | *(doesn't exist — see below)* |
| Confidentiality/Integrity/Availability | C:H/I:H/A:H *(scored on the impacted downstream host, since Scope changed)* | VC:N/VI:N/VA:N (no impact on the upload service itself) + SC:H/SI:H/SA:H (full compromise of the downstream image-conversion host) |

Walking through this live is the fastest way to make Section 3's Scope-split explanation click — ask the room to score it in v3.1 first, then have them redo it in v4.0 and compare where the reasoning diverges.

---

## 14. Suggested seminar agenda (75–90 min)

1. **Why this matters** (5 min) — Section 1
2. **Orientation table walkthrough** (10 min) — Section 2
3. **Deep dive: Scope → Vulnerable/Subsequent System** (15 min) — Section 3, use the diagram/table
4. **Base metric changes** (15 min) — Section 4, emphasize AC/AT split and UI granularity
5. **Threat, Environmental, Supplemental** (15 min) — Sections 5–7
6. **Scoring methodology reality check** (10 min) — Section 9, sets expectations for tooling
7. **Live worked example** (10 min) — Section 13, score it together
8. **Operational rollout plan for our team** (10 min) — Section 12, turn into action items

---

## 15. Discussion / quiz questions

1. A vulnerability requires winning a race condition. Is that `AC:H` or `AT:P` in v4.0, and why did it move?
2. Why does v4.0's Environmental group default `Not Defined` to High instead of Medium — what philosophy does that reflect?
3. A vendor advisory publishes only a CVSS-B score. What does that tell you — and *not* tell you — about the Threat and Environmental context under v4.0's rules?
4. Why can't you hand-verify a v4.0 score from the specification the way you could a v3.1 score?
5. Name one Supplemental metric your team should track internally even though it never changes the number, and explain why.

---

## 16. Further reading

- [CVSS v3.1 Specification Document](https://www.first.org/cvss/v3.1/specification-document)
- [CVSS v4.0 Specification Document](https://www.first.org/cvss/v4.0/specification-document)
- [CVSS v4.0 User Guide](https://www.first.org/cvss/v4.0/user-guide)
- [CVSS v4.0 Examples Document](https://www.first.org/cvss/v4.0/examples)
- [CVSS v4.0 Calculator](https://www.first.org/cvss/calculator/4.0)
- [CVSS v4.0 lookup table (GitHub)](https://github.com/FIRSTdotorg/cvss-v4-calculator/blob/main/cvss_lookup.js)
- [NVD Vulnerability Metrics](https://nvd.nist.gov/vuln-metrics/cvss)
