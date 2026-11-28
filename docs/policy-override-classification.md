# Policy override classification

Normal dashboard risk overrides are deliberately limited to P-004. A request must still pass authentication, the exposed tool schema, application-session ownership, grant binding, expiry checks, and immediate pre-forwarding revalidation.

| Rule | Current behavior | Classification | Reason |
| --- | --- | --- | --- |
| P-001 | Resource is outside an allowed root/repository, or credential access lacks static authorization | Non-overridable | Would defeat a configured resource boundary or credential authorization gate. |
| P-002 | A configured secret detector matched outbound data | Non-overridable | Explicit secret exfiltration signal. |
| P-003 | Secret-bearing data targets a restricted/unknown destination, or a configured session-secret block applies | Non-overridable | Prevents secret exfiltration across a trust boundary. |
| P-004 | A destructive operation occurs in an UNTRUSTED session | Overridable | An authenticated owner can accept this request's risk; the grant remains narrowly bound and is revalidated before forwarding. |
| P-005 | Organisation-level destructive action lacks AUTHORIZED status | Non-overridable | Static authorization failure cannot be replaced by risk acceptance. |
| P-006 | Authorized destructive action in a trusted session | REVIEW | Already uses the normal authenticated approval queue. |
| P-007 | External send has uncertain destination or sensitive payload provenance | REVIEW | Already uses authenticated review; P-002/P-003 hard blocks still apply. |
| P-008 | Required inputs or security-critical metadata are missing/invalid, or session integrity is unknown | Non-overridable | Request/context integrity cannot be assumed by an approval. |
| P-009 | Static authorization is DENIED/NOT_CONFIGURED, or explicitly approval-required mutations lack an eligible review path | Non-overridable | Denial and missing authorization stay decisive. Mutations explicitly marked APPROVAL_REQUIRED enter authenticated review; approval is not an automatic allow. |
| P-010 | Every strict automatic-allow condition is satisfied | Not a block | Existing allow result, not an override case. |
| P-011 | Tool is unknown or absent from the validated manifest | Non-overridable | No validated capability exists to approve. |
| P-012 | Write operation occurs in an UNTRUSTED session | REVIEW | Already requires authenticated human review. |
| NO_ALLOW_RULE | No explicit policy grants automatic forwarding | Non-overridable | Missing permission is not itself an eligible risk exception. |
| POLICY_ERROR | Policy evaluation failed | Non-overridable | Fail-closed error path. |

Candidate situations such as outside-root access, restricted external destinations, and missing authorization stay hard blocked. Eligible operations that are already REVIEW retain their approval flow rather than being changed to overrides.
