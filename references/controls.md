# Control catalog

Choose rows from actual stack evidence. Split rows into independently testable requirements as needed. Mark exclusions with reasons. Record a single outcome per ID for this revision. For each flow summarize actor → service → data store or external provider, data classification, trust transition, required guarantee and test owner.

| ID | Expected outcome | Evidence or regression criterion |
|---|---|---|
| AUTH | Session lifetime, revocation and device policy are explicit | Approved device logout test invalidates the selected session across supported clients |
| ACCESS | Role, tenant and object permission decisions are enforced server side | Approved permissions matrix covers allowed and denied roles for each operation |
| MONEY | Payment confirmation, entitlement, refund and order transitions are consistent | Synthetic repeated provider notifications produce one recorded effect and one entitlement. Reconciliation matches ledger totals |
| API | Documented schemas, quotas, error contracts and ownership checks | Contract tests cover validation, authorization and bounded pagination. Map to applicable OWASP API controls |
| WEB | Framework output encoding, CSRF policy, cookie handling and browser isolation are documented | Framework tests and release settings match the selected profile |
| DATA | Queries use framework parameterization. Logs, exports and backups respect classification | Redacted fixtures verify log minimization. Restore test has date and owner |
| KEYS | Credentials use managed injection and a rotation process | Existing secret report and rotation receipt contain references only. Never collect values |
| DEPS | Dependencies and image components have versioned inventory and maintenance owners | Lockfile, SBOM and existing advisories match the artifact. Check exact ecosystem and vendor backports |
| BUILD | Releases have provenance, bounded CI permissions and protected environments | Review approvals, runner isolation evidence, signed artifact verification record and rollback rehearsal |
| IMAGE | Container identity, mounts and capabilities follow least privilege | Dockerfile and Compose release policy evidence covers runtime user, volumes, resource limits and image digest |
| K8S | Workload permissions, pod policy, network isolation and secrets meet baseline | Rendered Kustomize policy report, RBAC approval and network policy enforcement evidence for target namespace |
| EDGE | TLS termination, trusted proxies and service exposure match architecture | HAProxy or Nginx approved route map and certificate renewal evidence. Keep admin endpoints within documented boundaries |
| MOBILE | Device storage and session cleanup meet mobile policy | Android or iOS release tests using synthetic accounts, aligned with MASVS |
| AGENT | MCP and automation tools use scoped identities and explicit approval for consequential actions | Tool permission inventory, output minimization and audit log tests for MCP, n8n or LLM workflows |
| OPS | Alerting, restoration and incident ownership are tested | Latest recovery results compared with approved RPO and RTO |

## Stack hints

- Django and DRF — use documented authentication backends, permission classes, queryset ownership contracts, admin role matrix and migration tests.
- ASP.NET Core — use authorization policies, Data Protection key persistence requirements, forwarded header policy and EF Core tests.
- React and web clients — verify requirements for server enforcement, token lifecycle, content rendering and build-time public variables.
- GitLab CI and GitHub Actions — distinguish branch checks from deployed artifact checks. Keep untrusted jobs separated from signing and release credentials.
- For frameworks and standards record the applicable version. Verify changing claims with current authoritative documentation using generic queries only. Label unverified mappings. Never upload private identifiers.
