# Prior-art field scan — public virtax repositories

Artifact backing the "155 public virtax repositories" figure in the HOME-134 §4 claim sentence
(`docs/claims.md`, `README.md`, `docs/submission.md`, `docs/demo-script.md`).

## Scan

- **File:** [`virtax-repos-scan-2026-12-30.json`](virtax-repos-scan-2026-12-30.json)
  (sha256 `a5039b6a2f8fe9d1e3bf18e73e894d70878aeae45a1e14c36ec3e45ca389dce0`).
- **Query:** `virtax created:>2026-12-19` — GitHub repository search over the default fields
  (name, description, topics), created after 2026-12-19.
- **Endpoint:** `GET https://api.github.com/search/repositories?q=virtax+created:>2026-12-19&per_page=100&page=1..2`.
- **UTC timestamp:** started `2026-12-30T09:01:07Z`, finished `2026-12-30T09:01:12Z`.
- **`total_count`:** **155** (`incomplete_results: false`); **155** repository objects fetched
  (page 1: 100, page 2: 55).
- **Fields recorded per repository:** `name` (short name), `full_name` (owner/repo), `created_at`,
  `description`, `html_url`.

## Reproduce

```bash
gh api -X GET search/repositories \
  -f q='virtax created:>2026-12-19' -f per_page=100 -f page=1
gh api -X GET search/repositories \
  -f q='virtax created:>2026-12-19' -f per_page=100 -f page=2
```

(`gh api` needs `-X GET`; a POST returns 404 on the search endpoint.)

## Notes

- The count is a dated snapshot of GitHub's search index: it drifts as repositories are created,
  renamed or deleted. Re-run the query to refresh; do not silently carry an old count forward.
- The 155 include this project's own repository (`Satianurag/virtax-twin`, created
  `2026-12-30T04:45:46Z`). The claim sentence says "no shipping product and no other public entry
  that performs all eight stages", so the sweep scope is the full public virtax field.
- The scan counts repositories matching the query; it does not by itself prove that none of them
  implements the eight-stage loop. The per-repo review of the field is recorded in
  `docs/competitors/` (lane A/B and C/D registries) and the claim is scoped and dated
  ("as of 2026-12-30 … we found").
- GitHub search returns at most 1,000 results; 155 is well below that cap, so the list is complete
  for this query at the recorded time.
