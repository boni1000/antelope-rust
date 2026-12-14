# Maintaining the network matrix

Pages publishes `compatibility.html` and `compatibility.json` from the same data. A successful Release workflow or a GitHub release publication triggers a fresh build from the default branch. Changes to site data also trigger a build.

## What updates automatically

- The highest published version, including prereleases, supplies the homepage version and bundled `specs/*.toml`. A changelog entry alone cannot advance the public site.
- A new profile appears with five unverified checks. A matching entry in `networks.json` disappears from the directory when the profile ships. The directory holds unbundled networks and historical listings.
- The current view uses the latest reviewed evidence in [validation.json](validation.json). If parsed TOML values change, previous checks revert to unverified until reviewed. Comments and whitespace do not affect the fingerprint.
- History compares successive tags. Each tag freezes its own version of the reports. Releases before the first registry record only profile changes. The plot shows the most recent 15 profile counts.

The build never starts a node or promotes a result based on a release note.

## Recording a result

Include the evidence update in the PR that documents the run. Use the profile filename stem as the key in `validation.json`. Give the network name, type, review date, a concise description of the run and its limitations, and labeled HTTPS links to the reports. Mention the tested version or block range when available. Keep mainnet and testnet evidence separate.

Run `python3 tools/build-docs.py --check` and find the profile's `fingerprint` in `_site/compatibility.json`. Only attach that fingerprint to evidence reviewed against those settings. Record each of `snapshot`, `sync`, `parity`, `light` and `production` independently.

| Value | When to use it |
| --- | --- |
| `verified` | The cited run demonstrates this operation on the named network. |
| `partial` | The evidence covers a sample, a limited test or only part of the operation. |
| `blocked` | A documented restriction prevents the operation. |
| `unknown` | There is no matching evidence. |

## Reproducing the public build

From the repository root with Python 3.11+, Git and an authenticated GitHub CLI, run

```bash
git fetch origin --tags
tags="$(mktemp)"
gh api --paginate 'repos/eosrio/antelope-rust/releases?per_page=100' \
  --jq '.[] | select(.draft == false) | .tag_name' > "$tags"
python3 tools/build-docs.py --check --published-tags "$tags"
rm "$tags"
python3 -m unittest discover -s tools/tests -p 'test_network_matrix.py'
```

Omit `--published-tags` for a local preview without Git history or network access.
