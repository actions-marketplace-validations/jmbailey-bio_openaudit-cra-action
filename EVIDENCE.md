# OpenAudit CRA Free · runner snapshot

## Evidence contract

Use one JSON object from a trusted, independent data preparation step. Keep it outside the proposed PR. The verifier checks that the files correspond to the snapshot. An administrator must establish its origin. A digest supplied by the same untrusted writer cannot establish authenticity.

| Field | Meaning |
|---|---|
| `format` | Exact label `openaudit-cra-snapshot-v1` |
| `observed` | Integer Unix seconds when the catalog set was assembled, less than 86,400 seconds old and never in the future |
| `kev` | Nonempty CISA KEV object, containing `count` and `vulnerabilities` with distinct `cveID` values |
| `manifests` | An object keyed by the exact relative POSIX paths of the supported files in this project |
| `manifests[path].sha256` | Lowercase SHA-256 of the original file bytes |
| `manifests[path].by_purl` | Complete map of parsed package URLs including versions to arrays of matched OSV records. Use an empty array for a checked negative. |

Supply expanded [OSV records](https://ossf.github.io/osv-schema/) with ID, modified timestamp and CVE aliases, where applicable. A bare list of IDs cannot answer the KEV question. Keep affected package names, ecosystem and applicable ranges with fix information. The scanner rejects a coordinate or input mismatch. A supported record with no numeric severity may receive an informational rank. The score is a review aid only.

For a sample without customer data, inspect `scenario` in the separate `openaudit-cra-benchmarks` source. The clock and KEV data there are deliberately fictional. Replacing the observation timestamp on an old snapshot invalidates the provenance of the review.

## Independent component baseline

Create the pin file with the reviewed Free CLI's `--export-pins` operation on the trusted base revision. Preserve it outside both workspaces. Provision the bytes in `RUNNER_TEMP/openaudit-cra-pins.json` from a trusted job, or supply the same `openaudit-component-pins-v1` object as `component_pins` in the trusted advisory snapshot. Supplying both is ambiguous and stops the scan. Keep this baseline separate from the current-file hashes used by the advisory feed.

A changed or missing declared digest blocks the gate even with zero KEV matches. The check compares the complete digest sets for each pinned manifest, package URL and algorithm. A rename or upgrade can remove a pinned coordinate and needs review. With no independent baseline, the summary calls out that digests were not checked. Require the evidence preparation step to succeed whenever this control is mandatory. Neither a checksum nor a clean scan certifies package contents.
