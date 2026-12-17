# OpenAudit CRA for GitHub Actions

## Local inventory mode

Select the input `sbom-file` with the workspace-relative path of a reviewed CycloneDX 1.6 or 1.7 JSON or XML inventory or a compact SPDX 3.0.1 JSON-LD graph. This selects the inventory review in place of the advisory review. The input passes through a fixed environment variable. No inventory string is executed. No public feed is fetched. The built-in comment and upload steps are ineligible in this mode, even if their switches are set.

The `gate` is controlled by BSI-01 through BSI-05. Findings yield grade F, a clear inventory profile yields A, and unreadable data stops the scan. Review incomplete and unknown declarations separately. The `inventory` and `sarif` outputs point to local runner files, and `cisa-observed` reports independent field coverage out of 17. Protect the report and filename. Do not use the separate upload example below for confidential input.

Use a reviewed pinned checkout of this source or a local test copy. These checks assess selected declarations in the BSI TR-03183-2 v2.1.0 profile. A human still needs to verify artifact bytes, match inventory scope, review full schemas and determine legal duties. See the Free CLI guide for the five rules, supported structures and timing commands.

## Advisory mode

Flag a supported dependency when its advisory maps to CISA's Known Exploited Vulnerabilities catalog. The Free gate fails on any KEV match and on any changed or missing baseline digest. Advisory counts reflect package and advisory pairs per manifest. Each pin finding is counted separately. The summary lists up to three packages with severity, KEV status and available fix metadata. No report is submitted to a regulator.

**What happens on a clean runner.** A trusted `RUNNER_TEMP/openaudit-cra-evidence.json` takes priority. Without one, the hosted Action's `public-catalogs` input defaults to `auto`. On GitHub-hosted push, pull-request and manual runs, it may retrieve the [CISA KEV mirror](https://github.com/cisagov/kev-data) and [public OSV ecosystem archives](https://google.github.io/osv.dev/data/) for PyPI or npm. No source text, package name, version, key or repository identifier goes in a request. The provider can observe the ecosystem, time and runner IP. The ZIP reader reads JSON in memory and never extracts paths. It caps each download and rejects redirects. Large feeds can cost CI minutes. This branch is verified on synthetic responses only.

**Offline use.** Select `public-catalogs: "offline"` to forbid public feed requests. A self-hosted runner always requires prepared data. Supply the trusted feed independently from the PR. The snapshot format is documented in `EVIDENCE.md`. A malformed or stale feed cannot trigger a silent fallback. Unsupported ranges, aliases, unknown package coordinates or a missing feed cause an incomplete run.

Use exact numeric release pins for the automatic reader. Supported inputs include pinned `requirements.txt`, pinned `pyproject.toml` dependencies, `package-lock.json`, and versioned CycloneDX components in `bom.json`, `sbom.json` or a `.cdx.json` file. This analysis neither verifies a component binary's SHA-512 nor asserts complete BSI coverage. A KEV hit needs human review.

## Independent component baseline

Create the pin file with the reviewed Free CLI's `--export-pins` operation on the trusted base revision. Preserve it outside both workspaces. Provision the bytes in `RUNNER_TEMP/openaudit-cra-pins.json` from a trusted job, or supply the same `openaudit-component-pins-v1` object as `component_pins` in the trusted advisory snapshot. Supplying both is ambiguous and stops the scan. Keep this baseline separate from the current-file hashes used by the advisory feed.

A changed or missing declared digest blocks the gate even with zero KEV matches. The check compares the complete digest sets for each pinned manifest, package URL and algorithm. A rename or upgrade can remove a pinned coordinate and needs review. With no independent baseline, the summary calls out that digests were not checked. Require the evidence preparation step to succeed whenever this control is mandatory. Neither a checksum nor a clean scan certifies package contents.

## Trusted use after review

The Action name is **OpenAudit CRA Dependency Triage**. Use a fresh Linux runner with Python 3.11 or 3.12. Verify the owning repository and pin every Action by its full 40-character commit SHA. A moving branch or tag is insufficient for a release pin. Use the full commit of this reviewed code when configuring a trusted caller. Its repository variable is off unless an authorized owner explicitly sets it.

### Minimum job permissions

- `contents: read` for checkout, with persisted credentials disabled.
- `security-events: write` only if the trusted job uploads SARIF.
- `pull-requests: write` only for an explicitly enabled sticky comment.

Do not grant write permissions to fork jobs or jobs running contributor code. Do not install dependencies from a PR. The scanner runs from the trusted Action tree. Keep distributor credentials and license material out of every job. Neither reporter runs by default.

`grade` is A, B, C, D or F. `findings` and `blocking` are exact for the assessed scope. `gate` is pass or fail. `sarif` points to a file in runner scratch. A missing result means the scan was incomplete. A failed policy exits after the optional reporting steps. Read the full finding count even when the ranked SARIF display is capped at 5,000. The compressed report must fit 10 MB.

## Optional reporting

Reports default to local files and the step summary. For trusted same-repository PRs only, `upload-sarif: "true"` requests the [GitHub SARIF uploader](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github) with a distinct tool category. This needs eligible code scanning and `security-events: write`. The uploader uses [v4.39.7 at its verified commit](https://github.com/github/codeql-action/commit/536ab0cf61cdc964bbc218ac93b5274e7c297b2c), following [GitHub's migration guidance](https://github.blog/changelog/2025-10-28-upcoming-deprecation-of-codeql-action-v3/). The v4 step checks `always()`, cancellation, report availability, opt-in and same-repository eligibility. A policy failure cannot suppress a valid report. Choose either the built-in upload or a separate uploader to avoid duplicate reports.

`sticky-comment: "true"` enables one combined PR summary through [GitHub's issue comment API](https://docs.github.com/en/rest/issues/comments). Require `pull-requests: write` only for a trusted reporting job. Both products share one marker. **Serialize them in a single job in the same workflow and set a common workflow concurrency group per repository and PR.** The API has no atomic create-if-absent. Concurrent independent writers can race. Keep writes off for untrusted jobs, forked PRs, automated actors, and jobs that ran contributor code. Never use `pull_request_target` to check out a contribution. [GitHub's event guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target) explains the trust boundary.

An eligible reporter checks the live head, scans up to 50 pages of 100 comments, requires an exact bot identity and a canonical body, and checks the head again before writing. Duplicate owned comments, a full final page or malformed data stop the reporter. An identical result creates no new comment. A different head loses previous sections. A denied comment request leaves the local result intact. The uploader can still fail without code-scanning access. If a write times out, inspect the PR before initiating another run.

The summary can display relative paths or package names. Review exposure before enabling feedback. Keep keys out of PRs. A Boolean `paid-context: "true"` only hides the upgrade message. No paid capabilities are enabled by this switch. The Free scanner has no license client.

## Boundaries

The current directory defines one project. The scanner ignores common credential and dependency trees, rejects links and partially read files and bounds depth, input count and bytes. Unsupported inputs, missing evidence, or a failed check stop the step. A successful static review applies to the supported files only. The tool does not issue legal findings or guarantee safety.

## Step summary and quiet mode

On this revision, completed Free scans include one [plan and procurement note](https://github.com/jmbailey-bio/openaudit-cra/blob/main/PROCUREMENT.md) below the findings. It adds no request or tracking parameter. Set either `with: {quiet: 'true'}` or `env: {OPENAUDIT_QUIET: 'true'}` on this Action step to hide it and the offer in any enabled PR comment.

A nonempty `OPENAUDIT_LICENSE_KEY` or legacy `POLAR_LICENSE_KEY` also hides the offer. The scanner discards both values. Use the quiet switch instead of passing credentials. Findings, grades, SARIF and policy decisions are unchanged.

The policy step reserves exit code `1` for a failed gate. Missing or incomplete results block with `2`. A missing summary file cannot change the result. These controls apply to the revised source. The older pinned example below predates them.

## Optional PR plan link

Findings and severity come first. The folded trace shows counts and gate reasons, with no source snippets or customer identifiers. One footer can cover a single plan or the two-Team bundle. Paid context suppresses it. Only the trusted, opted-in reporter adds one [Polar Checkout Link](https://polar.sh/docs/features/checkout/links). A single product gets its plan selector. A combined review gets the Cloud Bundle. Paid status on either review hides the footer for that commit. Generic summaries and local scans have no checkout link. The footer adds only `utm_source=gh_action&utm_medium=pr_comment`. Customer emails, sessions, discounts and caller-provided URLs are ineligible on a PR. Never use an unverified link.

Follow [GitHub's secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use) and verify the local SHA against the approved upstream before enabling a hosted job.

## Reviewed source example

The caller shown here uses the composite's built-in guarded upload. The template instead disables the built-in upload and calls the uploader once after the composite. Use only one upload path. Use a trusted, same-repository job with the permissions above and no checkout credential persistence. If both Actions report on a PR, put them in the same serialized job.

~~~yaml
- id: review
  uses: jmbailey-bio/openaudit-cra-action@759b3bbcd94f4b6d6299934e13c5105d6d8eae43
  with:
    sticky-comment: 'true'
    upload-sarif: 'true'
~~~

The pin above identifies the reviewed runtime. That example pins the earlier runtime and excludes the quiet controls above. The [inactive template](examples/trusted-pr.yml.example) pins checkout to [its reviewed v6 reference](https://github.com/actions/checkout/blob/d23441a48e516b6c34aea4fa41551a30e30af803/action.yml). Both the composite and the template pin the [SARIF uploader](https://github.com/github/codeql-action/blob/536ab0cf61cdc964bbc218ac93b5274e7c297b2c/upload-sarif/action.yml) to the same commit.
