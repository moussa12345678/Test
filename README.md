# Hosted PoC — actions/checkout credential persistence (report 2233373, finding a4524255)

This throwaway repository reproduces, on a GitHub-hosted runner, the exposure
reported against `iTwin/auth-clients`:

1. `actions/checkout@v4` is given a PAT through `token:` with the default
   `persist-credentials`, exactly as `publish-packages.yaml:15-18` does.
2. `pnpm install` (pinned `pnpm@9.15.9`, the version the target repo pins via
   `packageManager`) installs a probe dependency.
3. The probe's `postinstall` — a real dependency lifecycle script, same
   mechanism as any compromised transitive dependency — reads the workspace
   `.git/config` and reports, without ever printing the credential:
   - whether the checkout-persisted `http.https://github.com/.extraheader`
     credential is present,
   - whether its SHA-256 fingerprint matches the checkout token's expected
     fingerprint (computed in-step from the secret; a hash reveals nothing).

Job A runs the positive case; Job B repeats everything with
`persist-credentials: false` as the negative control.

## Run it

Actions → "hosted-poc-checkout-credentials" → Run workflow (workflow_dispatch only).

## Expected evidence

Job A: `credential_header_found = true`, `credential_fingerprint_match = true`.
Job B: `credential_header_found = false`, `credential_fingerprint_match = false`.

## Safety

- `permissions: {}` on the workflow; the built-in `GITHUB_TOKEN` gets nothing.
- The probe prints booleans and a masked prefix only; no network, no writes.
- The secret `TEST_THROWAWAY_TOKEN` is a fine-grained PAT scoped to this
  throwaway repository only; revoke it after the demonstration.
