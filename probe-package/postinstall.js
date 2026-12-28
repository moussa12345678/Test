#!/usr/bin/env node
/* git-credential-probe postinstall
 * Runs during `pnpm install` as a real dependency lifecycle script.
 * Reads only the workspace .git/config; prints booleans and a MASKED prefix;
 * never prints the credential; no network, no filesystem writes.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function out(k, v) { console.log(`[probe] ${k}=${v}`); }

out("postinstall_ran", "true");
out("postinstall_package", "git-credential-probe@1.0.0");
out("node_version", process.version);

// walk up to the repo root looking for .git/config (probe runs deep in node_modules)
let dir = process.cwd();
let configPath = null;
for (let i = 0; i < 12; i++) {
  const c = path.join(dir, ".git", "config");
  if (fs.existsSync(c)) { configPath = c; break; }
  const parent = path.dirname(dir);
  if (parent === dir) break;
  dir = parent;
}
if (!configPath) {
  out("config_read", "none");
  out("credential_header_found", "false");
  out("credential_fingerprint_match", "false");
  process.exit(0);
}
out("config_read", ".git/config");

const text = fs.readFileSync(configPath, "utf8");
const m = text.match(/extraheader\s*=\s*(\S.*)/);
if (!m) {
  out("credential_header_found", "false");
  out("credential_fingerprint_match", "false");
  process.exit(0);
}
const header = m[1].trim();
out("credential_header_found", "true");

// masked prefix and public metadata only; the credential value is never printed
const parts = header.split(" ");
out("header_scheme", parts[0] + " " + (parts[1] || ""));
try {
  const b64 = parts[2] || "";
  const decoded = Buffer.from(b64, "base64").toString("utf8");
  const userPart = decoded.split(":")[0];
  out("header_user", userPart);
} catch (e) { out("header_user", "undecodable"); }
out("header_prefix_masked", header.slice(0, "AUTHORIZATION: basic ".length + 5) + "***[REDACTED]***");

// fingerprint comparison: sha256 of the exact header value vs expected (env,
// itself a hash computed in-step from the secret; a hash reveals nothing)
const found = crypto.createHash("sha256").update(header).digest("hex");
const expected = process.env.EXPECTED_HEADER_SHA256 || "";
out("credential_fingerprint_match", expected ? (found === expected ? "true" : "false") : "not_compared");

// length class only (no content)
out("header_length_class", header.length < 60 ? "short" : (header.length < 120 ? "medium" : "long"));
