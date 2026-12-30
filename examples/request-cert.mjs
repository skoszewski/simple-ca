#!/usr/bin/env node
/**
 * Request a server certificate from the signing API of simple-ca serve.
 *
 * Usage: request-cert.mjs [--ca-url CA_URL] [--token TOKEN] CN [DNS_NAME ...]
 *
 * --ca-url  URL of the CA, such as https://pki.example.com/servers (default: $SIMPLE_CA_URL)
 * --token   API token of the CA (default: $SIMPLE_CA_TOKEN)
 *
 * Writes CN_key.pem, CN_cert.pem and CN_chain.pem to the working directory; the key must not exist.
 */

import { execFileSync } from "node:child_process";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

const { values, positionals: names } = parseArgs({
  options: { "ca-url": { type: "string" }, token: { type: "string" } },
  allowPositionals: true,
});
const caURL = values["ca-url"] ?? process.env.SIMPLE_CA_URL;
const token = values.token ?? process.env.SIMPLE_CA_TOKEN;
if (!caURL) {
  console.error("give --ca-url or set SIMPLE_CA_URL");
  process.exit(1);
}
if (!token) {
  console.error("give --token or set SIMPLE_CA_TOKEN");
  process.exit(1);
}
if (names.length === 0) {
  console.error("Usage: request-cert.mjs [--ca-url CA_URL] [--token TOKEN] CN [DNS_NAME ...]");
  process.exit(1);
}
const cn = names[0];
const keyPath = `${cn}_key.pem`;
if (existsSync(keyPath)) {
  console.error(`${keyPath} already exists`);
  process.exit(1);
}

// The first name is the CN, and all of them are DNS names.
const sans = names.map((name) => "DNS:" + name).join(",");
const csr = execFileSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
  "-keyout", keyPath, "-subj", "/CN=" + cn, "-addext", "subjectAltName=" + sans], { encoding: "utf8" });

const response = await fetch(`${caURL}/api/sign`, {
  method: "POST",
  headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
  body: JSON.stringify({ csr, type: "server", days: 365, name: cn }),
});
if (!response.ok) {
  rmSync(keyPath);
  console.error(response.status, await response.text());
  process.exit(1);
}
const answer = await response.json();
writeFileSync(`${cn}_cert.pem`, answer.certificate);
writeFileSync(`${cn}_chain.pem`, answer.chain);
