import { test } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, createVerify, generateKeyPairSync } from "node:crypto";
import {
  MIN_PBKDF2_ITERATIONS,
  encryptPrivateKey,
  extensionId,
  loadSigningKey,
  packCrx,
  pbkdf2Iterations,
} from "../fork-build/crx3.mjs";

// Synthetic throwaway keys only; nothing here touches a real signing key.
const PASS = "correct horse battery staple, test only";
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const encrypted = encryptPrivateKey(privateKey, PASS);

test("an encrypted key round-trips and keeps the same extension ID", () => {
  assert.match(encrypted, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
  assert.equal(pbkdf2Iterations(encrypted), MIN_PBKDF2_ITERATIONS);
  const loaded = loadSigningKey(encrypted, PASS);
  assert.equal(extensionId(loaded), extensionId(privateKey));
  assert.match(extensionId(loaded), /^[a-p]{32}$/);
});

test("the passphrase is required and must be right", () => {
  assert.throws(() => loadSigningKey(encrypted, "wrong passphrase"), /wrong passphrase/);
  assert.throws(() => loadSigningKey(encrypted, ""), /passphrase/i);
});

test("an unencrypted key is refused, in either PEM format", () => {
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "pem" });
  const pkcs1 = privateKey.export({ type: "pkcs1", format: "pem" });
  assert.throws(() => loadSigningKey(pkcs8, PASS), /unencrypted/i);
  assert.throws(() => loadSigningKey(pkcs1, PASS), /unencrypted/i);
});

test("a key encrypted with too few PBKDF2 iterations is refused", () => {
  // Node's own export uses OpenSSL's default of 2,048 iterations.
  const weak = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: PASS });
  assert.equal(pbkdf2Iterations(weak), 2048);
  assert.throws(() => loadSigningKey(weak, PASS), /iterations/i);
});

test("each encryption uses a fresh salt and IV", () => {
  assert.notEqual(encryptPrivateKey(privateKey, PASS), encrypted);
});

test("a packed CRX3 carries a signature that verifies with the key's public half", () => {
  const zip = Buffer.from("PK\u0003\u0004 not a real zip, signature test only");
  const crx = packCrx(zip, loadSigningKey(encrypted, PASS));
  assert.equal(crx.subarray(0, 4).toString("latin1"), "Cr24");
  assert.equal(crx.readUInt32LE(4), 3);
  const headerSize = crx.readUInt32LE(8);
  assert.deepEqual(crx.subarray(12 + headerSize), zip, "the zip follows the header unchanged");
  const header = crx.subarray(12, 12 + headerSize);
  // Header: field 2 (proof: public key, signature), then field 10000 (signed header data).
  const pubDer = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  assert.ok(header.includes(pubDer), "the proof carries the public key");
  const signedData = header.subarray(header.length - 18);
  assert.equal(signedData[0], 0x0a, "signed data is field 1 (crx_id)");
  const sigStart = header.indexOf(pubDer) + pubDer.length + 3; // field 2 tag + 2-byte length of a 256-byte signature
  const signature = header.subarray(sigStart, sigStart + 256);
  const len = Buffer.alloc(4);
  len.writeUInt32LE(signedData.length);
  const v = createVerify("sha256");
  v.update(Buffer.from("CRX3 SignedData\x00", "binary"));
  v.update(len);
  v.update(signedData);
  v.update(zip);
  assert.ok(v.verify(createPublicKey(privateKey), signature));
});
