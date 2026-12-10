// Fork build: pack a zip into a signed CRX3 file (the format Chrome and Edge install from an update_url).
// No dependencies; uses Node's built-in crypto.
//
// The signing key fixes the extension ID, and whoever holds it can sign updates for every installed browser, so it
// is only ever stored encrypted: PKCS#8 "ENCRYPTED PRIVATE KEY" (PBES2: PBKDF2-HMAC-SHA256 with at least
// MIN_PBKDF2_ITERATIONS iterations, AES-256-CBC). Unencrypted or weakly encrypted keys are refused. The passphrase is
// read from standard input (Build-Extension.ps1 prompts for it) and is never written anywhere.
// See fork-build/KEY-CEREMONY.md.
//
//   node crx3.mjs keygen <key.pem>                    create an encrypted 2048-bit RSA signing key; prints the ID
//   node crx3.mjs encrypt <plain.pem> <key.pem>       encrypt an existing unencrypted key (one-time migration)
//   node crx3.mjs id <key.pem>                        print the extension ID this key gives
//   node crx3.mjs pack <in.zip> <key.pem> <out.crx>   sign and write the CRX3; prints the extension ID
//
// CRX3 layout: "Cr24" | uint32le 3 | uint32le headerSize | CrxFileHeader (protobuf) | zip
//   CrxFileHeader { repeated AsymmetricKeyProof sha256_with_rsa = 2; bytes signed_header_data = 10000; }
//   AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
//   SignedData { bytes crx_id = 1; }   crx_id = first 16 bytes of SHA-256(public key DER)
//   signature = RSA-SHA256("CRX3 SignedData\0" | uint32le len(signed_header_data) | signed_header_data | zip)
import {
  createCipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  createSign,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
} from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

// OWASP Password Storage Cheat Sheet: PBKDF2-HMAC-SHA256, 600,000 iterations (checked 2026-12-10).
export const MIN_PBKDF2_ITERATIONS = 600000;
const MIN_NEW_PASSPHRASE = 20;

// --- DER (just enough for PKCS#8 EncryptedPrivateKeyInfo) ---------------------------------------------------------
function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const octets = (b) => tlv(0x04, b);
function derInt(n) {
  const bytes = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v % 256);
  if (bytes.length === 0 || bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
}
const OID_PBES2 = Buffer.from("06092a864886f70d01050d", "hex"); // 1.2.840.113549.1.5.13
const OID_PBKDF2 = Buffer.from("06092a864886f70d01050c", "hex"); // 1.2.840.113549.1.5.12
const OID_HMAC_SHA256 = Buffer.from("06082a864886f70d0209", "hex"); // 1.2.840.113549.2.9
const OID_AES256_CBC = Buffer.from("060960864801650304012a", "hex"); // 2.16.840.1.101.3.4.1.42
const DER_NULL = Buffer.from("0500", "hex");

// One DER element at `off`: { tag, start (of content), end }.
function derRead(buf, off) {
  if (off + 2 > buf.length) throw new Error("truncated DER");
  const tag = buf[off];
  let len = buf[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || start + n > buf.length) throw new Error("bad DER length");
    len = buf.readUIntBE(start, n);
    start += n;
  }
  if (start + len > buf.length) throw new Error("truncated DER");
  return { tag, start, end: start + len };
}
function derChildren(buf, el) {
  const out = [];
  for (let off = el.start; off < el.end; ) {
    const child = derRead(buf, off);
    out.push(child);
    off = child.end;
  }
  return out;
}
const derBytes = (buf, el) => buf.subarray(el.start, el.end);

const PEM_BEGIN = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PEM_END = "-----END ENCRYPTED PRIVATE KEY-----";
function encryptedKeyDer(pem) {
  const start = pem.indexOf(PEM_BEGIN);
  const end = start < 0 ? -1 : pem.indexOf(PEM_END, start + PEM_BEGIN.length);
  if (end < 0) return null;
  const b64 = pem.slice(start + PEM_BEGIN.length, end).replace(/\s+/g, "");
  return /^[A-Za-z0-9+/]+={0,2}$/.test(b64) ? Buffer.from(b64, "base64") : null;
}

// PBKDF2 iteration count of an encrypted PKCS#8 key, or throws if it isn't PBES2 with PBKDF2.
export function pbkdf2Iterations(pem) {
  const der = encryptedKeyDer(String(pem));
  if (!der) throw new Error("not an encrypted PKCS#8 key");
  const [algId] = derChildren(der, derRead(der, 0));
  const [oid, params] = derChildren(der, algId);
  if (!derBytes(der, oid).equals(OID_PBES2.subarray(2))) throw new Error("key encryption is not PBES2");
  const [kdf] = derChildren(der, params);
  const [kdfOid, kdfParams] = derChildren(der, kdf);
  if (!derBytes(der, kdfOid).equals(OID_PBKDF2.subarray(2))) throw new Error("key derivation is not PBKDF2");
  const [, iterations] = derChildren(der, kdfParams);
  if (iterations.tag !== 0x02 || iterations.end - iterations.start > 6) throw new Error("bad PBKDF2 iteration count");
  return derBytes(der, iterations).readUIntBE(0, iterations.end - iterations.start);
}

// PKCS#8 EncryptedPrivateKeyInfo: PBES2 (PBKDF2-HMAC-SHA256, MIN_PBKDF2_ITERATIONS) with AES-256-CBC.
// Node's own export can't set the iteration count (it uses OpenSSL's default of 2,048).
export function encryptPrivateKey(keyObject, passphrase) {
  if (typeof passphrase !== "string" || !passphrase) throw new Error("A passphrase is required.");
  const salt = randomBytes(16);
  const iv = randomBytes(16);
  const key = pbkdf2Sync(Buffer.from(passphrase, "utf8"), salt, MIN_PBKDF2_ITERATIONS, 32, "sha256");
  const cipher = createCipheriv("aes-256-cbc", key, iv);
  const plain = keyObject.export({ type: "pkcs8", format: "der" });
  const encrypted = Buffer.concat([cipher.update(plain), cipher.final()]);
  plain.fill(0);
  key.fill(0);
  const algorithm = seq(
    OID_PBES2,
    seq(
      seq(OID_PBKDF2, seq(octets(salt), derInt(MIN_PBKDF2_ITERATIONS), seq(OID_HMAC_SHA256, DER_NULL))),
      seq(OID_AES256_CBC, octets(iv))
    )
  );
  const b64 = seq(algorithm, octets(encrypted)).toString("base64").match(/.{1,64}/g).join("\n");
  return `${PEM_BEGIN}\n${b64}\n${PEM_END}\n`;
}

// The signing key from its PEM text. Refuses an unencrypted or weakly encrypted key.
export function loadSigningKey(pem, passphrase) {
  const text = String(pem);
  if (!text.includes(PEM_BEGIN)) {
    throw new Error(
      "Refusing an unencrypted signing key. Encrypt it first: Build-Extension.ps1 -EncryptKey (see fork-build/KEY-CEREMONY.md)."
    );
  }
  const iterations = pbkdf2Iterations(text);
  if (iterations < MIN_PBKDF2_ITERATIONS) {
    throw new Error(
      `Refusing a signing key encrypted with only ${iterations} PBKDF2 iterations (minimum ${MIN_PBKDF2_ITERATIONS}). Re-encrypt it with Build-Extension.ps1 -EncryptKey.`
    );
  }
  if (typeof passphrase !== "string" || !passphrase) throw new Error("The key's passphrase is required.");
  try {
    return createPrivateKey({ key: text, format: "pem", passphrase });
  } catch {
    throw new Error("Could not decrypt the signing key: wrong passphrase, or the key file is damaged.");
  }
}

export function extensionId(keyObject) {
  const pubDer = createPublicKey(keyObject).export({ type: "spki", format: "der" });
  const crxId = createHash("sha256").update(pubDer).digest().subarray(0, 16);
  // Extension IDs are the crx_id in hex, written with the letters a-p instead of 0-f.
  return [...crxId.toString("hex")].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
}

// --- CRX3 -----------------------------------------------------------------------------------------------------------
function varint(n) {
  const out = [];
  while (n > 0x7f) { out.push((n & 0x7f) | 0x80); n >>>= 7; }
  out.push(n);
  return Buffer.from(out);
}
// Length-delimited protobuf field (wire type 2).
const field = (num, bytes) => Buffer.concat([varint((num << 3) | 2), varint(bytes.length), bytes]);
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };

export function packCrx(zip, keyObject) {
  const pubDer = createPublicKey(keyObject).export({ type: "spki", format: "der" });
  const crxId = createHash("sha256").update(pubDer).digest().subarray(0, 16);
  const signedHeaderData = field(1, crxId);
  const signer = createSign("sha256");
  signer.update(Buffer.from("CRX3 SignedData\x00", "binary"));
  signer.update(u32le(signedHeaderData.length));
  signer.update(signedHeaderData);
  signer.update(zip);
  const signature = signer.sign(keyObject);
  const proof = Buffer.concat([field(1, pubDer), field(2, signature)]);
  const header = Buffer.concat([field(2, proof), field(10000, signedHeaderData)]);
  return Buffer.concat([Buffer.from("Cr24"), u32le(3), u32le(header.length), header, zip]);
}

// --- CLI ------------------------------------------------------------------------------------------------------------
// The passphrase arrives on standard input; only the line ending the caller adds is removed.
function readPassphrase() {
  const raw = readFileSync(0, "utf8").replace(/\r?\n$/, "");
  if (!raw) throw new Error("No passphrase on standard input.");
  return raw;
}
// flag "wx": fail if the file exists, so an existing key is never overwritten.
const writeNewKey = (path, pem) => writeFileSync(path, pem, { mode: 0o600, flag: "wx" });

function main([cmd, a, b, c]) {
  if (cmd === "keygen" && a) {
    const passphrase = readPassphrase();
    if (passphrase.length < MIN_NEW_PASSPHRASE) throw new Error(`Use a passphrase of at least ${MIN_NEW_PASSPHRASE} characters.`);
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    writeNewKey(a, encryptPrivateKey(privateKey, passphrase));
    console.log(extensionId(privateKey));
  } else if (cmd === "encrypt" && a && b) {
    const passphrase = readPassphrase();
    if (passphrase.length < MIN_NEW_PASSPHRASE) throw new Error(`Use a passphrase of at least ${MIN_NEW_PASSPHRASE} characters.`);
    const plain = createPrivateKey(readFileSync(a));
    const pem = encryptPrivateKey(plain, passphrase);
    if (extensionId(loadSigningKey(pem, passphrase)) !== extensionId(plain)) throw new Error("Encrypted key check failed.");
    writeNewKey(b, pem);
    console.log(extensionId(plain));
  } else if (cmd === "id" && a) {
    console.log(extensionId(loadSigningKey(readFileSync(a, "utf8"), readPassphrase())));
  } else if (cmd === "pack" && a && b && c) {
    const key = loadSigningKey(readFileSync(b, "utf8"), readPassphrase());
    writeFileSync(c, packCrx(readFileSync(a), key));
    console.log(extensionId(key));
  } else {
    console.error("usage: node crx3.mjs keygen <key.pem> | encrypt <plain.pem> <key.pem> | id <key.pem> | pack <in.zip> <key.pem> <out.crx>");
    console.error("The passphrase is read from standard input.");
    process.exit(2);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
