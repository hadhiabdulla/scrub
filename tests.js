/* Scrub test suite. Run: node tests.js */
"use strict";

const assert = require("assert");
const D = require("./core/detectors.js");
const S = require("./core/scrub.js");

let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log("PASS  " + name); }
  catch (err) { failed++; console.log("FAIL  " + name + "  ->  " + err.message); }
}

function typesIn(text) {
  return S.scan(text).rows.map(r => r.type);
}
function countOf(text, type) {
  return S.scan(text).rows.filter(r => r.type === type).length;
}

// ------------------------------------------------------------- checksums
test("luhn accepts a valid Visa test number", () => {
  assert.strictEqual(D.luhn("4111111111111111"), true);
});
test("luhn accepts a valid Mastercard test number", () => {
  assert.strictEqual(D.luhn("5555555555554444"), true);
});
test("luhn rejects a single changed digit", () => {
  assert.strictEqual(D.luhn("4111111111111112"), false);
});
test("verhoeff accepts a valid number", () => {
  assert.strictEqual(D.verhoeff("234567890124"), true);
});
test("verhoeff rejects a changed last digit", () => {
  assert.strictEqual(D.verhoeff("234567890123"), false);
});
test("mod97 accepts a published valid IBAN", () => {
  assert.strictEqual(D.mod97("GB82 WEST 1234 5698 7654 32"), true);
});
test("mod97 rejects a wrong check pair", () => {
  assert.strictEqual(D.mod97("GB82 WEST 1234 5698 7654 33"), false);
});
test("digitsOf strips separators", () => {
  assert.strictEqual(D.digitsOf("4111 1111-1111 1111"), "4111111111111111");
});
test("maskPreview keeps the ends and hides the middle", () => {
  const p = D.maskPreview("4111111111111111");
  assert.ok(p.startsWith("41"));
  assert.ok(p.endsWith("11"));
  assert.ok(p.indexOf("*") !== -1);
});

// ------------------------------------------------------------- detectors
test("email is found", () => {
  assert.deepStrictEqual(typesIn("write to rahul.k@example.com today"), ["email"]);
});
test("email without a real TLD is ignored", () => {
  assert.deepStrictEqual(typesIn("write to rahul@localhost today"), []);
});
test("two different emails get separate tokens", () => {
  const r = S.scan("a.one@example.com and b.two@example.org");
  assert.deepStrictEqual(r.rows.map(x => x.token), ["[EMAIL_1]", "[EMAIL_2]"]);
});
test("the same email twice reuses one token", () => {
  const r = S.scan("a.one@example.com then a.one@example.com");
  assert.deepStrictEqual(r.rows.map(x => x.token), ["[EMAIL_1]", "[EMAIL_1]"]);
});
test("card with separators is found", () => {
  assert.deepStrictEqual(typesIn("card 4111 1111 1111 1111 expires soon"), ["card"]);
});
test("16 digits that fail Luhn are not a card", () => {
  assert.deepStrictEqual(typesIn("order 1234567890123456 shipped"), []);
});
test("card number wins over the phone shape inside it", () => {
  const r = S.scan("pay with 4111111111111111 please");
  assert.deepStrictEqual(r.rows.map(x => x.type), ["card"]);
});
test("IBAN is found and validated", () => {
  assert.deepStrictEqual(typesIn("send to GB82 WEST 1234 5698 7654 32 now"), ["iban"]);
});
test("IBAN with a bad checksum is ignored", () => {
  assert.deepStrictEqual(typesIn("send to GB82 WEST 1234 5698 7654 33 now"), []);
});
test("Aadhaar-shaped number with a valid checksum is found", () => {
  assert.deepStrictEqual(typesIn("aadhaar 2345 6789 0124 on file"), ["aadhaar"]);
});
test("Aadhaar-shaped number with a bad checksum is ignored", () => {
  assert.deepStrictEqual(typesIn("aadhaar 2345 6789 0123 on file"), []);
});
test("Emirates ID is found", () => {
  assert.deepStrictEqual(typesIn("eid 784-1985-1234567-1 on file"), ["emirates_id"]);
});
test("IPv4 is found", () => {
  assert.deepStrictEqual(typesIn("host 10.0.4.19 answered"), ["ipv4"]);
});
test("IPv4 with an octet above 255 is ignored", () => {
  assert.deepStrictEqual(typesIn("host 999.0.4.19 answered"), []);
});
test("phone in international form is found", () => {
  assert.deepStrictEqual(typesIn("call +91 98765 43210 tomorrow"), ["phone"]);
});
test("a date is not a phone number", () => {
  assert.deepStrictEqual(typesIn("due 2026-12-14 sharp"), []);
});
test("a 10-digit number starting below 6 is not a phone", () => {
  assert.deepStrictEqual(typesIn("id 5123456789 here"), []);
});
test("AWS access key is found", () => {
  assert.deepStrictEqual(typesIn("key AKIAIOSFODNN7EXAMPLE here"), ["secret"]);
});
test("GitHub token is found", () => {
  assert.deepStrictEqual(typesIn("token ghp_1234567890abcdefghijklmnopqrstuvwx here"), ["secret"]);
});
test("JSON web token is found", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
  assert.deepStrictEqual(typesIn("auth " + jwt + " here"), ["secret"]);
});

// ------------------------------------------------------------- redaction
test("redaction replaces only the hits", () => {
  const r = S.scan("Mail rahul@example.com about the invoice 4417.");
  assert.strictEqual(r.redacted, "Mail [EMAIL_1] about the invoice 4417.");
});
test("redaction keeps the surrounding text byte for byte", () => {
  const text = "line one\n\tindented line with 10.0.4.19 inside\nline three";
  const r = S.scan(text);
  assert.strictEqual(r.redacted, "line one\n\tindented line with [IPV4_1] inside\nline three");
});
test("scan counts by type", () => {
  const r = S.scan("a@example.com b@example.com and 10.0.0.1");
  assert.strictEqual(r.counts.email, 2);
  assert.strictEqual(r.counts.ipv4, 1);
  assert.strictEqual(r.total, 3);
});
test("every row carries a reason", () => {
  const r = S.scan("call +91 98765 43210");
  assert.ok(r.rows[0].reason.length > 5);
});
test("disabled types are skipped", () => {
  const r = S.scan("a@example.com and 10.0.0.1", { disabled: ["ipv4"] });
  assert.deepStrictEqual(r.rows.map(x => x.type), ["email"]);
});
test("empty input returns an empty result", () => {
  const r = S.scan("");
  assert.strictEqual(r.total, 0);
  assert.strictEqual(r.redacted, "");
});
test("clean text is returned unchanged", () => {
  const text = "Nothing personal here, just a sentence about deadlines.";
  assert.strictEqual(S.scan(text).redacted, text);
});
test("find returns hits in text order", () => {
  const hits = S.find("a@example.com then 10.0.0.1");
  assert.ok(hits[0].start < hits[1].start);
});
test("overlapping hits never double-count", () => {
  const r = S.scan("card 4111 1111 1111 1111 and ip 10.0.0.1");
  const positions = r.rows.map(x => [x.start, x.end]);
  for (let i = 1; i < positions.length; i++) {
    assert.ok(positions[i][0] >= positions[i - 1][1]);
  }
});

console.log("\n" + passed + " passed, " + failed + " failed");
process.exit(failed === 0 ? 0 : 1);
