# Scrub

Share the text, not the personal data.

Scrub takes text you are about to paste somewhere public - a log, an error
report, a chat export, a config file, a support ticket - finds the personal data
inside it, and gives you back a clean version with stable placeholders in place
of the sensitive values. Every hit is listed with the reason it matched, so you
can see why something was hidden instead of trusting a black box.

## What it finds

| Type | How it is decided |
| --- | --- |
| Card number | 13-19 digits, card IIN prefix, and a real **Luhn** checksum |
| Aadhaar number | 12 digits, first digit 2-9, and a real **Verhoeff** checksum |
| IBAN | country pair, check digits, and a real **mod-97** checksum |
| Emirates ID | 15 digits with the 784 prefix |
| Email | address shape with a real top-level domain |
| Phone | international dialling format, or 10 digits starting 6-9 |
| IPv4 / IPv6 | octet range checked, or hex groups separated by colons |
| API keys and tokens | Stripe, GitHub, AWS, Slack key shapes, and JSON web tokens |

Checksums are computed, not assumed. A 16-digit order number that fails Luhn is
not reported as a card, and an Aadhaar-shaped number that fails Verhoeff is not
reported either. That is the difference between a tool you can use and a tool
that hides half your log.

## How it works

1. Every detector runs over the text and returns candidate spans with a
   confidence and a reason.
2. Overlaps are resolved by priority, then length, then position, so a card
   number wins over the phone-shaped run of digits inside it and nothing is
   counted twice.
3. The surviving spans are replaced with per-type, per-value placeholders
   (`[EMAIL_1]`, `[CARD_1]`). The same value always maps to the same token, so
   the text still reads correctly and a reader can see that two lines mention
   the same address.
4. The clean text and a findings table are shown side by side, and the clean
   text can be copied in one click.

Everything runs in the browser. No upload, no server, no API key.

## Run it

Open `index.html` in any modern browser. No build step, no dependencies.

## Tests

```
node tests.js
```

38 tests. They cover each checksum against valid and deliberately broken inputs,
every detector's true positives, the false positives that matter (an order
number that is not a card, a date that is not a phone, an IBAN with a bad check
pair, an IPv4 octet above 255), overlap resolution, placeholder stability,
byte-for-byte preservation of the surrounding text, disabled types and empty
input.

## Limits, stated plainly

- Scrub is a helper, not a guarantee. It catches the shapes it knows. A name, an
  address written in prose, a passport number or an unusual ID format will pass
  straight through, and so will anything split across lines.
- Checksums cut false positives but also mean a deliberately fake test number
  that fails its checksum will not be flagged. That is the trade-off chosen
  here: fewer wrong hits, in exchange for not catching invalid-looking numbers.
- Regexes are tuned for the formats above, not for every country's phone and ID
  formats.
- It does not look inside images or PDFs, only at text you paste.
- Always read the clean version before you post it. The tool shows you its work
  precisely so you can check it.

## Disclosure

Built with AI development assistance. The code, tests and documentation were
written by an AI assistant working under the submitting student's direction; he
set the goal and the scope and owns the submission.
