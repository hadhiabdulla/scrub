/* Scrub - personal-data detectors.
 * Each detector returns matches with a reason and a confidence, and where a
 * checksum exists it is actually computed, not assumed. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ScrubDetectors = factory();
}(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  /* ---------------------------------------------------------- checksums */

  /* Luhn (mod 10) - used by payment cards. */
  function luhn(digits) {
    var sum = 0, alt = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var d = digits.charCodeAt(i) - 48;
      if (d < 0 || d > 9) return false;
      if (alt) { d *= 2; if (d > 9) d -= 9; }
      sum += d;
      alt = !alt;
    }
    return digits.length > 0 && sum % 10 === 0;
  }

  /* Verhoeff - the checksum Aadhaar uses. */
  var V_D = [
    [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0]
  ];
  var V_P = [
    [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
  ];

  function verhoeff(digits) {
    var c = 0;
    var arr = digits.split("").reverse().map(Number);
    for (var i = 0; i < arr.length; i++) {
      if (isNaN(arr[i])) return false;
      c = V_D[c][V_P[i % 8][arr[i]]];
    }
    return c === 0;
  }

  /* IBAN mod-97 - move the first four characters to the end, letters to
   * numbers (A=10 ... Z=35), remainder must be 1. */
  function mod97(iban) {
    var s = iban.replace(/\s+/g, "").toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(s)) return false;
    var rearranged = s.slice(4) + s.slice(0, 4);
    var expanded = rearranged.replace(/[A-Z]/g, function (ch) {
      return String(ch.charCodeAt(0) - 55);
    });
    var remainder = 0;
    for (var i = 0; i < expanded.length; i++) {
      remainder = (remainder * 10 + (expanded.charCodeAt(i) - 48)) % 97;
    }
    return remainder === 1;
  }

  /* ------------------------------------------------------------ helpers */

  function digitsOf(s) { return s.replace(/[^0-9]/g, ""); }

  function maskPreview(value) {
    var v = value.trim();
    if (v.length <= 4) return "*".repeat(v.length);
    return v.slice(0, 2) + "*".repeat(Math.max(2, v.length - 4)) + v.slice(-2);
  }

  function push(out, start, end, value, reason, confidence) {
    out.push({
      start: start, end: end, value: value,
      reason: reason, confidence: confidence
    });
  }

  /* ---------------------------------------------------------- detectors */

  var DETECTORS = [
    {
      id: "email",
      label: "Email",
      priority: 60,
      find: function (text) {
        var out = [];
        var re = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}/g;
        var m;
        while ((m = re.exec(text))) {
          var v = m[0];
          if (/\.\./.test(v)) continue;
          var tld = v.split(".").pop();
          if (tld.length < 2) continue;
          push(out, m.index, m.index + v.length, v, "address shaped like an email", 0.95);
        }
        return out;
      }
    },
    {
      id: "card",
      label: "Card number",
      priority: 90,
      find: function (text) {
        var out = [];
        var re = /\b(?:\d[ -]?){12,18}\d\b/g;
        var m;
        while ((m = re.exec(text))) {
          var raw = m[0];
          var d = digitsOf(raw);
          if (d.length < 13 || d.length > 19) continue;
          if (!/^[3456]/.test(d)) continue;
          if (!luhn(d)) continue;
          push(out, m.index, m.index + raw.length, raw,
            "passes the Luhn checksum and a card IIN prefix", 0.99);
        }
        return out;
      }
    },
    {
      id: "iban",
      label: "IBAN",
      priority: 85,
      find: function (text) {
        var out = [];
        var re = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}[ ]?[A-Z0-9]{1,4}\b/g;
        var m;
        while ((m = re.exec(text))) {
          if (!mod97(m[0])) continue;
          push(out, m.index, m.index + m[0].length, m[0],
            "passes the IBAN mod-97 check", 0.97);
        }
        return out;
      }
    },
    {
      id: "aadhaar",
      label: "Aadhaar number",
      priority: 88,
      find: function (text) {
        var out = [];
        var re = /\b[2-9]\d{3}[ ]?\d{4}[ ]?\d{4}\b/g;
        var m;
        while ((m = re.exec(text))) {
          var d = digitsOf(m[0]);
          if (d.length !== 12) continue;
          if (!verhoeff(d)) continue;
          push(out, m.index, m.index + m[0].length, m[0],
            "12 digits, first digit 2-9, passes the Verhoeff checksum", 0.97);
        }
        return out;
      }
    },
    {
      id: "emirates_id",
      label: "Emirates ID",
      priority: 86,
      find: function (text) {
        var out = [];
        var re = /\b784[ -]?\d{4}[ -]?\d{7}[ -]?\d\b/g;
        var m;
        while ((m = re.exec(text))) {
          var d = digitsOf(m[0]);
          if (d.length !== 15) continue;
          push(out, m.index, m.index + m[0].length, m[0],
            "15 digits with the 784 UAE prefix", 0.93);
        }
        return out;
      }
    },
    {
      id: "ipv4",
      label: "IP address",
      priority: 70,
      find: function (text) {
        var out = [];
        var re = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
        var m;
        while ((m = re.exec(text))) {
          var parts = m[0].split(".");
          var ok = parts.every(function (p) {
            var n = Number(p);
            return p === String(n) && n >= 0 && n <= 255;
          });
          if (!ok) continue;
          push(out, m.index, m.index + m[0].length, m[0],
            "four octets, each 0-255", 0.85);
        }
        return out;
      }
    },
    {
      id: "ipv6",
      label: "IPv6 address",
      priority: 70,
      find: function (text) {
        var out = [];
        var re = /\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{0,4}\b/g;
        var m;
        while ((m = re.exec(text))) {
          if (m[0].split(":").length < 4) continue;
          push(out, m.index, m.index + m[0].length, m[0],
            "hex groups separated by colons", 0.8);
        }
        return out;
      }
    },
    {
      id: "secret",
      label: "API key or token",
      priority: 95,
      find: function (text) {
        var out = [];
        var patterns = [
          { re: /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g, why: "Stripe-style secret key" },
          { re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, why: "GitHub token" },
          { re: /\bAKIA[0-9A-Z]{16}\b/g, why: "AWS access key id" },
          { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, why: "Slack token" },
          { re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, why: "JSON web token" }
        ];
        patterns.forEach(function (p) {
          var m;
          while ((m = p.re.exec(text))) {
            push(out, m.index, m.index + m[0].length, m[0], p.why, 0.98);
          }
        });
        return out;
      }
    },
    {
      id: "phone",
      label: "Phone number",
      priority: 40,
      find: function (text) {
        var out = [];
        var re = /(?:\+\d{1,3}[ -]?)?(?:\(?\d{2,5}\)?[ -]?)?\d{3,5}[ -]?\d{4,6}/g;
        var m;
        while ((m = re.exec(text))) {
          var raw = m[0].trim();
          var d = digitsOf(raw);
          if (d.length < 10 || d.length > 15) continue;
          var intl = /^\+/.test(raw);
          var looksLocal = !intl && d.length === 10 && /^[6-9]/.test(d);
          if (!intl && !looksLocal) continue;
          if (intl && (d.length < 11 || d.length > 15)) continue;
          push(out, m.index, m.index + raw.length, raw,
            intl ? "international dialling format" : "10 digits starting 6-9", 0.75);
        }
        return out;
      }
    }
  ];

  function byId(id) {
    for (var i = 0; i < DETECTORS.length; i++) if (DETECTORS[i].id === id) return DETECTORS[i];
    return null;
  }

  return {
    DETECTORS: DETECTORS,
    byId: byId,
    luhn: luhn,
    verhoeff: verhoeff,
    mod97: mod97,
    digitsOf: digitsOf,
    maskPreview: maskPreview
  };
}));
