/* Scrub - scan text, resolve overlapping hits, and redact with stable
 * placeholders so the same value always maps to the same token. */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./detectors.js"));
  else root.ScrubCore = factory(root.ScrubDetectors);
}(typeof self !== "undefined" ? self : this, function (D) {
  "use strict";

  /* Run every enabled detector and drop overlaps.
   * Overlap rule: the hit with the higher priority wins; on a tie the longer
   * hit wins; on a further tie the earlier one wins. A card number therefore
   * beats the phone-shaped run inside it. */
  function find(text, options) {
    var opts = options || {};
    var disabled = {};
    (opts.disabled || []).forEach(function (id) { disabled[id] = true; });

    var hits = [];
    D.DETECTORS.forEach(function (det) {
      if (disabled[det.id]) return;
      det.find(text).forEach(function (h) {
        h.type = det.id;
        h.label = det.label;
        h.priority = det.priority;
        hits.push(h);
      });
    });

    hits.sort(function (a, b) {
      if (b.priority !== a.priority) return b.priority - a.priority;
      var la = a.end - a.start, lb = b.end - b.start;
      if (lb !== la) return lb - la;
      return a.start - b.start;
    });

    var taken = [];
    var kept = [];
    hits.forEach(function (h) {
      var clash = taken.some(function (t) { return h.start < t.end && t.start < h.end; });
      if (clash) return;
      taken.push(h);
      kept.push(h);
    });

    kept.sort(function (a, b) { return a.start - b.start; });
    return kept;
  }

  /* Redact and number placeholders per type, in order of appearance. */
  function redact(text, hits) {
    var counters = {};
    var byValue = {};
    var out = "";
    var cursor = 0;
    var rows = [];

    hits.forEach(function (h) {
      out += text.slice(cursor, h.start);
      var key = h.type + "|" + h.value;
      if (!byValue[key]) {
        counters[h.type] = (counters[h.type] || 0) + 1;
        byValue[key] = "[" + h.type.toUpperCase() + "_" + counters[h.type] + "]";
      }
      var token = byValue[key];
      out += token;
      cursor = h.end;
      rows.push({
        type: h.type,
        label: h.label,
        token: token,
        preview: D.maskPreview(h.value),
        reason: h.reason,
        start: h.start,
        end: h.end
      });
    });
    out += text.slice(cursor);
    return { redacted: out, rows: rows };
  }

  function scan(text, options) {
    if (!text || typeof text !== "string") return { redacted: "", rows: [], counts: {}, total: 0 };
    var hits = find(text, options);
    var result = redact(text, hits);
    var counts = {};
    result.rows.forEach(function (r) { counts[r.type] = (counts[r.type] || 0) + 1; });
    return {
      redacted: result.redacted,
      rows: result.rows,
      counts: counts,
      total: result.rows.length
    };
  }

  return { find: find, redact: redact, scan: scan };
}));
