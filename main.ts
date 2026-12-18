// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// The three brief patterns are applied to the whole text, in order: keys
// first, then emails on the key-redacted text, then cards on the result of
// both, so a replacement from an earlier pass takes part in later passes
// (a key inside an email kills the email; "[EMAIL]" before a card gives the
// card its word boundary). Keys and cards use the brief's regular
// expressions themselves, keeping their exact JavaScript semantics
// (leftmost greedy matches, no word boundary for keys, ASCII \b and \d for
// cards). The email pattern is by far the slowest as a regex -- it is tried
// at every word character -- so that pass is a scanner over '@' positions
// that reproduces /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g exactly:
//
// - Matches are found in '@' order, which is match order: a match's local
//   part contains no '@', so no match can start before the previous '@'
//   and use a later one, and a match ends before the next '@'.
// - For an '@', the local part is the longest run of local characters
//   ending at it, cut off at the end of the previous match (the regex
//   search resumes there): that is the leftmost start that can reach
//   this '@'. It must be non-empty.
// - The domain is the run of [A-Za-z0-9.-] after the '@'. The greedy
//   [A-Za-z0-9.-]+ backtracks to the rightmost dot that still leaves a
//   non-empty part before it and at least two letters after it; the
//   [A-Za-z]{2,} then takes every letter after that dot. So a@b.co1 ends
//   before the 1, and a@b.com.x ends after com, leaving .x for a possible
//   next match. If no dot qualifies, this '@' starts no match and the
//   search moves to the next '@' (a@b@c.io matches as a@[EMAIL]).
//
// Speed notes:
// - The input is valid UTF-8 and every character the patterns name is ASCII,
//   so the work can be done on the bytes. Reading and writing as latin1 maps
//   each byte to exactly one code unit: non-ASCII bytes become code units
//   above 127, which are in none of the pattern classes and are not word
//   characters for \b, exactly as the decoded non-ASCII characters behave.
//   Every untouched byte is written back unchanged (CR LF, a missing final
//   line end, multi-byte characters), and V8 keeps the text as a one-byte
//   string, which scans faster than a decoded two-byte one.
// - One directory listing, one read, one write; no per-line work. The email
//   scanner jumps between '@' signs with indexOf and only walks the local
//   and domain runs around each one (disjoint between successive '@'s), so
//   it touches a small fraction of the text; the output is built from
//   slices joined once.
// - The card pattern is unrolled ((?:\d{4}[- ]?){3}\d{4} written out) and the
//   key prefix group is non-capturing; both match exactly the same text.

import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

// Character classes of the email pattern, as byte tables.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1;
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;
LOCAL[46] = LOCAL[95] = LOCAL[37] = LOCAL[43] = LOCAL[45] = 1; // . _ % + -
DOMAIN[46] = DOMAIN[45] = 1; // . -

function redactEmails(s) {
  const parts = [];
  const n = s.length;
  let prevEnd = 0; // end of the previous match; search resumes here
  let copied = 0; // s[..copied] is already in parts
  let a = s.indexOf('@');
  while (a !== -1) {
    let runEnd = a + 1;
    while (runEnd < n && DOMAIN[s.charCodeAt(runEnd)]) runEnd++;
    let end = -1;
    for (let i = runEnd - 1; i >= a + 2; i--) {
      if (s.charCodeAt(i) === 46) { // '.'
        let j = i + 1;
        while (j < runEnd && LETTER[s.charCodeAt(j)]) j++;
        if (j - i >= 3) { end = j; break; } // dot plus at least two letters
      }
    }
    if (end !== -1) {
      let start = a;
      while (start > prevEnd && LOCAL[s.charCodeAt(start - 1)]) start--;
      if (start < a) {
        parts.push(s.slice(copied, start), '[EMAIL]');
        copied = prevEnd = end;
        a = s.indexOf('@', end);
        continue;
      }
    }
    a = s.indexOf('@', a + 1);
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(copied));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');

const out = redactEmails(text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'))
  .replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');

const outName = (name.endsWith('.in') ? name.slice(0, -3) : name) + '.out';
try {
  writeFileSync(outDir + '/' + outName, out, 'latin1');
} catch {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(outDir + '/' + outName, out, 'latin1');
}
