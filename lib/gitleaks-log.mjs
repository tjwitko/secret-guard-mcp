// Reading gitleaks' log, a line at a time. Shared by the wrapper (lib/gitleaks.mjs) and the process
// that reads a tree's log as it is written (lib/gitleaks-run.mjs).

export const ANSI = /\x1b\[[0-9;]*m/g;

const MB = 1024 * 1024;

// What a scan holds. How much a tree leaves unread by design reaches none of them: the log is read
// and dropped, what was left unread is counted, and only the entries for the paths a caller named
// are kept. Reaching one is an error that says which.
export const LIMITS = {
  // gitleaks' JSON report.
  report: 50 * MB,
  // Its warnings and errors, which is what skipped() reads.
  log: 50 * MB,
  // The entries for the paths a caller asked about, as JSON. Under the 10 MB the MCP SDK's stdio
  // transport reads in one message: a reply of 122 MB closed the connection.
  unread: 8 * MB,
  // One line of the log. A path is far shorter; only a candidate value on a debug line can be longer,
  // and those lines are not read.
  line: MB,
};

export const inMB = (bytes) => `${Math.round(bytes / MB)} MB`;

// A field of gitleaks' log. Its logger quotes a value with Go's strconv.Quote when it holds a space,
// a quote, a control character or anything outside ASCII, so a file name cannot start a line or a
// field of its own. A byte that is not UTF-8 stays as the \xNN Go wrote.
const GO_ESCAPES = { a: "\x07", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v", "\\": "\\", '"': '"', "'": "'" };
export const logValue = (text) => {
  if (!text.startsWith('"')) return text;
  return text.slice(1, -1).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[\s\S])/g, (whole, e) => {
    if (e.length === 1) return GO_ESCAPES[e] ?? whole;
    const code = parseInt(e.slice(1), 16);
    return e[0] === "x" && code >= 0x80 ? whole : String.fromCodePoint(code);
  });
};

export const logField = (rest, name) => {
  const m = new RegExp(`(?:^|\\s)${name}=("(?:[^"\\\\]|\\\\.)*"|\\S*)`).exec(rest);
  return m ? logValue(m[1]) : null;
};

// One line saying gitleaks left something unread by design: { path, kind, mime? }, or null.
//
//   DBG skipping directory: global allowlist path=...      kind "directory", and all that is under it
//   DBG skipping file: global allowlist path=...           kind "file"
//   DBG skipping binary file mime_type=... path=...        kind "first-bytes", under any name
export function unreadLine(raw) {
  const line = /^\S+\s+DBG\s+skipping (directory: global allowlist|file: global allowlist|binary file)(?=\s|$)(.*)$/.exec(raw.replace(ANSI, "").trim());
  if (!line) return null;
  const p = logField(line[2], "path");
  if (line[1] === "binary file") return { path: p || null, kind: "first-bytes", mime: logField(line[2], "mime_type") };
  return { path: p || null, kind: line[1].startsWith("directory") ? "directory" : "file" };
}

// A line the wrapper reads afterwards: gitleaks' warnings, errors and fatal errors, or a panic.
// Every other line is dropped as it is read, the debug lines that can hold a candidate value among them.
export const keptLine = (raw) => {
  const line = raw.replace(ANSI, "").trim();
  return /^\S+\s+(WRN|ERR|FTL)\b/.test(line) || /^(panic|fatal error): /.test(line);
};

// Warnings that are not about a path gitleaks failed to read.
//
// "Invalid .gitleaksignore entry" prints the offending line, so it is also never passed on: see
// ignorePathFor for what that line once was.
const NOT_ABOUT_READING = [
  /^leaks found: \d+$/,
  /^Invalid \.gitleaksignore entry$/,
  /^Error closing \.gitleaksignore file$/,
  /^config requires a newer Gitleaks version/,
  /^Disabled rule doesn't exist in extended config\.$/,
];

// What gitleaks said it did not read, from its log: [{ path, reason }], path null when the line
// names none.
//
// gitleaks walks past what it cannot read, reports "[]" and exits 0. Measured on 8.30.1, each of
// these came back from scanPath as { ok: true, findings: [] } with a credential in the part not
// read:
//
//   a directory of mode 000      WRN skipping directory error="permission denied" path=...
//   a file of mode 000           WRN skipping file: permission denied path=...
//   a directory of mode 444      ERR skipping file: could not get info error="lstat ...: permission denied" path=...
//   the time limit reached       ERR failed scan directory error="context deadline exceeded", then
//                                WRN partial scan completed in ..., with "[]" and exit 1
//
// and its source has more of the kind: "skipping" for any other error while walking, "issue
// reading file" for a read that failed part-way, and an error with no message for a file whose
// type or content could not be read. The first two were printed only at --log-level warn, and the
// wrapper asked for "error" and did not read stderr when a report arrived.
//
// So every WRN and ERR line counts unless it is one of the few known to be about something else.
// A line this does not recognise is counted, with the line's own words as the reason: a gitleaks
// that words a skip differently should be noticed, not believed.
//
// Not covered, because gitleaks says nothing at any level: a file it could not open for
// a reason other than permission is skipped without a log line (sources/files.go). What it leaves
// unread by design is not here: see leftUnread.
export function skipped(stderr) {
  const out = [];
  let partial = false;
  let stopped = false;
  for (const raw of (stderr || "").replace(ANSI, "").split("\n")) {
    const line = /^\S+\s+(WRN|ERR)\s*(.*)$/.exec(raw.trim());
    if (!line) continue;
    const rest = line[2];
    const firstField = rest.search(/(?:^|\s)[A-Za-z_][\w-]*=/);
    const message = (firstField === -1 ? rest : rest.slice(0, firstField)).trim();
    if (NOT_ABOUT_READING.some((re) => re.test(message))) continue;
    const field = (name) => logField(rest, name);
    const error = field("error");
    // One scan that stopped early is four lines; it is said once.
    if (/partial scan|^scanned ~/.test(message)) {
      partial = true;
      continue;
    }
    if (/^failed scan/.test(message)) {
      stopped = true;
      out.push({ path: null, reason: `the scan stopped before it finished${error ? `: ${error}` : ""}` });
      continue;
    }
    const reason = [message.replace(/^skipping(?: (?:file|directory))?:?\s*/, ""), error].filter(Boolean);
    out.push({ path: field("path"), reason: [...new Set(reason)].join(": ") || "not read" });
  }
  if (partial && !stopped) out.push({ path: null, reason: "the scan stopped before it finished" });
  return out;
}

// A log's text, in whatever pieces it arrives, to whole lines.
export function lineReader(onLine) {
  let partial = "";
  let overLong = false;
  return {
    add(text) {
      let from = 0;
      for (;;) {
        const end = text.indexOf("\n", from);
        if (end === -1) break;
        if (!overLong) onLine(partial + text.slice(from, end));
        partial = "";
        overLong = false;
        from = end + 1;
      }
      if (overLong) return;
      partial += text.slice(from);
      if (partial.length > LIMITS.line) {
        // Longer than any path: a candidate value on a debug line. A warning this long keeps its start.
        if (keptLine(partial)) onLine(partial.slice(0, LIMITS.line));
        partial = "";
        overLong = true;
      }
    },
    end() {
      if (partial && !overLong) onLine(partial);
    },
  };
}
