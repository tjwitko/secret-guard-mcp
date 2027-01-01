// The second pass over a tree: files gitleaks passes over because an archive's ending is somewhere in
// their name, app.browser.js for its ".br". gitleaks decides by the name alone, so each such file is
// opened here, and one that is text goes to `gitleaks stdin`, where no name is involved. An archive
// stays unread and is said to be.
//
// Run by lib/gitleaks-run.mjs after gitleaks has walked the tree, inside the same time limit.

import { spawn } from "child_process";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync, readdirSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { LIMITS, keptLine, lineReader, skipped, unreadLine } from "./gitleaks-log.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const UNREAD_LIST = JSON.parse(readFileSync(path.join(HERE, "..", "gitleaks", "unread-paths.json"), "utf8")).entries.map((e) => ({
  ...e,
  re: new RegExp(e.pattern, e.flags),
}));
const ARCHIVE = UNREAD_LIST.find((e) => e.kind === "archive").re;
const ALLOWLIST = UNREAD_LIST.filter((e) => e.kind !== "archive");

const slashed = (p) => p.split(path.sep).join("/");
export const archiveNamed = (p) => ARCHIVE.test(slashed(p));
// A directory the bundled path allowlist covers, or everything in it.
const allowlistedDirectory = (p) => ALLOWLIST.some((e) => e.directories && (e.re.test(slashed(p)) || e.re.test(`${slashed(p)}/x`)));

// Whether a file's first bytes are an archive's and not text. A NUL byte, which is git's own test for a
// binary file; UTF-16 text has them too and stays unread. Some archives have no NUL there (a small
// brotli file has no signature either), so bytes that are not UTF-8 count as well when the name ends in
// the archive's ending or a control character is among them. Latin-1 text in app.browser.js is text.
const HEAD = 8000;
const ENDS_AS_ARCHIVE = /\.(?:7z|br|bz2|gz|lz4|rar|s2|sz|tar|xz|z[i\u0130]p|zst|zstd|zz|lz|mz)$/i;
export function looksBinary(head, name) {
  if (head.includes(0)) return true;
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(head, { stream: true });
    return false;
  } catch {
    return ENDS_AS_ARCHIVE.test(name) || head.some((b) => b < 0x20 && !(b >= 0x09 && b <= 0x0d) && b !== 0x1b);
  }
}

// What the bundled rules decide by a file's path, which stdin has none of. Each is put back for a name
// it applies to, in a config that extends the one in use, so the answer is the one a file with an
// ordinary name gets. `path` cannot be taken out of a rule by extending it, and '^' matches every path,
// the empty one included. test/archive-named.test.mjs holds this list to the config files.
export const BY_PATH = [
  { rule: "freemius-secret-key", name: /\.php$/i },
  { rule: "hashicorp-tf-password", name: /\.(?:tf|hcl)$/i },
  { rule: "kubernetes-secret-yaml", name: /\.ya?ml$/i },
  { rule: "nuget-config-password", name: /nuget\.config$/i },
  // By the name and nothing else, so it holds for a binary file too.
  { rule: "pkcs12-file", name: /[^/]\.p(?:12|fx)$/i, anyContent: true },
  // An allowlist: BitBake recipes, whose licence lines are not keys.
  {
    rule: "generic-api-key",
    name: /\.(?:bb|bbappend|bbclass|inc)$/,
    toml: `[[rules.allowlists]]
regexTarget = "line"
regexes = ['''LICENSE[^=]*=\\s*"[^"]+''', '''LIC_FILES_CHKSUM[^=]*=\\s*"[^"]+''', '''SRC[^=]*=\\s*"[a-zA-Z0-9]+''']`,
  },
];
const extending = (config, { rule, toml }) =>
  `title = "by name"\n[extend]\npath = ${JSON.stringify(config)}\n[[rules]]\nid = "${rule}"\n${toml || "path = '''^'''"}\n`;

// Every regular file under the target with such a name. Names are read as bytes, because one need not be
// UTF-8. Links are not followed, and the walk does not go where gitleaks did not: by the list of what the
// bundled config leaves out, or, for a config of the caller's own, by `closed`, the directories and files
// gitleaks said it passed over on this tree.
function* walk(target, closed) {
  const SEP = Buffer.from(path.sep);
  const wanted = (p) => archiveNamed(p) && !(closed ? closed.has(p) : ALLOWLIST.some((e) => e.re.test(slashed(p))));
  const closedDirectory = (p) => (closed ? closed.has(p) : allowlistedDirectory(p));
  let root;
  try {
    root = lstatSync(target);
  } catch (err) {
    yield { name: target, error: err.code };
    return;
  }
  if (root.isFile() && wanted(target)) yield { file: Buffer.from(target), name: target };
  if (!root.isDirectory()) return;
  const todo = [Buffer.from(target)];
  while (todo.length) {
    const dir = todo.pop();
    if (closedDirectory(dir.toString())) continue;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true, encoding: "buffer" });
    } catch (err) {
      yield { name: dir.toString(), error: err.code };
      continue;
    }
    for (const entry of entries) {
      const file = Buffer.concat([dir, SEP, entry.name]);
      if (entry.isDirectory()) todo.push(file);
      else if (entry.isFile() && wanted(file.toString())) yield { file, name: file.toString() };
    }
    // So that a caller can look at the clock in a tree with no such name in it.
    yield null;
  }
}

const SAID = { EACCES: "permission denied", EPERM: "permission denied", ENOENT: "it was gone when it was to be read", ELOOP: "it was replaced by a link while the scan ran" };
const why = (code) => SAID[code] || `could not be read (${code})`;
const TIME_UP = "the time limit was reached before it was read";

/** One file, to gitleaks' stdin: { findings, skipped } or { archive } when it was left unread. */
function scanFile({ file, name }, { args, config, bundled, until }) {
  let fd;
  const head = Buffer.alloc(HEAD);
  let length;
  try {
    // Opened once: what is looked at is what is scanned, whatever becomes of the name meanwhile. Not
    // through a link, and without waiting for a writer should it have become a pipe.
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    if (!fstatSync(fd).isFile()) throw Object.assign(new Error(), { code: "not a regular file any more" });
    length = readSync(fd, head, 0, HEAD, 0);
  } catch (err) {
    if (fd !== undefined) closeSync(fd);
    return Promise.resolve({ skipped: [{ path: name, reason: why(err.code) }] });
  }
  const byPath = bundled ? BY_PATH.find((b) => b.name.test(slashed(name))) : undefined;
  if (!byPath?.anyContent && looksBinary(head.subarray(0, length), name)) {
    closeSync(fd);
    return Promise.resolve({ archive: { path: name, kind: "archive" } });
  }

  return new Promise((resolve) => {
    const child = spawn("gitleaks", ["stdin", ...args, ...(byPath ? [] : ["-c", config])], {
      stdio: [fd, "pipe", "pipe"],
      // gitleaks reads GITLEAKS_CONFIG before the other, so one in the environment is taken out.
      env: byPath ? { ...process.env, GITLEAKS_CONFIG: undefined, GITLEAKS_CONFIG_TOML: extending(config, byPath) } : process.env,
    });
    closeSync(fd);
    let timeUp = false;
    const timer = setTimeout(() => {
      timeUp = true;
      child.kill("SIGKILL");
    }, Math.max(0, until - Date.now()));
    const one = (reason) => ({ skipped: [{ path: name, reason }] });

    const report = [];
    let bytes = 0;
    child.stdout.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes <= LIMITS.report) report.push(chunk);
      else child.kill("SIGKILL");
    });
    const log = [];
    let logBytes = 0;
    let unread = null;
    const reader = lineReader((line) => {
      unread ??= unreadLine(line);
      if (!keptLine(line)) return;
      logBytes += line.length;
      if (logBytes <= LIMITS.line) log.push(line);
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", reader.add);

    child.on("error", (err) => {
      clearTimeout(timer);
      resolve(one(`gitleaks failed to run: ${err.code || "error"}`));
    });
    child.on("close", (status) => {
      clearTimeout(timer);
      reader.end();
      if (timeUp) return resolve(one(TIME_UP));
      if (bytes > LIMITS.report) return resolve({ reportTooLarge: true });
      if (unread) return resolve({ archive: { path: name, kind: "archive", ...(unread.mime ? { mime: unread.mime } : {}) } });
      let found;
      try {
        found = JSON.parse(Buffer.concat(report).toString("utf8"));
      } catch {
        return resolve(one(`gitleaks ended with ${status ?? "a signal"} and no report on it`));
      }
      const left = skipped(log.join("\n")).map((s) => ({ path: name, reason: s.reason }));
      if (status !== 0 && !found.length && !left.length) left.push({ path: name, reason: `gitleaks exited ${status ?? "on a signal"} with no finding` });
      resolve({
        // As a tree's scan gives them: the file's path, and a fingerprint with it.
        findings: found.map((f) => ({ ...f, File: name, Fingerprint: `${name}:${f.RuleID}:${f.StartLine}` })),
        skipped: left,
        bytes,
      });
    });
  });
}

const AT_ONCE = 4;
const LISTED = 1000;
const COUNTING_MS = 5000;

/**
 * The pass. `archives` is called with each file left unread. Resolves to { findings, skipped }, or to
 * { reportTooLarge: true } when the findings pass what a scan holds together with `reportBytes`, the
 * size of the report on the rest of the tree. `closed` is the paths gitleaks left out under a config that
 * is not the bundled one.
 */
export async function scanArchiveNamed({ target, args, config, bundled, until, ignoreDir, reportBytes = 0, archives, closed }) {
  const files = walk(target, bundled ? null : closed);
  const findings = [];
  const notRead = [];
  let more = 0;
  let total = reportBytes;
  let tooLarge = false;
  const say = (s) => (notRead.length < LISTED ? notRead.push(s) : more++);
  const ignored = ignoredFingerprints(ignoreDir);

  const worker = async () => {
    while (!tooLarge && Date.now() < until) {
      const next = files.next();
      if (next.done) return;
      if (!next.value) continue;
      if (next.value.error) {
        say({ path: next.value.name, reason: why(next.value.error) });
        continue;
      }
      const r = await scanFile(next.value, { args, config, bundled, until });
      if (r.archive) archives(r.archive);
      for (const s of r.skipped || []) say(s);
      total += r.bytes || 0;
      if (r.reportTooLarge || total > LIMITS.report) tooLarge = true;
      else findings.push(...(r.findings || []).filter((f) => !ignored.has(f.Fingerprint)));
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, worker));
  if (tooLarge) return { reportTooLarge: true };

  // What the time limit left: counted by name, and only for a moment in a tree that has no end.
  let left = 0;
  const stop = Date.now() + COUNTING_MS;
  let whole = false;
  while (Date.now() < stop) {
    const next = files.next();
    if (next.done) {
      whole = true;
      break;
    }
    if (next.value) left++;
  }
  if (left || !whole) {
    notRead.push({
      path: null,
      reason: `the time limit was reached with ${whole ? "" : "at least "}${left} file${left === 1 ? "" : "s"} not looked at whose name holds an archive's ending`,
    });
  }
  if (more) notRead.push({ path: null, reason: `${more} more files whose name holds an archive's ending were not read` });
  return { findings, skipped: notRead };
}

// gitleaks reads the project's .gitleaksignore for the tree and cannot for stdin, so it is applied here.
function ignoredFingerprints(dir) {
  try {
    return new Set(readFileSync(path.join(dir, ".gitleaksignore"), "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")));
  } catch {
    return new Set();
  }
}
