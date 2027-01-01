import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "child_process";
import { createHash } from "crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath, pathToFileURL } from "url";
import { brotliCompressSync, gzipSync } from "zlib";

import { BY_PATH } from "../lib/archive-named.mjs";
import { checkGitleaksInstalled, scanPath } from "../lib/gitleaks.mjs";

// Files with an archive's ending somewhere in their name: text is read as under any other name, and an
// archive is left unread and said to be. Values are assembled at run time, as in the other test files.

const HERE = path.dirname(fileURLToPath(import.meta.url));
const needsBinary = { skip: checkGitleaksInstalled() ? false : "gitleaks not installed" };
const TOKEN = ["gh", "p_"].join("") + ["q7RkZ2vXw9", "LmT4cYb8Hd", "N3sJf6PgVa", "K5eUx1"].join("");

function inTree(files, call) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "secret-guard-named-")));
  try {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      writeFileSync(path.join(dir, name), content);
    }
    return call(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const names = (dir, list) => list.map((x) => path.relative(dir, x.file ?? x.path)).sort();

test("text is read whatever archive's ending its name holds, and reported as under an ordinary name", needsBinary, () => {
  const text = `\n\nconst t = "${TOKEN}";\n`;
  const files = ["app.browser.js", "deploy.target.yaml", "a/messages.pt.br.json", "a/notes.zip", "x.gz/app.tar.js", "line\nbreak.br.js"];
  inTree(Object.fromEntries([...files, "plain.js"].map((n) => [n, text])), (dir) => {
    const r = scanPath(dir);
    assert.ok(r.ok, r.error);
    assert.equal(r.skipped, undefined);
    assert.equal(r.unreadCount, undefined);
    assert.deepEqual(names(dir, r.findings), [...files, "plain.js"].sort());
    assert.ok(!JSON.stringify(r).includes(TOKEN));
    const plain = r.findings.find((f) => f.file === path.join(dir, "plain.js"));
    for (const f of r.findings) {
      assert.deepEqual(f, { ...plain, file: f.file, fingerprint: plain.fingerprint.replace(plain.file, f.file) });
    }
    // So a project's ignore file works the same way.
    const one = r.findings.find((f) => f.file.endsWith("app.browser.js"));
    writeFileSync(path.join(dir, ".gitleaksignore"), `# why\n${one.fingerprint}\n`);
    assert.deepEqual(names(dir, scanPath(dir).findings), [...files.slice(1), "plain.js"].sort());
    // And so does one such file as the target.
    const alone = scanPath(path.join(dir, "deploy.target.yaml"));
    assert.deepEqual(alone.findings.map((f) => [f.file, f.startLine]), [[path.join(dir, "deploy.target.yaml"), 3]]);
  });
});

test("an archive, and text with a NUL byte, stay unread: counted, and named when asked about", needsBinary, () => {
  const line = `token: ${TOKEN}\n`;
  const unread = {
    "a.gz": gzipSync(line),
    "a.js.br": brotliCompressSync(line.repeat(40)),
    "small.br": brotliCompressSync("x"),
    "a.zip.txt": Buffer.concat([Buffer.from("PK\x03\x04\x14\x00"), Buffer.from(line)]),
    "nul.browser.js": Buffer.from(`// \0\n${line}`),
    "utf16.target.txt": Buffer.from(`\ufeff${line}`, "utf16le"),
    "mz.browser.txt": `MZ_REGION=maputo\n${line}`,
  };
  const read = { "latin.browser.js": Buffer.from(`// caf\xe9\n${line}`, "latin1"), "utf8.browser.js": `// ${"é".repeat(5000)}\n${line}`, "empty.br.js": "" };
  inTree({ ...unread, ...read }, (dir) => {
    const all = [...Object.keys(unread), ...Object.keys(read)];
    const r = scanPath(dir, { unreadOf: all });
    assert.ok(r.ok, r.error);
    assert.deepEqual(names(dir, r.findings), ["latin.browser.js", "utf8.browser.js"]);
    assert.equal(r.unreadCount, Object.keys(unread).length);
    assert.deepEqual(names(dir, r.unread), Object.keys(unread).sort());
    assert.deepEqual([...new Set(r.unread.map((u) => u.kind))], ["archive"]);
    assert.deepEqual(scanPath(dir, { unreadOf: ["a.gz"] }).unread, [{ path: path.join(dir, "a.gz"), kind: "archive" }]);
    for (const n of Object.keys(unread)) {
      const alone = scanPath(path.join(dir, n));
      assert.equal(alone.ok, false, n);
      assert.match(alone.error, /^not a clean scan: .*its name says it is an archive/, n);
      assert.ok(!alone.error.includes(TOKEN));
    }
  });
});

// stdin has no path, so these rules would say nothing there, or too much.
test("a rule that goes by the path gives the answer it gives for an ordinary name", needsBinary, () => {
  const blob = createHash("sha256").update("secret-guard test fixture: blob").digest("base64");
  const pairs = {
    ".yaml": `kind: Secret\ndata:\n  blob: ${blob}\n`,
    ".tf": `password = "${["blue", "Kettle", "42x"].join("")}"\n`,
    ".php": `'secret_key' => '${"sk" + "_" + blob.replace(/\W/g, "x").slice(0, 29)}',\n`,
    ".nuget.config": `<add key="ClearTextPassword" value="${["blue", "Kettle", "42x"].join("")}" />\n`,
    ".p12": Buffer.from([0x30, 0x82, 0, 1, 0, 2]),
    ".bb": `LICENSE_KEY = "${blob.replace(/\W/g, "x")}"\n`,
  };
  const files = Object.entries(pairs).flatMap(([end, text]) => [[`plain${end}`, text], [`named.target${end}`, text], [`named.target${end}.txt`, text]]);
  inTree(Object.fromEntries(files), (dir) => {
    const r = scanPath(dir);
    assert.ok(r.ok, r.error);
    const found = (n) => r.findings.filter((f) => f.file === path.join(dir, n)).map((f) => [f.rule, f.startLine]);
    for (const end of Object.keys(pairs)) {
      assert.deepEqual(found(`named.target${end}`), found(`plain${end}`), end);
      assert.equal(found(`plain${end}`).length, end === ".bb" ? 0 : 1, `${end} is a case of its rule`);
    }
    assert.deepEqual(found("named.target.yaml.txt"), [], "and only for a name the rule applies to");
    assert.deepEqual(found("named.target.bb.txt"), [["generic-api-key", 1]]);
  });
});

test("the rules that go by the path are the ones in the config files", () => {
  const ids = new Set();
  for (const file of ["default.gitleaks.toml", "extra-rules.toml"]) {
    for (const block of readFileSync(path.join(HERE, "..", "gitleaks", file), "utf8").split(/^\[\[rules\]\]$/m).slice(1)) {
      const own = block.split(/^\[allowlist\]$/m)[0];
      if (/^\s*paths? = /m.test(own)) ids.add(/^id = "([^"]+)"/m.exec(own)[1]);
    }
  }
  // Their allowlist is one README.md, a name with no archive's ending. So is extra-rules' go.sum.
  for (const id of ["github-pat", "github-app-token"]) assert.ok(ids.delete(id), id);
  assert.deepEqual([...ids].sort(), BY_PATH.map((b) => b.rule).sort());
});

test("what the path allowlist skips stays skipped, and a link is not followed", needsBinary, () => {
  const text = `token: ${TOKEN}\n`;
  const closed = ["node_modules/x/a.browser.js", "vendor/a.browser.js", ".terraform/m/a.target.yaml", "venv/lib/a.browser.js", "fonts.ttf/a.browser.js", "photo.br.png"];
  inTree(Object.fromEntries([...closed, "outside/a.browser.js"].map((n) => [n, text])), (dir) => {
    mkdirSync(path.join(dir, "project"));
    for (const n of closed) {
      mkdirSync(path.dirname(path.join(dir, "project", n)), { recursive: true });
      writeFileSync(path.join(dir, "project", n), text);
    }
    symlinkSync(path.join(dir, "outside", "a.browser.js"), path.join(dir, "project", "link.browser.js"));
    symlinkSync(path.join(dir, "outside"), path.join(dir, "project", "linked"));
    assert.equal(spawnSync("mkfifo", [path.join(dir, "project", "pipe.browser.js")]).status, 0);
    writeFileSync(path.join(dir, "project", "open.browser.js"), text);
    const r = scanPath(path.join(dir, "project"));
    assert.ok(r.ok, r.error);
    assert.deepEqual(r.findings.map((f) => f.file), [path.join(dir, "project", "open.browser.js")], "the pass ran, and read only this");
    assert.equal(r.skipped, undefined);
  });
});

test("a file with such a name that cannot be read makes the scan incomplete", { skip: needsBinary.skip || (process.getuid?.() === 0 ? "root reads every file" : false) }, () => {
  inTree({ "a.browser.js": `token: ${TOKEN}\n`, "b.js": "x = 1\n" }, (dir) => {
    chmodSync(path.join(dir, "a.browser.js"), 0o000);
    const r = scanPath(dir);
    assert.equal(r.ok, false);
    const unread = [{ path: path.join(dir, "a.browser.js"), reason: "permission denied" }];
    assert.deepEqual(r.skipped, unread, "said once, though gitleaks met it too");
    // Beside a finding in another such file, it is listed.
    writeFileSync(path.join(dir, "c.browser.js"), `token: ${TOKEN}\n`);
    const beside = scanPath(dir);
    assert.ok(beside.ok);
    assert.deepEqual(names(dir, beside.findings), ["c.browser.js"]);
    assert.deepEqual(beside.skipped, unread);
  });
});

test("a config of the caller's own is used for these files too", needsBinary, () => {
  const rule = `[[rules]]\nid = "mine"\nregex = '''mine-[0-9]{6}'''\n`;
  inTree({ "conf/own.toml": rule, "src/a.target.yaml": "v: mine-123456\n", "src/b.yaml": `v: ${TOKEN}\n` }, (dir) => {
    const r = scanPath(path.join(dir, "src"), { configPath: path.join(dir, "conf", "own.toml") });
    assert.ok(r.ok, r.error);
    assert.deepEqual(r.findings.map((f) => f.rule), ["mine"]);
  });
});

test("with a config of the caller's own, such a file is read where its neighbour is, and only there", needsBinary, () => {
  const rule = `[[rules]]\nid = "mine"\nregex = '''mine-[0-9]{6}'''\n`;
  const defaults = path.join(HERE, "..", "gitleaks", "default.gitleaks.toml");
  const ALL = ["", "vendor", "node_modules/m", "logo.png", ".git", "own/x"];
  const configs = {
    "no allowlist": [rule, ALL],
    "its own allowlist": [`[allowlist]\npaths = ['''(^|/)own/''', '''vendor/(app|plain)''']\n${rule}`, ["", "node_modules/m", "logo.png", ".git"]],
    "extending the defaults by path": [`[extend]\npath = ${JSON.stringify(defaults)}\n${rule}`, ["", "vendor", "own/x"]],
    "extending gitleaks' own": [`[extend]\nuseDefault = true\n${rule}`, ["", "vendor", "own/x"]],
  };
  const files = ALL.flatMap((d) => ["plain.js", "app.browser.js"].map((n) => [path.join("src", d, n), "v: mine-123456\n"]));
  for (const [what, [config, read]] of Object.entries(configs)) {
    inTree({ "conf/own.toml": config, ...Object.fromEntries(files) }, (dir) => {
      const src = path.join(dir, "src");
      const asked = ALL.map((d) => path.join(d, "app.browser.js"));
      const r = scanPath(src, { configPath: path.join(dir, "conf", "own.toml"), unreadOf: asked });
      assert.ok(r.ok, r.error);
      assert.equal(r.skipped, undefined);
      const found = (name) => names(src, r.findings).filter((f) => path.basename(f) === name).map((f) => path.dirname(f)).sort();
      assert.deepEqual(found("plain.js"), read.map((d) => d || ".").sort(), `${what}: gitleaks' own walk`);
      assert.deepEqual(found("app.browser.js"), found("plain.js"), what);
      // What was not read is said: the file, or a directory above it.
      for (const f of asked.filter((a) => !read.includes(path.dirname(a).replace(/^\.$/, "")))) {
        assert.ok(r.unread.some((u) => [u.path, `${u.path}${path.sep}`].some((p) => path.join(src, f) === p || path.join(src, f).startsWith(p))), `${what}: ${f}`);
      }
    });
  }
});

/** scanPath in a process that finds a stand-in for gitleaks: `onStdin` is what it does with a file. */
function withStandIn(files, onStdin, options = "{}") {
  return inTree({ ...Object.fromEntries(files.map((n) => [`project/${n}`, "x = 1\n"])), "bin/gitleaks": "" }, (dir) => {
    writeFileSync(path.join(dir, "bin", "gitleaks"), `#!/bin/sh\nproject='${path.join(dir, "project")}'\nif [ "$1" = dir ]; then echo '[]'; exit 0; fi\n${onStdin}\n`);
    chmodSync(path.join(dir, "bin", "gitleaks"), 0o755);
    const lib = pathToFileURL(path.join(HERE, "..", "lib", "gitleaks.mjs")).href;
    const code = `const { scanPath } = await import(${JSON.stringify(lib)});
      console.log(JSON.stringify(scanPath(${JSON.stringify(path.join(dir, "project"))}, ${options})));`;
    const r = spawnSync(process.execPath, ["--input-type=module", "-e", code], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${path.join(dir, "bin")}${path.delimiter}${process.env.PATH}` },
    });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  });
}
const TEN = Array.from({ length: 10 }, (_, i) => `f${i}.browser.js`);

// How many of the ten are open when the first stand-in acts depends on the machine, so these hold what is true
// in any order: each file is accounted for once, and no more than four were begun.
test("what the time limit leaves is counted, and the scan is not clean", () => {
  const r = withStandIn(TEN, "exec sleep 30", "{ seconds: 1 }");
  assert.equal(r.ok, false);
  const [whole, files] = [r.skipped.filter((s) => !s.path), r.skipped.filter((s) => s.path)];
  assert.ok(files.length <= 4, "no more than four at a time");
  assert.ok(files.every((s) => s.reason === "the time limit was reached before it was read"), JSON.stringify(files));
  assert.deepEqual(whole.map((s) => s.reason), [`the time limit was reached with ${10 - files.length} files not looked at whose name holds an archive's ending`]);
});

for (const [what, act, reason] of [
  ["gone", `rm -f "$project"/*.js`, "it was gone when it was to be read"],
  // Renamed into place, so that no name is missing for a moment.
  ["replaced by a link", `for f in "$project"/*.js; do ln -s /etc/hosts "$f.$$"; mv -f "$f.$$" "$f"; done`, "it was replaced by a link while the scan ran"],
]) {
  test(`a file ${what} between the walk and the read is not read, and is said to be`, () => {
    const clean = withStandIn(TEN, `${act}; echo '[]'`);
    assert.equal(clean.ok, false, "nothing found and something not read");
    // A stand-in that finds something in each file it is given shows which those were.
    const r = withStandIn(TEN, `${act}; echo '[{"RuleID":"given","StartLine":1}]'`);
    const given = r.findings.map((f) => path.basename(f.file));
    const not = r.skipped.map((s) => path.basename(s.path));
    assert.deepEqual([...given, ...not].sort(), TEN, "each is one or the other");
    assert.ok(given.length >= 1 && given.length <= 4, `${given.length} were open before the first was done`);
    for (const s of [...clean.skipped, ...r.skipped]) assert.equal(s.reason, reason);
  });
}

test("gitleaks failing on one of these files is said of that file, with nothing it printed", () => {
  const r = withStandIn(["a.browser.js"], `echo 'the value' >&2; echo 'the value'; exit 2`);
  assert.equal(r.ok, false);
  assert.match(r.error, /a\.browser\.js \(gitleaks ended with 2 and no report on it\)/);
  assert.ok(!r.error.includes("the value"));
});
