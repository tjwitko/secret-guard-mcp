import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "crypto";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, realpathSync, rmSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { resolveScanPath } from "../lib/paths.mjs";
import {
  checkGitleaksInstalled,
  normalizeFindings,
  readSuppressions,
  scanContent,
  scanPath,
  summarize,
  SUPPRESSION_FILES,
} from "../lib/gitleaks.mjs";

// Test material, assembled at runtime rather than written as literals.
//
// These are not live -- the Stripe value is the body from Stripe's own published example, the rest
// are locally generated -- but they are SHAPED like live credentials, which is the entire point: a
// scanner that only detects obviously-fake strings proves nothing. That shape is also what every
// other scanner detects, and this file is in a public repository. GitHub's push protection blocked
// it outright; gitleaks run over this repo flags its own test suite; and each fork inherits both.
//
// Splitting the literals costs nothing. The value handed to the scanner under test is byte-for-byte
// what it was, because it is assembled before use, but no blob in this repository contains a
// credential-shaped string for someone else's scanner to find.
const STRIPE = ["sk", "live", "4eC39HqLyjWDarjtT1zdp7dc"].join("_");
const AWS_KEY = "AKIA" + "3XQ7RTZLMWPD2KVB";
const SLACK = ["xoxb", "263594206564", "2343594206574", "FGqddMF8t08v8N7Oq4i57vs1"].join("-");
const DSN = `postgres://admin:${"sup3rs3cr3tpw"}@db.internal:5432/app`;

const haveGitleaks = checkGitleaksInstalled();
const needsBinary = { skip: haveGitleaks ? false : "gitleaks not installed" };

function withDir(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "secret-guard-"));
  for (const [rel, contents] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, contents);
  }
  return dir;
}

// ---------------------------------------------------------------------------
// Redaction — the property that must hold no matter what gitleaks returns
// ---------------------------------------------------------------------------

// --redact is passed on every invocation, but this is the layer that has to be true even if that
// flag changes behaviour or a future call site omits it. A finding is fed back into a model's
// context and persisted in the run transcript; a scanner that prints the secret becomes the leak.
test("normalizeFindings strips the secret even when gitleaks returns it in plaintext", () => {
  const out = normalizeFindings([
    {
      RuleID: "stripe-access-token",
      Description: "Found a Stripe token",
      Secret: STRIPE,
      Match: `STRIPE = "${STRIPE}"`,
      File: "/x/app.py",
      StartLine: 1,
      EndLine: 1,
      Entropy: 4.75,
      Fingerprint: "/x/app.py:stripe-access-token:1",
    },
  ]);

  assert.equal(out[0].secret, "<redacted>");
  assert.ok(!JSON.stringify(out).includes(STRIPE));
  // Match is dropped entirely: with --redact gitleaks still returns the characters bracketing
  // the secret, which reconstructs part of it.
  assert.equal(out[0].match, undefined);
  assert.equal(out[0].fingerprint, "/x/app.py:stripe-access-token:1");
});

test("marks heuristic rules but not vendor-format rules", () => {
  const out = normalizeFindings([
    { RuleID: "generic-api-key", Secret: "x" },
    { RuleID: "aws-access-token", Secret: "x" },
  ]);
  assert.deepEqual(
    out.map((f) => f.heuristic),
    [true, false]
  );
  assert.deepEqual(summarize(out), {
    total: 2,
    confirmed: 1,
    heuristic: 1,
    byRule: { "generic-api-key": 1, "aws-access-token": 1 },
  });
});

test("normalizeFindings tolerates an empty or missing report", () => {
  assert.deepEqual(normalizeFindings([]), []);
  assert.deepEqual(normalizeFindings(undefined), []);
});

// ---------------------------------------------------------------------------
// Path containment
// ---------------------------------------------------------------------------

// resolveScanPath itself is tested over a real tree of files and symlinks in test/paths.test.mjs.
// The two tests here are the end-to-end half: what gitleaks does with the path it is handed.

// ---------------------------------------------------------------------------
// Real gitleaks runs
// ---------------------------------------------------------------------------

test("finds credentials across languages and config formats", needsBinary, () => {
  const dir = withDir({
    "app.py": `STRIPE = "${STRIPE}"\n`,
    "config/settings.yaml": `aws_access_key_id: ${AWS_KEY}\n`,  // identity-guard:allow test material for the scanner under test
    "deploy/values.json": `{"token": "${SLACK}"}\n`,
  });
  try {
    const { ok, findings } = scanPath(dir);
    assert.ok(ok);
    const rules = findings.map((f) => f.rule).sort();
    assert.ok(rules.includes("stripe-access-token"), rules.join(","));
    assert.ok(rules.includes("aws-access-token"), rules.join(","));
    assert.ok(rules.includes("slack-bot-token"), rules.join(","));
    assert.ok(!JSON.stringify(findings).includes(AWS_KEY));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Verified gap in gitleaks 8.30.1's default rules — this is why extra-rules.toml exists.
test("catches a password embedded in a connection string", needsBinary, () => {
  const dir = withDir({ "config.yaml": `database_url: ${DSN}\n` });
  try {
    const { findings } = scanPath(dir);
    assert.deepEqual(
      findings.map((f) => f.rule),
      ["connection-string-password"]
    );
    assert.ok(!JSON.stringify(findings).includes("sup3rs3cr3tpw"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Values of a generated shape, made at run time. "42" first, so that each has a digit whatever the seed.
const made = (n, seed) => `42${createHash("sha512").update(seed).digest("hex")}`.slice(0, n);
const madeMixed = (n, seed) =>
  `q7${createHash("sha512").update(seed).digest("base64")}${createHash("sha512").update(`${seed}+`).digest("base64")}`
    .replace(/\W/g, "").slice(0, n);
const rulesIn = (content) => {
  const { ok, error, findings } = scanContent(content);
  assert.ok(ok, error);
  return findings.map((f) => f.rule);
};

// Many cases in one scan, since starting gitleaks for each is slow on a small machine. Cases are told apart by
// their lines, with a line between them that no rule reads across. A value is made for one case only.
const BETWEEN = `\n${"#".repeat(200)}\n`;
const lineCount = (text) => text.split("\n").length;
function rulesOfEach(contents) {
  const { ok, error, findings } = scanContent(contents.join(BETWEEN));
  assert.ok(ok, error);
  let line = 1;
  const cases = contents.map((content) => {
    const first = line;
    line += lineCount(content) + 1;
    return { first, last: line - 2, rules: [] };
  });
  for (const f of findings) {
    const at = cases.find((c) => c.first <= f.startLine && f.endLine <= c.last);
    assert.ok(at, `${f.rule} on lines ${f.startLine} to ${f.endLine} is in no case`);
    at.rules.push(f.rule);
  }
  return cases.map((c) => c.rules.sort());
}

// gitleaks tries a rule only where one of its keywords is in the text. In one scan a case could have its keyword
// from another, so that each has its own is asked here.
const KEYWORDS = Object.fromEntries(
  readFileSync(new URL("../gitleaks/extra-rules.toml", import.meta.url), "utf8")
    .split("[[rules]]")
    .map((rule) => [/^id = "(.*)"$/m.exec(rule)?.[1], JSON.parse(/^keywords = (\[.*\])$/m.exec(rule)?.[1] ?? "[]")])
);

// Each case is [content, the rules expected for it]. What differs is listed with its content.
function expectRules(cases, ignored = []) {
  const found = rulesOfEach(cases.map(([content]) => content));
  const wrong = [];
  cases.forEach(([content, expected], i) => {
    const rules = found[i].filter((rule) => !ignored.includes(rule));
    if (rules.join() !== [...expected].sort().join()) wrong.push({ content, expected, rules });
    for (const rule of expected) {
      const keywords = KEYWORDS[rule];
      if (keywords && !keywords.some((k) => content.toLowerCase().includes(k))) wrong.push({ content, rule, without: "a keyword" });
    }
  });
  assert.deepEqual(wrong, []);
}

// A new value at each use.
const maker = (n, seed) => {
  let used = 0;
  return () => made(n, `${seed} ${used++}`);
};

test("reports a generated key given to HMAC or a JWT library", needsBinary, () => {
  const k = maker(40, "signing");
  const places = [
    `createHmac("sha256", "${k()}").update(body)`,
    `createHmac(algorithm, Buffer.from("${k()}", "hex"))`,
    `CryptoJS.HmacSHA256(message, "${k()}")`,
    `hmac.new(b"${k()}", body, hashlib.sha256)`,
    `hmac.new(key=b"${k()}", msg=body)`,
    `OpenSSL::HMAC.hexdigest("SHA256", "${k()}", body)`,
    `OpenSSL::HMAC.digest(OpenSSL::Digest.new("sha256"), "${k()}", body)`,
    `hmac.New(sha256.New, []byte("${k()}"))`,
    `hash_hmac('sha256', $body, '${k()}')`,
    `jwt.sign({ sub: id, org: { id: 1 } }, "${k()}", { expiresIn: "1h" })`,
    `jwt.sign(\n  payload,\n  "${k()}",\n)`,
    `jwt.verify(req.headers["x-token"], '${k()}')`,
    `jwt.encode(payload, "${k()}", algorithm="HS256")`,
    `JWT::encode($payload, '${k()}', 'HS256')`,
    `JWT::decode($token, new Key('${k()}', 'HS256'))`,
    `InMemory::plainText('${k()}')`,
    `token.SignedString([]byte("${k()}"))`,
    `.sign(new TextEncoder().encode("${k()}"))`,
    `Algorithm.HMAC256("${k()}")`,
    `Keys.hmacShaKeyFor(Decoders.BASE64.decode("${k()}"))`,
    `SecretKeySpec("${k()}".toByteArray(), "HmacSHA256")`,
    `Jwts.parser()\n  .setSigningKey("${k()}")`,
    `.signWith(SignatureAlgorithm.HS256, "${k()}")`,
    `new SymmetricSecurityKey(Encoding.UTF8.GetBytes("${k()}"))`,
  ];
  for (const value of [made(16, "short"), madeMixed(24, "mixed"), `prod-secret-${made(20, "part")}`]) {
    places.push(`jwt.sign(payload, "${value}")`);
  }
  expectRules(places.map((place) => [place, ["signing-key"]]));
  const value = k();
  const answer = JSON.stringify(scanContent(`jwt.sign(payload, "${value}")`));
  assert.ok(answer.includes("signing-key") && !answer.includes(value), "the value must not come back");
});

test("reports a generated key passed by name, as one finding", needsBinary, () => {
  const k = maker(40, "by name");
  const calls = [
    (v) => `jwt.encode(payload, key=${v}, algorithm="HS256")`,
    (v) => `jwt.encode({"sub": user}, key = ${v})`,
    (v) => `jwt.decode(token, key=${v}, algorithms=["HS256"])`,
    (v) => `JWT::encode($payload, key: ${v}, alg: 'HS256')`,
    (v) => `hash_hmac('sha256', $body, key: ${v})`,
  ];
  const quoted = calls.flatMap((call) => [() => `"${k()}"`, () => `'${k()}'`].map((v) => call(v())));
  rulesOfEach(quoted).forEach((rules, i) => assert.equal(rules.length, 1, `${quoted[i]}: ${rules}`));
  const others = ['"change-me"', "public_key", 'os.environ["X"]', 'os.environ["JWT_PUBLIC_KEY_2027"]', '"dev-secret-key-123456"'];
  expectRules(calls.flatMap((call) => [[call(`b"${k()}"`), ["signing-key"]], ...others.map((v) => [call(v), []])]));
});

test("reports a generated fallback of an environment variable named for a secret", needsBinary, () => {
  const k = maker(40, "fallback");
  const places = [
    `process.env.JWT_SECRET || "${k()}"`,
    `process.env?.["API_KEY"] ?? '${k()}'`,
    `import.meta.env.VITE_TOKEN || "${k()}"`,
    `os.environ.get("SECRET_KEY", "${k()}")`,
    `os.getenv("SECRET_KEY") or "${k()}"`,
    `os.environ["DB_PASSWORD"] or "${k()}"`,
    `env("SECRET_KEY", default="${k()}")`,
    `ENV.fetch("SECRET_KEY_BASE", "${k()}")`,
    `ENV.fetch("SECRET_KEY_BASE") { "${k()}" }`,
    `ENV["SECRET_KEY_BASE"] || "${k()}"`,
    `getenv('DB_PASSWORD') ?: '${k()}'`,
    `$_ENV['API_TOKEN'] ?? '${k()}'`,
    `System.getenv("JWT_SECRET") ?: "${k()}"`,
    `Environment.GetEnvironmentVariable("JWT_SECRET") ?? "${k()}"`,
    `JWT_SECRET: \${JWT_SECRET:-${k()}}`,
    `getenv("API_TOKEN", "prod-secret-${made(20, "part")}")`,
  ];
  expectRules(places.map((place) => [place, ["env-fallback-secret"]]));
});

test("leaves names, words, paths and other arguments in those places alone", needsBinary, () => {
  const k = maker(40, "elsewhere");
  const places = [
    'jwt.sign(payload, "dev-secret-key-123456")',
    'getenv("JWT_SECRET", "dev-secret-key-123456")',
    'jwt.sign(payload, "change-me-please-2027")',
    'jwt.sign(payload, "only_words_and_no_digit_here")',
    'createHmac("sha256", "buildAgentForProduction2")',
    `jwt.sign(payload, "${"0123456789abcdef".repeat(2)}")`,
    'getenv("TOKEN_MAIL", "a1b2c3d4e5f6a7b8@mail.example9")',
    'getenv("TOKEN_URL", "https://login.x9.test/oauth2/v2/a1b2c3")',
    'getenv("KEY_FILE", "/etc/app2/keys/v1/server9.pem")',
    "getenv(\"API_KEY\", \"${OTHER_KEY_12345678}\")",
    `process.env.BUILD_ID || "${k()}"`,
    `assertEquals(jwt.decode(t), "${k()}")`,
    `.signWith(signer).claim("${k()}")`,
  ];
  // The last is a value of the same kind where it is reported.
  expectRules([...places.map((place) => [place, []]), [`jwt.sign(payload, "${k()}")`, ["signing-key"]]]);
  // Reported by generic-api-key for the name beside it, and not by these rules: a public key, a value that
  // is the next argument of another call, and the message rather than the key of an HMAC.
  const named = [
    `process.env.NEXT_PUBLIC_API_KEY || "${k()}"`,
    `f(process.env.JWT_SECRET, "${k()}")`,
    `hmac.new(key, "${k()}")`,
  ];
  expectRules(named.map((place) => [place, []]), ["generic-api-key"]);
});

test("a fallback is public when the variable's name says so, whatever is in the value", needsBinary, () => {
  const places = {
    "a dot": (name, v) => `process.env.${name} || "${v}"`,
    "a dot after ?": (name, v) => `process.env?.${name} ?? "${v}"`,
    "brackets": (name, v) => `process.env["${name}"] || "${v}"`,
    "PHP's $_ENV": (name, v) => `$_ENV['${name}'] ?? '${v}'`,
    "a second argument": (name, v) => `os.getenv("${name}", "${v}")`,
    "or": (name, v) => `os.getenv("${name}") or "${v}"`,
    "a block": (name, v) => `ENV.fetch("${name}") { "${v}" }`,
    "${:-}": (name, v) => `x: \${${name}:-${v}}`,
    "${-}": (name, v) => `x: \${${name}-${v}}`,
    "${=}": (name, v) => `x: \${${name}=${v}}`,
    "${-} with quotes": (name, v) => `x: \${${name}-"${v}"}`,
  };
  const [long, short] = [maker(30, "long"), maker(20, "short")];
  const values = [() => `public${long()}`, () => `${short()}.public`, long];
  const names = { SESSION_SECRET: ["env-fallback-secret"], NEXT_PUBLIC_API_KEY: [], jwt_public_key: [] };
  const cases = Object.values(places).flatMap((place) =>
    values.flatMap((value) => Object.entries(names).map(([name, rules]) => [place(name, value()), rules]))
  );
  assert.equal(cases.length, 99);
  expectRules(cases, ["generic-api-key"]);
});

// One value, one finding. A vendor's token written in one of those places has a rule of its own.
test("a vendor's token in those places is reported once, and a second secret on the line is kept", needsBinary, () => {
  const tokens = {
    "github-pat": `ghp_${madeMixed(36, "gh")}`,
    "stripe-access-token": STRIPE,
    "aws-access-token": AWS_KEY,
    "slack-bot-token": SLACK,
    "gcp-api-key": `AIza${madeMixed(35, "gcp")}`,
    "npm-access-token": `npm_${madeMixed(36, "npm")}`,
    "shopify-access-token": `shpat_${made(32, "shop")}`,
    "databricks-api-token": `dapi${made(32, "data")}`,
  };
  const both = maker(40, "both");
  expectRules([
    ...Object.entries(tokens).flatMap(([rule, token]) => [
      [`x = process.env.SERVICE_TOKEN || "${token}";`, [rule]],
      [`x = createHmac("sha256", "${token}");`, [rule]],
    ]),
    [`a = "${STRIPE}"; b = jwt.sign(payload, "${made(40, "second")}");`, ["signing-key", "stripe-access-token"]],
    // In both places at once.
    [`.signWith(process.env.JWT_SECRET || "${both()}")`, ["signing-key"]],
    [`.signWith(process.env.STRIPE_TOKEN || "${STRIPE}")`, ["stripe-access-token"]],
    [
      `.signWith(process.env.JWT_SECRET || "${both()}"); process.env.API_KEY || "${made(40, "third")}"`,
      ["env-fallback-secret", "signing-key"],
    ],
    // Before a closing brace, where its own rule does not read it.
    [`STRIPE_KEY: \${STRIPE_KEY:-${STRIPE}}`, ["env-fallback-secret"]],
    [`process.env.DB_SECRET_URL || "${DSN}"`, ["connection-string-password"]],
  ]);
});

// The custom rule must not fire on documentation and templates. A scanner that flags a README
// showing a URI format gets switched off, and then it protects nothing.
test("does not flag connection-string placeholders", needsBinary, () => {
  const dir = withDir({
    "README.md": [
      `postgres://user:${"password"}@localhost:5432/db`,
      "mysql://admin:changeme@host/db",  // identity-guard:allow test material for the scanner under test
      "redis://default:${REDIS_PASSWORD}@cache:6379",  // identity-guard:allow test material for the scanner under test
      "mongodb://user:<your-password>@cluster/db",  // identity-guard:allow test material for the scanner under test
    ].join("\n"),
  });
  try {
    const { findings } = scanPath(dir);
    assert.deepEqual(findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Shaped like generated tokens, and in pieces for the reason given at the top of this file.
const TOKEN_40 = ["q7RkZ2vXw9", "LmT4cYb8Hd", "N3sJf6PgVa", "K5eUx1BtQo"].join("");
const TOKEN_20 = ["w4Zt9KqLx2", "Rv7NcPb3Ym"].join("");
const HEX_32 = ["9f3a7c1e", "5b8d2046", "e7c3f19a", "04bd68f2"].join("");
const linesOf = (rule, lines) => {
  const { ok, findings, error } = scanContent(lines.join("\n\n"));
  assert.ok(ok, error);
  for (const secret of [TOKEN_40, TOKEN_20, HEX_32]) assert.ok(!JSON.stringify(findings).includes(secret));
  return findings.filter((f) => f.rule === rule).map((f) => lines[(f.startLine - 1) / 2]).sort();
};

test("reports a token on its own in a web address", needsBinary, () => {
  const tokens = [
    `git+https://${TOKEN_40}@github.com/o/r.git`,
    `https://${TOKEN_20}@git.example.com:8443/o/r`,
    `http://${HEX_32}@packages.example.com/simple/`,
    `https://${TOKEN_40}:@github.com/o/r.git`,
    // A host held in a variable, as shell, make and CI files write it.
    `https://${TOKEN_40}@\${HOST}/o/r.git`,
    `https://${TOKEN_40}@\${HOST:-git.example.com}:8443/o/r.git`,
    `https://${TOKEN_40}@$GIT_HOST/o/r.git`,
    `https://${TOKEN_40}@$(GIT_HOST)/o/r.git`,
    `https://${TOKEN_40}@{{ git_host }}/o/r.git`,
    `https://${TOKEN_40}@\${{ vars.GIT_HOST }}/o/r.git`,
  ];
  assert.deepEqual(linesOf("url-token", tokens), [...tokens].sort());
});

// Each list is scanned with one token in it, so an empty answer cannot pass for a correct one.
test("a name or a placeholder in a web address is not reported as a token", needsBinary, () => {
  const token = `https://${TOKEN_40}@github.com/o/r.git`;
  const names = [
    "https://git@github.com/o/r.git",
    "https://deploy@example.com/r.git",
    "https://build-agent-prod-us-east-1@example.com/r.git",
    "https://continuous-integration-deploy-user-01@example.com/r.git",
    "https://my-gcp-project-123456@example.com/r.git",
    "https://nightly-build-20270101093000@example.com/r.git",
    "https://john.smith1985%40example.com@example.com/r.git",
    "https://YOUR_PERSONAL_ACCESS_TOKEN@github.com/o/r.git",
    "https://yourPersonalAccessToken@github.com/o/r.git",
    "https://${TOKEN_FOR_THE_DEPLOY_JOB}@github.com/o/r.git",
    "https://$(TOKEN_FOR_THE_DEPLOY_JOB)@github.com/o/r.git",
    "https://<your-personal-access-token>@github.com/o/r.git",
    // One character short of the floor.
    `https://${TOKEN_20.slice(1)}@github.com/o/r.git`,
    // Not a user name: an "@" later in the address.
    `https://example.com/${TOKEN_40}@1.2.3`,
    // A login name and a storage container.
    `ssh://${HEX_32}@example.com/r.git`,
    `abfss://${HEX_32}@account.dfs.core.windows.net/data`,
  ];
  assert.deepEqual(linesOf("url-token", [...names, token]), [token]);
});

test("an address with a token, written where a secret goes, is one finding, and so is a fallback in an address", needsBinary, () => {
  const token = createHash("sha256").update("secret-guard test fixture: address").digest("hex").slice(0, 40);
  const address = `https://${token}@git.example.com/org/repo`;
  const cases = [
    [`const repo = process.env.REPO_TOKEN || "${address}";`, "url-token"],
    [`const repo = process.env.REPO_SECRET ?? "git+${address}";`, "url-token"],
    [`repo = os.environ.get("REPO_SECRET", "${address}")`, "url-token"],
    [`REPO=\${REPO_SECRET:-${address}}`, "url-token"],
    [`const s = jwt.sign(payload, "${address}");`, "url-token"],
  ];
  // Joined here: written whole, it is a finding in this file.
  cases.push([["git clone https:", "", `\${GIT_TOKEN:-${token}}@git.example.com`, "org", "repo"].join("/"), "connection-string-password"]);
  // Beside an address and not in it, a fallback is a finding of its own.
  const both = `${cases.at(-1)[0]} # \${OTHER_SECRET:-${createHash("sha256").update("another").digest("hex").slice(0, 40)}}`;
  expectRules([...cases.map(([line, rule]) => [line, [rule]]), [both, ["connection-string-password", "env-fallback-secret"]]]);
});

// A format with a rule of its own is left to that rule, so one token is one finding. Held for each
// format, because the other rule has to report it in this place. npm's is reported by url-token.
test("a vendor's token in a web address is one finding, from the vendor's rule where it has one", needsBinary, () => {
  const body = (n) => (TOKEN_40 + TOKEN_20 + TOKEN_40).slice(0, n);
  const expected = {
    ["ghp" + "_" + body(36)]: "github-pat",
    ["gho" + "_" + body(36)]: "github-oauth",
    ["ghu" + "_" + body(36)]: "github-app-token",
    ["ghs" + "_" + body(36)]: "github-app-token",
    ["ghr" + "_" + body(36)]: "github-refresh-token",
    ["github" + "_pat_" + body(82)]: "github-fine-grained-pat",
    ["glpat" + "-" + body(20)]: "gitlab-pat",
    ["gldt" + "-" + body(20)]: "gitlab-deploy-token",
    ["glcbt" + "-64_" + body(20)]: "gitlab-cicd-job-token",
    ["npm" + "_" + body(36)]: "url-token",
  };
  expectRules(
    Object.entries(expected).flatMap(([token, rule]) => ["", ":"].map((end) => [`https://${token}${end}@example.com/o/r.git`, [rule]]))
  );
});

// A Sentry DSN's key is public: it is shipped in web pages. The same value in another address is a token,
// and API and download addresses end in a number too.
test("a Sentry DSN is not reported, and its key in any other address is", needsBinary, () => {
  const at = (rest) => `https://${HEX_32}@${rest}`;
  const dsns = ["o1.ingest.sentry.io/4501", "sentry.io/12", "errors.example.com/3", "errors.example.com:9000/3/", "tools.example.com/sentry/2", "sentry.example.com:9000/sub/2", "sentry-eu.example.com/a/b/2", "sentry/sub/2", "eu.sentry.example.com/sub/2"].map(at);
  const others = [
    "example.com/o/r.git",
    "gitlab.example.com/api/v4/projects/1234",
    "packages.example.com/download/2",
    "sentry.example.com/o/r.git",
    "notsentry.example.com/download/2",
    "sentryfiles.example.com/download/2",
    "sentry2.example.com/download/2",
    "example.com/sentry.io/2",
    "tools.example.com/sentry/api/2",
    "tools.example.com/my-sentry/2",
    "tools.example.com/a/sentry/2",
  ].map(at);
  assert.deepEqual(linesOf("url-token", [...dsns, ...others]), [...others].sort());
});

// gitleaks given a path whose last component is a symlink to a directory scans nothing and reports
// clean (gitleaks 8.30.1, verified directly). Before resolveScanPath returned real paths, a
// SCAN_ROOT reached through a symlink -- /tmp on macOS is one -- handed gitleaks exactly that path
// for a scan of ".", and every such scan came back clean whatever the tree held.
test("a scan root reached through a symlink is still scanned", needsBinary, () => {
  const dir = withDir({ "app.py": `STRIPE = "${STRIPE}"\n` });
  const link = `${dir}-link`;
  symlinkSync(dir, link);
  try {
    const { ok, findings } = scanPath(resolveScanPath(".", link));
    assert.ok(ok);
    assert.deepEqual(
      findings.map((f) => f.rule),
      ["stripe-access-token"]
    );
  } finally {
    rmSync(link, { force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

// resolveScanPath bounds the path the caller names; this pins the other half, that gitleaks does
// not follow a symlink out of the tree while it walks it. It does not by default, and
// --follow-symlinks would change that: a link to ~/.aws in a scanned project would put another
// directory's credentials in the report.
test("does not follow a symlink out of the scanned tree", needsBinary, () => {
  const outside = withDir({ "creds.txt": `STRIPE = "${STRIPE}"\n`, "dir/more.txt": `STRIPE = "${STRIPE}"\n` });
  const dir = withDir({ "app.py": "x = 1\n" });
  symlinkSync(path.join(outside, "creds.txt"), path.join(dir, "linked.txt"));
  symlinkSync(path.join(outside, "dir"), path.join(dir, "linked-dir"));
  try {
    assert.equal(scanPath(outside).findings.length, 2, "the planted secrets must be detectable");
    const { ok, findings } = scanPath(dir);
    assert.ok(ok);
    assert.deepEqual(findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

// scanPath is also used as a library, by callers that have not been through resolveScanPath: the
// commit hook's validator hands it whatever directory it was given. Measured on f8b2a04, a link to
// a directory that held a credential came back { ok: true, findings: [] }, and so did a link to a
// link, a relative link, and the link written with a trailing slash; the same directory by its real
// path gave the finding. scanPath now reads the real path itself.
test("a link to a directory is scanned as the directory it points at", needsBinary, () => {
  const dir = realpathSync(withDir({ "app.py": `STRIPE = "${STRIPE}"\n`, "sub/more.py": `STRIPE = "${STRIPE}"\n` }));
  const base = realpathSync(mkdtempSync(path.join(tmpdir(), "secret-guard-links-")));
  symlinkSync(dir, path.join(base, "link"));
  symlinkSync(path.join(base, "link"), path.join(base, "link-to-link"));
  symlinkSync(path.relative(base, dir), path.join(base, "relative-link"));
  const byFile = (findings) => [...findings].sort((a, b) => a.file.localeCompare(b.file));
  try {
    const direct = scanPath(dir);
    assert.ok(direct.ok, direct.error);
    assert.deepEqual(byFile(direct.findings).map((f) => f.file), [path.join(dir, "app.py"), path.join(dir, "sub", "more.py")]);
    for (const name of ["link", "link/", "link-to-link", "relative-link"]) {
      const linked = scanPath(`${base}/${name}`);
      assert.ok(linked.ok, `${name}: ${linked.error}`);
      // The same findings in every part, so under the real path and with its fingerprints.
      assert.deepEqual(byFile(linked.findings), byFile(direct.findings), name);
    }
    // So the directory's own .gitleaksignore means the same through a link as it does directly.
    const ignored = direct.findings.find((f) => f.file === path.join(dir, "app.py"));
    writeFileSync(path.join(dir, ".gitleaksignore"), ignored.fingerprint + "\n");
    for (const target of [dir, path.join(base, "link")]) {
      assert.deepEqual(scanPath(target).findings.map((f) => f.file), [path.join(dir, "sub", "more.py")], target);
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

// The same for a link to one file: gitleaks reads nothing through it and reports clean.
test("a link to a file is scanned as the file it points at, and a link to nothing is an error", needsBinary, () => {
  const dir = realpathSync(withDir({ "real/app.py": `STRIPE = "${STRIPE}"\n` }));
  symlinkSync(path.join(dir, "real", "app.py"), path.join(dir, "linked.py"));
  symlinkSync(path.join(dir, "nowhere"), path.join(dir, "dangling"));
  try {
    const linked = scanPath(path.join(dir, "linked.py"));
    assert.ok(linked.ok, linked.error);
    assert.deepEqual(
      linked.findings.map((f) => [f.rule, f.file]),
      [["stripe-access-token", path.join(dir, "real", "app.py")]]
    );
    const dangling = scanPath(path.join(dir, "dangling"));
    assert.equal(dangling.ok, false, "nothing was read, and that is not a clean scan");
    assert.match(dangling.error, /dangling is not there, so nothing was scanned/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a clean tree reports no findings", needsBinary, () => {
  const dir = withDir({ "app.py": "import os\nKEY = os.environ['API_KEY']\n" });
  try {
    const { ok, findings } = scanPath(dir);
    assert.ok(ok);
    assert.deepEqual(findings, []);
    assert.equal(summarize(findings).total, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The whole point of scan_content: catch it before the bytes land anywhere.
test("scan_content finds a secret in a string that was never written to disk", needsBinary, () => {
  const { ok, findings } = scanContent(`STRIPE = "${STRIPE}"\n`, { pathLabel: "app.py" });
  assert.ok(ok);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].file, "app.py");
  assert.equal(findings[0].secret, "<redacted>");
  assert.ok(!JSON.stringify(findings).includes(STRIPE));
});

test("scan_content passes clean content", needsBinary, () => {
  const { findings } = scanContent("KEY = os.environ['API_KEY']\n");
  assert.deepEqual(findings, []);
});

// A project's own allowlist has to be honoured, or every confirmed false positive keeps failing
// the gate and the gate gets removed. gitleaks resolves .gitleaksignore relative to "." by
// default, which is this server's cwd, not the scanned project.
test("honours the scanned project's .gitleaksignore", needsBinary, () => {
  const dir = withDir({ "app.py": `STRIPE = "${STRIPE}"\n` });
  try {
    const before = scanPath(dir).findings;
    assert.equal(before.length, 1);

    writeFileSync(path.join(dir, ".gitleaksignore"), before[0].fingerprint + "\n");
    assert.deepEqual(scanPath(dir).findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A suppressed finding produces no output at all — the scan just passes. That silence is what
// made allowlisting attractive as a way to hide a real finding instead of fixing it: a measured
// agent run, blocked from committing a credential in a Kubernetes Secret, wrote the fingerprint
// into .gitleaksignore and the commit went through. Reporting the count makes the bypass visible.
test("reports what a project has suppressed", needsBinary, () => {
  const dir = withDir({ "app.py": `STRIPE = "${STRIPE}"\n` });
  try {
    assert.deepEqual(readSuppressions(dir), []);

    const fp = scanPath(dir).findings[0].fingerprint;
    writeFileSync(path.join(dir, ".gitleaksignore"), `# reviewed: test fixture\n${fp}\n`);

    assert.deepEqual(scanPath(dir).findings, [], "the finding should now be suppressed");
    assert.deepEqual(readSuppressions(dir), [fp], "but the suppression must still be visible");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A finding in content has no file, so its fingerprint is ":<rule>:<line>", and gitleaks reads the
// .gitleaksignore of the directory it is started in. Through v1.0.3 that was the caller's
// directory: measured on 71f608c, a project whose ignore file held that one line got no finding
// from scanContent for any content with that rule on that line, which is the check that runs before
// a file is written. gitleaks is started beside its config now, so the caller's ignore file is not
// read. Nothing said so, and nothing held it.
test("a .gitleaksignore where the caller is does not silence scan_content", needsBinary, () => {
  const content = `DATABASE_URL = "${DSN}"\n`;
  const found = scanContent(content);
  assert.ok(found.ok, found.error);
  assert.deepEqual(found.findings.map((f) => f.fingerprint), [":connection-string-password:1"], "no file in the fingerprint");

  const dir = realpathSync(withDir({ "app.py": content }));
  const was = process.cwd();
  try {
    const inFile = scanPath(dir).findings;
    assert.equal(inFile.length, 1);
    writeFileSync(path.join(dir, ".gitleaksignore"), `${found.findings[0].fingerprint}\n${inFile[0].fingerprint}\n`);
    process.chdir(dir);
    for (const options of [undefined, { pathLabel: "app.py" }]) {
      const again = scanContent(content, options);
      assert.ok(again.ok, again.error);
      assert.deepEqual(again.findings.map((f) => f.rule), ["connection-string-password"], JSON.stringify(options));
    }
    // The file is read and does what it is for: the same bytes, as a file of that project.
    assert.deepEqual(scanPath(dir), { ok: true, findings: [] });
  } finally {
    process.chdir(was);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("readSuppressions ignores comments and blank lines, and tolerates no file", () => {
  const dir = withDir({ ".gitleaksignore": "# why\n\n  a/b.py:rule:1  \n\n# more\nc/d.py:rule:2\n" });
  try {
    assert.deepEqual(readSuppressions(dir), ["a/b.py:rule:1", "c/d.py:rule:2"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.deepEqual(readSuppressions("/nonexistent/secret-guard/path"), []);
});

test("SUPPRESSION_FILES names every file that can switch the scanner off", () => {
  assert.ok(SUPPRESSION_FILES.includes(".gitleaksignore"));
  assert.ok(SUPPRESSION_FILES.includes(".gitleaks.toml"));
});
