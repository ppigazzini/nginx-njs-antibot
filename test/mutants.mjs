/*
 * Grades the suites, not the module.
 *
 *   node test/mutants.mjs [module]
 *
 * Each entry below is a defect, the suite that must notice it and, where one
 * is named, the test in it that must fail. The runner writes the mutated
 * module to a temporary directory with the wasm beside it, runs that suite
 * against it with the TAP reporter, and counts the mutation caught only when
 * the suite reports a failed test, and the named one where there is one. A
 * suite that exits non-zero with no failed test crashed: the mutation broke
 * loading, not a property. A crash, a timeout, a survivor, a named test that
 * passed and a lost anchor each fail the run, and are reported apart.
 *
 * A test that cannot fail is worth nothing. This is what measures that.
 *
 * The list is fixed. A generated set has a different survivor list on every
 * run, which fails at random and teaches nothing.
 *
 * Four defects are left out because the suite that catches them is the
 * nginx lane in CI, which needs a server: dropping the nosniff header,
 * dropping the no-store header, checking a value with an anchored pattern,
 * whose $ only njs lets match before a final newline, and splitting the page
 * template with a regular expression at the top level, which costs a request
 * 8 ms under the njs engine and nothing in node.
 */

import fs from 'fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const MODULE = process.argv[2] || path.join(ROOT, 'dist', 'antibot.js');
const WASM = path.join(path.dirname(MODULE), 'pow_solver.wasm');

for (const f of [MODULE, WASM]) {
    if (!fs.existsSync(f)) {
        console.error(f + ' not found. This runs against a build; run ./build.sh first.\n' +
                      'usage: node test/mutants.mjs [module]');
        process.exit(2);
    }
}

const SUITES = {
    solver: 'test/solver.test.mjs',
    module: 'test/module.test.mjs',
    fuzz:   'test/module-fuzz.mjs',
};

const MUTANTS = [
    ['accept only the current slot', 'module',
     [['if (parsed.slot !== slot && parsed.slot !== slot - 1) {',
       'if (parsed.slot !== slot) {']]],
    /* The second edit verifies an older cookie against its own slot's
       challenge, so a cookie solved two slots back passes and one relabelled
       there still fails on its nonce. */
    ['accept two slots back', 'module',
     [['if (parsed.slot !== slot && parsed.slot !== slot - 1) {',
       'if (parsed.slot !== slot && parsed.slot !== slot - 1 && parsed.slot !== slot - 2) {'],
      ['challenge_previous = expected_challenge(key, slot - 1);',
       'challenge_previous = expected_challenge(key, parsed.slot);']]],
    ['verification always passes', 'module',
     [['        if (!pow_valid(challenge, parsed.nonce)) {',
       '        if (false) {']]],
    /* The fuzzer's accept pass must still notice a gate that takes anything,
       now that it verifies against the slot the cookie carries rather than
       the current one. Widening which slots are accepted is not listed here:
       the fuzzer would need a random nonce to land valid, which happens about
       a fifth of a time per run. The module suite kills that one. */
    ['verification always passes, seen by the fuzzer', 'fuzz',
     [['        if (!pow_valid(challenge, parsed.nonce)) {',
       '        if (false) {']]],
    ['difficulty ignores the remainder bits', 'solver',
     [['    if (remainder && (parseInt(hex[full_nibbles], 16) >> (4 - remainder)) !== 0) {',
       '    if (false) {']]],
    ['identity is not clipped', 'module',
     [['    return text.length > IDENTITY_FIELD_MAX',
       '    return false && text.length > IDENTITY_FIELD_MAX']]],
    ['IPv6 is not aggregated to a /64', 'module',
     [['    return groups.slice(0, 4).join(":") + "::/64";',
       '    return groups.join(":");']]],
    ['only one cookie candidate', 'module',
     [['const MAX_COOKIE_CANDIDATES = 4;',
       'const MAX_COOKIE_CANDIDATES = 1;']]],
    ['the site name is not escaped', 'module',
     [['function escape_html(text) {',
       'function escape_html(text) { return text; ']]],
    ['the challenge log level is ignored', 'module',
     [['function log_challenge(r, message) {',
       'function log_challenge(r, message) { r.log(message); return; ']]],
    ['the secret length is unchecked', 'fuzz',
     [['    return SECRET.length >= 32;',
       '    return true;']]],
    ['the counters do not count an acceptance', 'module',
     [['        count("accepted");', '        ;']]],
    ['the counters do not count a challenge', 'module',
     [['    count("challenges");', '    ;']]],
    /* The guard is removed as well as the throw added: inside the try the
       module absorbs it, which is the behaviour, not a defect. */
    ['counting a full zone refuses the request', 'module',
     [[`    try {
        dict.incr(name, 1, 0);
    } catch (err) {
        // The zone is full or the wrong type. The gate does not depend on it.
    }`,
       `    dict.incr(name, 1, 0);
    throw new Error("the zone is full");`]]],
    ['the logged field is not encoded', 'module',
     [['                  " uri=" + log_field(r.variables.request_uri));',
       '                  " uri=" + r.variables.request_uri);']]],
    ['the log line names the internal location', 'module',
     [['                  " uri=" + log_field(r.variables.request_uri));',
       '                  " uri=" + log_field(r.uri));']]],
    ['POW_BITS is not clamped', 'module',
     [['        b = POW_BITS_MAX;', '        ;']]],
    ['Accept-Language is not clipped', 'module',
     [['    const lang = clip(r.headersIn["Accept-Language"] || "");',
       '    const lang = r.headersIn["Accept-Language"] || "";']]],
    ['a number is read with Number()', 'module',
     [['made_of(raw, /[^0-9]/, 1, 15) ? Number(raw) : NaN', 'Number(raw)']]],
    ['the well-known prefix shares a /64', 'module',
     [['    const embedded = embedded_ipv4(groups);', '    const embedded = null;']]],
    ['the local-use prefix shares a /64', 'module',
     [['    if (groups[0] === "64" && groups[1] === "ff9b" && groups[2] === "1") {',
       '    if (false) {']]],
    ['Teredo clients share a /64', 'module',
     [['    if (groups[0] === "2001" && groups[1] === "0") {', '    if (false) {']]],
    ['a nonce at the cap is accepted', 'module',
     [['    if (Number(nonce) >= POW_MAX_ITERATIONS) {',
       '    if (Number(nonce) > POW_MAX_ITERATIONS) {']]],
    ['a report is not validated', 'module',
     [['    if ((solver !== "wasm" && solver !== "js") || !is_decimal(ms, 10)) {',
       '    if (false) {']]],
    ['a slow solve is not counted', 'module',
     [['        count("solved_slow");', '        ;']]],
    ['the page sends no report', 'module',
     [['navigator.sendBeacon(\\"', 'String(\\"']]],
    ['a warning is written once per zone, whatever it says', 'module',
     [['if (dict.get(CONFIG_WARNED_KEY) === digest) {',
       'if (dict.get(CONFIG_WARNED_KEY) !== undefined) {']]],
    ['the logged URI is not clipped', 'module',
     [['    const s = clip(String(text));', '    const s = String(text);']]],
    ['the workers skip every other block', 'module',
     [['stride=B*lanes,', 'stride=B*lanes*2,']]],
    ['the report path may name another host', 'module',
     [['v.charAt(0) === "/" && v.charAt(1) !== "/"', 'v.charAt(0) === "/"']]],
    /* This carries a second edit that removes the check which would
       otherwise absorb the first, so the suite has to notice the behaviour
       rather than the validation. */
    ['cookie lifetime below the window, unchecked', 'module',
     [['const COOKIE_TTL = null;', 'const COOKIE_TTL = 1;'],
      ['return v < floor ? "is below twice WINDOW_SIZE=" + floor : null;',
       'return null;']]],
    ['status names one engine whatever runs', 'module',
     [['return (typeof njs.dump === "function" ? "njs" : "QuickJS") + " " + njs.version;',
       'return "njs " + njs.version;']]],
    ['the challenge omits the slot', 'module',
     [['    return hmac_sha256_hex(SECRET, key + ":" + slot);',
       '    return hmac_sha256_hex(SECRET, key + ":");']],
     'a cookie is bound to its slot and its identity'],
    ['the identity omits the User-Agent', 'module',
     [['    const ua = clip(r.headersIn["User-Agent"] || "");', '    const ua = "";']],
     'a cookie is bound to its slot and its identity'],
    ['the identity omits the Accept-Language', 'module',
     [['    const lang = clip(r.headersIn["Accept-Language"] || "");', '    const lang = "";']],
     'a cookie is bound to its slot and its identity'],
    ['a secret of one character is accepted', 'module',
     [['    return SECRET.length >= 32;', '    return SECRET.length >= 1;']],
     'a secret shorter than 32 characters is refused'],
    ['a backslash reaches the log unencoded', 'module',
     [['        if (c >= 0x20 && c < 0x7f && c !== 0x5c) {', '        if (c >= 0x20 && c < 0x7f) {']],
     'the log line survives a URI with a newline'],
    ['the challenge omits the slot', 'fuzz',
     [['    return hmac_sha256_hex(SECRET, key + ":" + slot);',
       '    return hmac_sha256_hex(SECRET, key + ":");']],
     'the challenge is the documented HMAC and changes with the slot'],
    ['the identity omits the User-Agent', 'fuzz',
     [['    const ua = clip(r.headersIn["User-Agent"] || "");', '    const ua = "";']],
     'the challenge is the documented HMAC and changes with the slot'],
    ['the identity omits the Accept-Language', 'fuzz',
     [['    const lang = clip(r.headersIn["Accept-Language"] || "");', '    const lang = "";']],
     'the challenge is the documented HMAC and changes with the slot'],
    ['a rejected setting reaches the log raw', 'module',
     [['        rejected.push(log_field(candidates[i][0]) + " " + why);',
       '        rejected.push(candidates[i][0] + " " + why);']],
     'a configuration warning is written once per set, not per request'],
    ['a clean load keeps the digest', 'module',
     [['                    dict.delete(CONFIG_WARNED_KEY);',
       '                    dict.get(CONFIG_WARNED_KEY);']],
     'a configuration warning is written once per set, not per request'],
    ['a context reports its configuration each time', 'module',
     [['    config_reported = true;', '']],
     'a configuration warning is written once per set, not per request'],
    ['a code point above U+FFFF is logged as one', 'module',
     [['            out += "\\\\u" + (0xd800 + (v >> 10)).toString(16) +\n' +
       '                   "\\\\u" + (0xdc00 + (v & 0x3ff)).toString(16);',
       '            out += "\\\\u" + ("000" + c.toString(16)).slice(-4);']],
     'the log line survives a URI with a newline'],
    ['the second half of a pair is logged again', 'module',
     [['                i++;\n', '']],
     'the log line survives a URI with a newline'],
    ['report() decodes the whole query string', 'module',
     [['    const solver = r.variables.arg_solver;', '    const solver = r.args.solver;'],
      ['    const ms = r.variables.arg_ms;', '    const ms = r.args.ms;']],
     'the counters report what the module did'],
    ['the page never stops after refused solves', 'module',
     [['if(solves().length>=2){refused();return;}', '']],
     'the page stops after two refused solves'],
    ['the page records no solve', 'module',
     [['done=solves();done.push(Date.now());remember(done);', '']],
     'the page stops after two refused solves'],
    ['the retry keeps the refused solves', 'module',
     [['b.onclick=function(){remember([]);location.reload();};',
       'b.onclick=function(){location.reload();};']],
     'the page stops after two refused solves'],
    ['the page announces every progress message', 'module',
     [['if(sayEl&&Math.floor(pct/25)>step){', 'if(sayEl){']],
     'the page solves in a browser-shaped environment'],
    ['a refused module leaves its workers running', 'module',
     [['workers=[];progress=[];dead=0;', '']],
     'the page solves in a browser-shaped environment'],
    ['the spinner turns after a failure', 'module',
     [['if(spinEl){spinEl.hidden=true;}', '']],
     'a cookie the browser refuses reports a failure'],
    ['the dark scheme keeps the light error colour', 'module',
     [['--err:#f87171', '--err:#b91c1c']],
     "the page's messages are readable and announced"],
    ['the window floor is a minute', 'module',
     [['const WINDOW_SIZE_MIN = 300;', 'const WINDOW_SIZE_MIN = 60;']],
     'settings are read from the environment'],
    ['the translation prefix setting is ignored', 'module',
     [['.concat(parse_translation_prefixes(TRANSLATION_PREFIX_EFFECTIVE));', ';']],
     'an address under a translation prefix is its IPv4 client'],
    ['bits 64 to 71 are read as an octet', 'module',
     [['                if (i !== 8) {', '                if (true) {']],
     'an address under a translation prefix is its IPv4 client'],
    ['a prefix is matched on all but its last byte', 'module',
     [['while (i < prefix.length && bytes[i] === prefix[i]) {',
       'while (i < prefix.length - 1 && bytes[i] === prefix[i]) {'],
      ['        if (i === prefix.length) {', '        if (i >= prefix.length - 1) {'],
      ['            for (; octets.length < 4; i++) {',
       '            for (i = prefix.length; octets.length < 4; i++) {']],
     'an address under a translation prefix is its IPv4 client'],
    ['a prefix may set bits past its length', 'module',
     [['                return "entry " + (e + 1) + " sets bits past its length";',
       '                break;']],
     'an address under a translation prefix is its IPv4 client'],
];

const base = fs.readFileSync(MODULE, 'utf8');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'antibot-mutants-'));
fs.copyFileSync(WASM, path.join(dir, 'pow_solver.wasm'));
const env = { ...process.env };
if (!env.ANTIBOT_SECRET || env.ANTIBOT_SECRET.length < 32) {
    env.ANTIBOT_SECRET = '0'.repeat(64);
}

/* The top-level tests a TAP run reports as failed. */
const failedTests = (output) => {
    const names = [];
    for (const line of output.split('\n')) {
        const m = /^not ok \d+ - (.+)$/.exec(line);
        if (m) names.push(m[1]);
    }
    return names;
};

const WIDTH = Math.max(...MUTANTS.map(([name]) => name.length)) + 2;
const tally = { caught: 0, survived: 0, crashed: 0, missed: 0, lost: 0 };
let seq = 0;
for (const [name, suite, edits, named] of MUTANTS) {
    const label = name.padEnd(WIDTH);
    let text = base, lost = null;
    for (const [find, replace] of edits) {
        const hits = text.split(find).length - 1;
        if (hits !== 1) { lost = find + ' (' + hits + ' matches)'; break; }
        text = text.replace(find, replace);
    }
    if (lost) {
        tally.lost++;
        console.log('  ANCHOR   ' + label + lost);
        continue;
    }
    const file = path.join(dir, 'm' + (seq++) + '.js');
    fs.writeFileSync(file, text);
    let failed = null;
    try {
        execFileSync('node', ['--test-reporter=tap', SUITES[suite], file],
                     { cwd: ROOT, env, stdio: 'pipe', timeout: 900000 });
    } catch (err) {
        if (err.code === 'ETIMEDOUT' || err.signal) {
            tally.crashed++;
            console.log('  TIMEOUT  ' + label + SUITES[suite] + ' did not finish');
            continue;
        }
        failed = failedTests(String(err.stdout || ''));
        if (failed.length === 0) {
            tally.crashed++;
            console.log('  CRASHED  ' + label + SUITES[suite] + ' exited ' + err.status +
                        ' with no failed test');
            continue;
        }
    }
    if (failed === null) {
        tally.survived++;
        console.log('  SURVIVED ' + label + SUITES[suite] + ' passed against it');
    } else if (named && failed.indexOf(named) === -1) {
        tally.missed++;
        console.log('  MISSED   ' + label + '"' + named + '" passed; failed: ' + failed.join('; '));
    } else {
        tally.caught++;
        console.log('  killed   ' + label + 'by ' + (named || failed.join('; ')));
    }
}

fs.rmSync(dir, { recursive: true, force: true });
console.log('\n' + MUTANTS.length + ' mutations: ' + tally.caught + ' caught, ' +
            tally.survived + ' survived, ' + tally.missed + ' missed by their test, ' +
            tally.crashed + ' crashed or timed out, ' + tally.lost + ' anchors lost');
process.exit(tally.caught === MUTANTS.length ? 0 : 1);
