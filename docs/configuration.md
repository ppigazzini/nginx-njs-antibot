# Configuration

Each setting is read from an `ANTIBOT_` environment variable where nginx
exports one with
[`env`](https://nginx.org/en/docs/ngx_core_module.html#env), and falls back to
the constant at the top of `src/antibot.js` otherwise. One built `antibot.js`
therefore runs unmodified on any site, and an upgrade replaces the file rather
than merging an edit into it.

```nginx
env ANTIBOT_SECRET;
env ANTIBOT_POW_BITS;
```

An unset or empty variable is absent, not a value. Five of these settings
must match on every host serving the site;
[installation](installation.md) says which and why.

A variable reaches the module from the environment the nginx master process
started in. A reload keeps the values the master started with, so a new value
takes a stop and a start; `test/nginx/check.sh` asserts it under each nginx
and njs CI runs. The `env NAME=value;` form differs between versions: nginx
1.24.0 with njs 0.8.2 ignored it on a reload and on a start, and nginx 1.28.3
with njs 0.9.4 applied it on a reload. Set values in the environment.

## Contract

`check(r)` returns 204 when the request carries a valid cookie and 401 when it
does not. `serve_challenge(r)` returns the challenge page with status 200.
`report(r)` takes the solver path and the wait the page sends after it solves,
and returns 204, or 400 for anything else. `status(r)` returns the counters.
The module keeps no state a request can reach and no rate limit
([decisions](decisions.md#the-solvers)).

A challenged client therefore receives 200 with the page in the body, because
`error_page 401 = /__antibot_challenge` takes the status from the location it
sends the request to. A browser renders the page either way. A health check
reading the status line sees the same 200 whether the deployment is serving
its site or challenging every visitor, so give the check a cookie, or have it
assert on the body.

The challenge is the lowercase hex HMAC-SHA256, keyed with `ANTIBOT_SECRET`,
of the client's identity key, a colon and the current slot in decimal, where
the slot is the Unix time in seconds divided by `WINDOW_SIZE`, rounded down;
[security model](security.md#identity) defines the identity key. The client
passes by finding a nonce such that

```
SHA-256(challenge || ":" || decimal(nonce))
```

begins with `POW_BITS` zero bits, then stores `<slot>.<nonce>` in a cookie. A
cookie is valid for its own slot and the one after it, so it lasts between
`WINDOW_SIZE` and twice `WINDOW_SIZE`.

## Constants

| Setting | Environment | Default | Meaning |
|---|---|---|---|
| `SECRET` | `ANTIBOT_SECRET` | none | HMAC key, at least 32 characters |
| `POW_BITS` | `ANTIBOT_POW_BITS` | 22 | difficulty, in leading zero bits, at least 1 |
| `WINDOW_SIZE` | `ANTIBOT_WINDOW_SIZE` | 21600 | length of one time slot in seconds, 300 to 2592000 |
| `COOKIE_TTL` | `ANTIBOT_COOKIE_TTL` | twice `WINDOW_SIZE` | cookie lifetime in the browser in seconds; at least twice `WINDOW_SIZE` |
| `COOKIE_NAME` | `ANTIBOT_COOKIE_NAME` | `__Host-antibot-ac` | cookie name |
| `SITE_NAME` | `ANTIBOT_SITE_NAME` | `""` | heading on the challenge page; empty means none |
| `CHALLENGE_LOG_LEVEL` | `ANTIBOT_CHALLENGE_LOG_LEVEL` | `info` | level the challenge and report lines are written at: `off`, `info`, `warn` or `error` |
| `REPORT_PATH` | `ANTIBOT_REPORT_PATH` | `/__antibot_report` | where the page sends its solve report; a path on the site's origin |
| `TRANSLATION_PREFIX` | `ANTIBOT_TRANSLATION_PREFIX` | none | the translation prefixes under which nginx sees IPv4 clients, separated by commas, such as `2001:db8:64::/96`; [security model](security.md#identity) |
| `POW_BITS_MAX` | source only | 32 | ceiling; `POW_BITS` is clamped to it |
| `POW_EFFORT_FACTOR` | source only | 64 | work cap before a client gives up |
| `IDENTITY_FIELD_MAX` | source only | 256 | characters of each identity component compared |
| `MAX_COOKIE_CANDIDATES` | source only | 4 | cookies under the name that are verified |
| `SLOW_SOLVE_SECONDS` | source only | 10 | wait above which a solve report counts as slow |

Changing `COOKIE_NAME` invalidates existing cookies and challenges every
visitor once. `SITE_NAME` is HTML-escaped before insertion.

Every setting except `SITE_NAME` is checked. Its value is the first valid one
among the environment, the constant in `src/antibot.js`, and a built-in value
equal to the default in the table. A value is valid by the characters it
holds: a number is decimal digits and nothing else, so whitespace, a sign, a
fraction, an exponent, a hexadecimal prefix and a trailing newline are
invalid, and a cookie name or a report path holds only the characters its
form allows. A report path begins with exactly one `/`. `POW_BITS` above
`POW_BITS_MAX` is clamped to it. Each value passed over is reported in the
error log with the rule it breaks and the value used instead, written as
`NAME=value`, cut to 256 characters and encoded as a URI is
([logging](#logging)). The shared zone records which warnings were written,
so each set is written once, a reload that brings a different set writes
that one, and a load with none removes the record, so a set that comes back
later is written again. With no zone, the warnings are written on every
request under the njs engine and once per context under QuickJS. A cookie
name without the `__Host-` prefix is kept and reported, because it gives up
the guarantee that a host holds only one cookie under the name.

`IDENTITY_FIELD_MAX` and `MAX_COOKIE_CANDIDATES` bound the work one request
can ask for. A browser sends one cookie under the name, because the `__Host-`
prefix forces `Path=/` and a host cannot then hold two.

## Difficulty

Each bit doubles the work. Mean solve time with the SIMD solver, from its
summed rate over one, two and four workers in headless Chromium 156 on the
Intel i7-3770K, 4 cores and 8 threads, where the page runs four workers
([worker pool](design.md#the-worker-pool)):

| Bits | 1 worker | 2 workers | 4 workers |
|---|---|---|---|
| 22 | 0.5s | 0.2s | 0.1s |
| 24 | 1.9s | 1.0s | 0.6s |
| 26 | 7.7s | 3.9s | 2.4s |
| 28 | 30.9s | 15.6s | 9.4s |

The pure-JS fallback takes 2.3x the SIMD solver's time on one worker and 2.6x
on four. With the JIT off, Chromium has no WebAssembly and the page runs the
JS solver in its interpreter: a mean solve at 22 bits takes 221 to 233s on one
worker and 65s on four.

The wait is geometrically distributed: 5% of visitors wait more than 3x the
mean and 0.7% more than 5x, so no visitor can be told how long to expect.

A cookie is accepted until the end of the slot after the one that issued it,
so a solve that outlasts that is refused. With a window of W seconds and a
mean solve of m seconds, the share refused is
(m/W)(e^(-W/m) - e^(-2W/m)). Without a JIT at 22 bits, m is 65s on four
workers and 221s on one: at a window of 60s, 26% and 67% of those solves
are refused; at the floor of 300s, 0.2% and 14%; at the default of 21600s,
none. The page stops after two refused solves
([decisions](decisions.md#the-cookie)).

For reference, Anubis expresses difficulty in leading zero hex digits and
defaults to 4 or 5 of them, which is 16 to 20 bits.

## The solve report

After the page stores the cookie, it sends the solver that won, `wasm` or
`js`, and the milliseconds from navigation to the winning nonce, which is what
the visitor waited, to `REPORT_PATH` with `navigator.sendBeacon`:
`?solver=wasm&ms=240`.

nginx serves `REPORT_PATH` from a location gated by `check()` that calls
`report(r)`, so only a client holding a valid cookie is counted:

```nginx
location = /__antibot_report {
    auth_request /__antibot_check;
    js_content   antibot.report;
}
```

`report(r)` reads `$arg_solver` and `$arg_ms`, the first argument of each
name as sent, not decoded, so `solver=w%61sm` is refused. It answers 400 to
a report whose solver is not `wasm` or `js` or whose wait is not one to ten
decimal digits without a leading zero, and 204 to one it takes.

`report(r)` counts the solver, counts the solve as slow when the wait is above
`SLOW_SOLVE_SECONDS`, and writes one line at `CHALLENGE_LOG_LEVEL`. A holder
of a valid cookie can send a report again, or send any wait, so the counts
are what visitors report. Without the location the report reaches the gated
catch-all and the backend, one request per solve, and nothing is counted.

## Counters

`status(r)` returns the counters as text:

```
version 0.0.3
engine QuickJS 1.0.2
bits 22
window 21600
zone antibot
challenges 8
accepted 5
rejected 9
misconfigured 0
solved_wasm 1
solved_js 0
solved_slow 0
```

`engine` names the JavaScript engine running the module, `njs` or
`QuickJS`, and the njs version. A counter in a module variable would reach
neither every request nor every worker
([decisions](decisions.md#the-gate)). The counters live in a shared
dictionary, which outlives the request and is shared across workers:

```nginx
js_shared_dict_zone zone=antibot:32k type=number;
```

Without that zone the gate behaves exactly as it does with it, `status`
answers `zone missing` rather than reporting zeros, and a configuration
warning is written on every request under the njs engine and once per
context under QuickJS, rather than once, because there is nowhere else to
record that one was written.

Counting never fails a request: a full zone is not a reason to refuse a
visitor.

`bits` and `window` are the difficulty and the slot length in effect.
`challenges` counts pages served, `accepted` requests answered 204, `rejected`
requests answered 401, and `misconfigured` requests that found no usable
secret. `solved_wasm` and `solved_js` count [solve reports](#the-solve-report)
by solver, and `solved_slow` those whose wait is above `SLOW_SOLVE_SECONDS`.
They count from the moment the zone was created. The zone outlives a reload,
so a stop and a start is what empties it.

Restrict the location that serves them: the ratio of challenges to accepted
says how much of the traffic is being challenged.

## Logging

The module writes one line per challenge served, carrying the client address
and `$request_uri`, the URI the client requested, at the level
`CHALLENGE_LOG_LEVEL` names. One challenge is served for every request that
arrives without a cookie. Each solve report writes one line at the same
level, carrying the address, the solver and the wait.

[`error_log`](https://nginx.org/en/docs/ngx_core_module.html#error_log) writes
a line only at or above the level it is set to, and defaults to `error`. At the
default `CHALLENGE_LOG_LEVEL` of `info`, keeping the line means setting
`error_log` to `info`, which also keeps every `info` line nginx writes itself.
Raising `CHALLENGE_LOG_LEVEL` to `warn` or `error` keeps the line at an
`error_log` level that admits less. `off` writes nothing.

A misconfigured secret is written at `error` under the same rule.

Addresses, URIs and rejected setting values are cut to 256 characters and
encoded before they are logged, so each entry occupies one line. A character
below U+0100 outside printable ASCII, and a backslash, becomes `\xNN`; one
from U+0100 to U+FFFF becomes `\uNNNN`; one above U+FFFF becomes its UTF-16
surrogate pair, `\uNNNN\uNNNN`, under either engine. njs 0.8.2 gives the
module a URI's bytes rather than its characters, so there each byte above
0x7F becomes `\xNN`.
