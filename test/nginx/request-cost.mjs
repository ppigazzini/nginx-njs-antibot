/*
 * Worker CPU per request under nginx, for the nginx lane.
 *
 *   node test/nginx/request-cost.mjs URL PIDFILE COOKIE USER_AGENT
 *
 * Prints one line per path, the CPU time the workers of the nginx whose
 * master PIDFILE names spent per request, in microseconds:
 *
 *   baseline  /api/, proxied to the backend without njs
 *   cookie    /, check() with a valid cookie, then proxied to the backend
 *   nocookie  /, check() without one, then serve_challenge()
 *
 * Each path gets ROUNDS batches of REQUESTS requests over one keep-alive
 * connection, the paths taking turns, so drift in the machine lands on all
 * three alike. The workers' utime and stime are read from /proc before and
 * after each batch. CPU time, not latency: another tenant of a shared runner
 * lengthens a request's wall time and leaves its CPU time.
 */

import fs from 'node:fs';
import https from 'node:https';
import { execFileSync } from 'node:child_process';

const [base, pidFile, cookie, ua] = process.argv.slice(2);
if (!ua) {
    console.error('usage: node test/nginx/request-cost.mjs URL PIDFILE COOKIE USER_AGENT');
    process.exit(2);
}

const ROUNDS = 5;
const REQUESTS = 200;
const WARMUP = 50;
const TICK = Number(execFileSync('getconf', ['CLK_TCK']).toString().trim());
const master = Number(fs.readFileSync(pidFile, 'utf8').trim());

/* Fields after the command name, which may hold spaces: the parent is the
   second, utime the twelfth and stime the thirteenth. */
const statFields = (pid) => {
    const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8');
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ');
};

const workerTicks = () => {
    let ticks = 0;
    let workers = 0;
    for (const pid of fs.readdirSync('/proc')) {
        if (!/^[0-9]+$/.test(pid)) continue;
        let f;
        try {
            f = statFields(pid);
        } catch (err) {
            continue;
        }
        if (Number(f[1]) === master) {
            ticks += Number(f[11]) + Number(f[12]);
            workers++;
        }
    }
    if (workers === 0) throw new Error('nginx ' + master + ' has no workers');
    return ticks;
};

const agent = new https.Agent({ keepAlive: true, maxSockets: 1 });
const get = (path, headers) => new Promise((resolve, reject) => {
    const req = https.request(new URL(path, base), {
        agent,
        rejectUnauthorized: false,
        headers: { 'User-Agent': ua, ...headers },
    }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => resolve({ code: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
});

/* Each path is checked to take the branch it is named for before it is
   measured: a cookie that stopped working would measure the challenge. */
const PATHS = [
    ['baseline', '/api/', {}, (r) => r.body.trim() === 'backend-ok'],
    ['cookie', '/', { Cookie: cookie }, (r) => r.body.trim() === 'backend-root'],
    ['nocookie', '/', {}, (r) => r.body.indexOf('Verifying you are not a bot') !== -1],
];

for (const [name, path, headers, takes] of PATHS) {
    for (let i = 0; i < WARMUP; i++) {
        const r = await get(path, headers);
        if (r.code !== 200 || !takes(r)) {
            console.error(name + ': ' + path + ' answered ' + r.code + ' and not its branch');
            process.exit(1);
        }
    }
}

const ticks = Object.fromEntries(PATHS.map(([name]) => [name, 0]));
for (let round = 0; round < ROUNDS; round++) {
    for (const [name, path, headers] of PATHS) {
        const before = workerTicks();
        for (let i = 0; i < REQUESTS; i++) {
            const r = await get(path, headers);
            if (r.code !== 200) {
                console.error(name + ': ' + path + ' answered ' + r.code);
                process.exit(1);
            }
        }
        ticks[name] += workerTicks() - before;
    }
}
agent.destroy();

for (const [name] of PATHS) {
    const us = ticks[name] * 1e6 / TICK / (ROUNDS * REQUESTS);
    console.log(name + ' ' + Math.round(us));
}
