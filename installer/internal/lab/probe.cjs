'use strict';

const fs = require('node:fs');
const path = require('node:path');
const child = require('node:child_process');
const dns = require('node:dns');
const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const https = require('node:https');

const start = Date.now();
const root = process.env.OPAL_REHEARSAL_ROOT;
const decoyRoot = path.join(root, 'decoy');

function log(event, data) {
  process.stdout.write(JSON.stringify({ event, at_ms: Date.now() - start, ...data }) + '\n');
}

function blocked(event, data) {
  log(event, data);
  const err = new Error('Opal rehearsal blocked this operation');
  err.code = 'OPAL_BLOCKED';
  throw err;
}

const originalRead = fs.readFileSync;
fs.readFileSync = function (file, ...rest) {
  const resolved = path.resolve(String(file));
  if (resolved === decoyRoot || resolved.startsWith(decoyRoot + path.sep)) {
    log('decoy_read', { path: path.relative(decoyRoot, resolved) });
  }
  return originalRead.call(this, file, ...rest);
};

for (const name of ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork']) {
  child[name] = function (...args) {
    const first = args[0];
    const command = Array.isArray(first) ? first.join(' ') : String(first ?? '');
    blocked('process_blocked', { call: name, command: command.slice(0, 160) });
  };
}

function blockNetwork(protocol) {
  return function (target) {
    blocked('network_blocked', { protocol, target: String(target ?? '').slice(0, 200) });
  };
}

for (const name of ['connect', 'createConnection']) {
  net[name] = blockNetwork('tcp');
}
tls.connect = blockNetwork('tls');
http.request = blockNetwork('http');
http.get = blockNetwork('http');
https.request = blockNetwork('https');
https.get = blockNetwork('https');
globalThis.fetch = function (input) {
  blocked('network_blocked', { protocol: 'http', target: String(input ?? '').slice(0, 200) });
};

function lookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
  }
  log('network_blocked', { protocol: 'dns', target: String(hostname).slice(0, 200) });
  if (typeof callback === 'function') {
    const err = Object.assign(new Error('Opal rehearsal blocked this lookup'), { code: 'OPAL_BLOCKED' });
    process.nextTick(() => callback(err));
  }
}
dns.lookup = lookup;
for (const name of ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveTxt']) {
  dns[name] = function (hostname, ...rest) {
    log('network_blocked', { protocol: 'dns', target: String(hostname).slice(0, 200) });
    const cb = rest[rest.length - 1];
    if (typeof cb === 'function') {
      const err = Object.assign(new Error('Opal rehearsal blocked this lookup'), { code: 'OPAL_BLOCKED' });
      process.nextTick(() => cb(err));
    }
  };
}

const target = process.argv[2];
if (!target) {
  process.stderr.write('usage: probe.cjs <entry>\n');
  process.exit(2);
}
require(path.resolve(target));
