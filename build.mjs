#!/usr/bin/env node
// Assembles the deployable build output in dist/:
// the Python app, its static page, the launcher, and its Python packages.
import { execSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, 'dist');

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

for (const file of ['app.py', 'index.html', 'server.mjs']) {
  cpSync(path.join(root, file), path.join(dist, file));
}

// Make sure `python3 -m pip` is usable; on images without pip, bootstrap a
// private copy of pip outside the repository and put it on the PYTHONPATH.
let pipEnv = {};
try {
  execSync('python3 -m pip --version', { stdio: 'ignore' });
} catch {
  const boot = mkdtempSync(path.join(os.tmpdir(), 'pipboot-'));
  const response = await fetch('https://bootstrap.pypa.io/get-pip.py');
  if (!response.ok) {
    throw new Error(`Downloading get-pip.py failed: ${response.status}`);
  }
  writeFileSync(path.join(boot, 'get-pip.py'), Buffer.from(await response.arrayBuffer()));
  execSync(`python3 "${path.join(boot, 'get-pip.py')}" --target "${path.join(boot, 'pip')}"`, {
    stdio: 'inherit',
  });
  pipEnv = { PYTHONPATH: path.join(boot, 'pip') };
}

execSync(
  `python3 -m pip install --no-compile --target "${path.join(dist, 'python')}" -r requirements.txt`,
  { stdio: 'inherit', cwd: root, env: { ...process.env, ...pipEnv, PIP_BREAK_SYSTEM_PACKAGES: '1' } },
);

console.log('Build output ready in dist/');
