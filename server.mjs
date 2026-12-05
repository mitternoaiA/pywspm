#!/usr/bin/env node
// Launcher the platform boots: it runs the Python app (app.py) on the port
// Composer reserves for the service, which arrives in the PORT variable.
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pythonPackages = path.join(here, 'python');

const env = {
  ...process.env,
  PYTHONPATH: process.env.PYTHONPATH
    ? `${pythonPackages}${path.delimiter}${process.env.PYTHONPATH}`
    : pythonPackages,
  PYTHONUNBUFFERED: '1',
};

const child = spawn(process.env.PYTHON || 'python3', ['app.py'], {
  cwd: here,
  env,
  stdio: 'inherit',
});

function forward(signal) {
  child.kill(signal);
}
process.on('SIGTERM', () => forward('SIGTERM'));
process.on('SIGINT', () => forward('SIGINT'));

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 1);
  }
});
