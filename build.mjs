#!/usr/bin/env node
// Assembles the deployable build output in dist/: the server and its static
// page. The server runs on the platform's JavaScript runtime (Bun), so the
// output needs no interpreter — it is self-contained.
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, 'dist');

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

for (const file of ['index.html', 'server.mjs']) {
  cpSync(path.join(root, file), path.join(dist, file));
}

console.log('Build output ready in dist/');
