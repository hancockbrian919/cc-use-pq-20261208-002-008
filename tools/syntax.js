import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

function scan(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) scan(path);
    if (!entry.isFile() || !path.endsWith('.js')) continue;
    const run = spawnSync(process.execPath, ['--check', path], { stdio: 'inherit' });
    if (run.error) throw run.error;
    if (run.status !== 0) process.exit(run.status ?? 1);
  }
}

for (const directory of ['lib','bin','tools','tests']) scan(directory);
