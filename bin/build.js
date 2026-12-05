import { readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const roots = ['bin', 'contract', 'office', 'transport', 'storage'];

function modules(folder) {
  const children = readdirSync(join(root, folder), { withFileTypes: true });
  const paths = [];
  for (const child of children) {
    const file = join(folder, child.name);
    if (child.isDirectory()) paths.push(...modules(file));
    else if (child.isFile() && child.name.endsWith('.js')) paths.push(file);
  }
  return paths.sort();
}

for (const name of roots.flatMap(modules)) {
  const result = spawnSync(process.execPath, ['--check', name], { cwd: root, stdio: 'inherit' });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}
