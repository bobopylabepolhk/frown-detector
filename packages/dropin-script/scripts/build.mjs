import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const entry = resolve(rootDir, 'src/index.ts');
const outFile = resolve(rootDir, 'dist/fd.min.js');

mkdirSync(dirname(outFile), { recursive: true });

await esbuild.build({
  entryPoints: [entry],
  outfile: outFile,
  bundle: true,
  minify: true,
  treeShaking: true,
  format: 'iife',
  target: ['es2019'],
  platform: 'browser',
  legalComments: 'none',
  drop: ['debugger'],
  charset: 'utf8',
});

console.log(`Built ${outFile}`);
