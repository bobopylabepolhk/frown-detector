import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const MAX_GZIP_BYTES = 14_336; // 14.0 KB hard ceiling (below RKN/TSPU 16 KB stall cliff)
const __dirname = dirname(fileURLToPath(import.meta.url));
const filePath = resolve(__dirname, '../dist/fd.min.js');

const raw = readFileSync(filePath);
const gz = gzipSync(raw, { level: 9 });

const rawKb = (raw.length / 1024).toFixed(2);
const gzKb = (gz.length / 1024).toFixed(2);
const headroom = MAX_GZIP_BYTES - gz.length;

console.log(
  `fd.min.js size: raw=${raw.length} B (${rawKb} KB), gzip=${gz.length} B (${gzKb} KB), limit=${MAX_GZIP_BYTES} B (14.00 KB), headroom=${headroom} B`
);

if (gz.length > MAX_GZIP_BYTES) {
  console.error(
    `FAIL: fd.min.js gzipped size (${gz.length} B) exceeds ${MAX_GZIP_BYTES} B ceiling by ${gz.length - MAX_GZIP_BYTES} B!`
  );
  process.exit(1);
}

console.log('PASS: fd.min.js is strictly within the 14.0 KB gzipped budget.');
