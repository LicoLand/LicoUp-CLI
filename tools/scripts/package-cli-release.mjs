// Build the two-member USTAR contract consumed by the desktop packager.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { gzipSync } from 'node:zlib';

const root = fileURLToPath(new URL('../../', import.meta.url));
const targets = {
  'darwin:arm64': 'aarch64-apple-darwin',
  'linux:arm64': 'aarch64-unknown-linux-gnu',
  'linux:x64': 'x86_64-unknown-linux-gnu',
  'win32:x64': 'x86_64-pc-windows-msvc',
};

function buildBinary(target) {
  // Ask Cargo for its actual artifact rather than assuming a target-dir.
  const run = spawnSync('cargo', [
    'build', '--locked', '--release', '-p', 'licoup', '--bin', 'licoup',
    '--target', target, '--message-format=json-render-diagnostics',
  ], { cwd: root, stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  if (run.error) throw run.error;
  if (run.status !== 0) throw new Error('CLI release build failed');
  for (const line of run.stdout.trim().split('\n')) {
    const event = JSON.parse(line);
    if (event.reason === 'compiler-artifact' && event.target.name === 'licoup' &&
        event.target.kind.includes('bin') && event.executable) return event.executable;
  }
  throw new Error('Cargo did not report a licoup executable');
}

function member(name, bytes, mode) {
  const h = Buffer.alloc(512);
  const octal = (offset, length, value) => {
    const field = value.toString(8);
    if (field.length >= length) throw new Error('member exceeds USTAR field width');
    h.write(field.padStart(length - 1, '0'), offset, 'ascii');
  };
  h.write(name, 0, 'ascii');
  octal(100, 8, mode);
  octal(108, 8, 0); // uid
  octal(116, 8, 0); // gid
  octal(124, 12, bytes.length);
  octal(136, 12, 0); // mtime
  h.fill(0x20, 148, 156);
  h.write('0', 156);
  h.write('ustar\0' + '00', 257, 'ascii');
  octal(148, 7, h.reduce((sum, b) => sum + b, 0));
  h[154] = 0; // six octal digits, NUL, space
  return [h, bytes, Buffer.alloc((512 - bytes.length % 512) % 512)];
}

function main() {
  const { values } = parseArgs({ options: {
    binary: { type: 'string' }, target: { type: 'string' }, 'out-dir': { type: 'string' },
  } });
  const target = values.target ?? targets[`${process.platform}:${process.arch}`];
  if (!Object.values(targets).includes(target)) throw new Error('unsupported desktop CLI release target');
  const { productVersion: cliVersion } = JSON.parse(readFileSync(path.join(root, 'tools/cli-version.json'), 'utf8'));
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u.test(cliVersion)) throw new Error('invalid CLI release version');
  const name = target.includes('-windows-') ? 'licoup.exe' : 'licoup';
  const bytes = readFileSync(values.binary ?? buildBinary(target));
  if (!bytes.length) throw new Error('empty CLI release binary');
  const contract = Buffer.from(`${JSON.stringify({ cliVersion, target })}\n`);
  const archive = gzipSync(Buffer.concat([
    ...member(name, bytes, 0o755), ...member('contract.json', contract, 0o644), Buffer.alloc(1024),
  ]), { level: 9 });
  archive[9] = 255; // canonical gzip OS byte across build hosts
  const sha256 = createHash('sha256').update(archive).digest('hex');
  const dir = path.resolve(values['out-dir'] ?? path.join(root, 'build/cli-release'), `v${cliVersion}`);
  mkdirSync(dir, { recursive: true });
  const filename = `licoup-${cliVersion}-${target}.tar.gz`;
  const archivePath = path.join(dir, filename);
  writeFileSync(archivePath, archive);
  writeFileSync(`${archivePath}.sha256`, `${sha256}  ${filename}\n`);
  console.log(JSON.stringify({ ok: true, cliVersion, target, archivePath, sha256 }));
}

try {
  main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
