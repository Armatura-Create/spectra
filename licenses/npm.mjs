// Prints the npm part of THIRD_PARTY_LICENSES.md: the packages bundled into
// ui/dist and so into spectra.exe (everything in ui/package-lock.json that is
// not a dev dependency), with their license texts. Fails on a license outside
// ACCEPTED or a package without a license file. Run after `npm --prefix ui ci`.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const ACCEPTED = new Set(['MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', '0BSD', 'OFL-1.1']);

const lock = JSON.parse(readFileSync('ui/package-lock.json', 'utf8'));
const shipped = Object.entries(lock.packages)
  .filter(([path, info]) => path !== '' && !info.dev && !info.devOptional)
  .map(([path, info]) => ({ path, name: path.replace(/^.*node_modules\//, ''), version: info.version, license: info.license }))
  .sort((a, b) => a.name.localeCompare(b.name));

const problems = [];
const out = [];
for (const pkg of shipped) {
  if (!ACCEPTED.has(pkg.license)) problems.push(`${pkg.name} ${pkg.version}: license ${pkg.license} is not accepted`);
  const dir = join('ui', pkg.path);
  const file = readdirSync(dir).find((f) => /^(licen[cs]e|copying)(\.|$)/i.test(f));
  if (!file) {
    problems.push(`${pkg.name} ${pkg.version}: no license file`);
    continue;
  }
  const text = readFileSync(join(dir, file), 'utf8').replace(/\r\n/g, '\n').trimEnd();
  out.push(`### ${pkg.name} ${pkg.version} (${pkg.license})\n\nhttps://www.npmjs.com/package/${pkg.name}\n\n\`\`\`text\n${text}\n\`\`\`\n`);
}
if (problems.length > 0) {
  console.error(problems.join('\n'));
  process.exit(1);
}
process.stdout.write(out.join('\n'));
