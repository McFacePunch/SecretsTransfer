// The worked example of docs/PROTOCOL.md, section 10.
//
// Four things have to agree: the pages, the reference client, vectors.json and the document.
// The other tests hold the first three to each other. This one holds the document: its script
// is run exactly as it stands there, what it prints is compared with the output that the
// document shows, and its values are compared with the vector that the document says they are.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { ROOT } from './helpers.mjs';

const DOCUMENT = 'docs/PROTOCOL.md';
const VECTORS = 'tests/js/vectors.json';
const protocol = readFileSync(join(ROOT, DOCUMENT), 'utf8');
const vectors = JSON.parse(readFileSync(join(ROOT, VECTORS), 'utf8'));

/**
 * Section 10 as it stands in the document: its script, the output that the document shows
 * for it, and `above`, the text and the table before the script.
 */
function workedExample() {
  const from = protocol.indexOf('\n## 10. A worked example\n');
  const to = protocol.indexOf('\n## 11. ', from);
  assert.ok(from >= 0 && to > from, `${DOCUMENT} has no section "10. A worked example" with a section 11 after it`);
  const section = protocol.slice(from, to);
  const fenced = (language) => Array.from(section.matchAll(new RegExp(`^\`\`\`${language}\\n([\\s\\S]*?)^\`\`\`$`, 'gm')));
  const [scripts, outputs] = [fenced('js'), fenced('text')];
  assert.ok(scripts.length === 1 && outputs.length === 1, `section 10 of ${DOCUMENT} does not have exactly one js block and one text block`);
  return { above: section.slice(0, scripts[0].index), script: scripts[0][1], output: outputs[0][1] };
}

/**
 * Runs `script` as a module that Node reads from its standard input, so that no file is
 * written, with nothing of this process's environment. Resolves to {code, stdout, stderr}.
 */
function runFromStandardInput(script) {
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, ['--input-type=module'], { env: {}, encoding: 'utf8', timeout: 60_000 }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') reject(error);
      else resolve({ code: error ? error.code : 0, stdout, stderr });
    });
    child.stdin.end(script);
  });
}

test('the worked example of the document runs as it stands there, and is the vector that the document says it is', async () => {
  const { above, script, output } = workedExample();

  // The document against itself. The script opens its blob with its key, and ends with an
  // error if the two do not belong together: what it prints is compared byte for byte.
  const ran = await runFromStandardInput(script);
  assert.deepEqual(
    ran,
    { code: 0, stdout: output, stderr: '' },
    `${DOCUMENT} moved: the script of section 10 does not print the output that the document shows below it. One of the two was changed without the other`,
  );

  // What the example is made of: the three constants of the script, and two lines that it prints.
  const constant = (name) => new RegExp(`^const ${name} = (?:Buffer\\.from\\()?'([^']*)'`, 'm').exec(script)?.[1];
  const printed = (label) => new RegExp(`^${label} +(\\S+)$`, 'm').exec(output)?.[1];
  const example = { id: constant('id'), key: constant('key'), blob: constant('blob'), check: printed('check'), link: printed('link') };
  for (const [name, value] of Object.entries(example)) {
    assert.equal(typeof value, 'string', `section 10 of ${DOCUMENT} no longer has its ${name} where this test looks for it: as a constant of the script (id, key, blob) or as a line of the output (check, link)`);
  }

  // The table above the script says the same values once more, each as code.
  const named = [
    ['key in hex', Buffer.from(example.key, 'base64url').toString('hex')],
    ['key', example.key],
    ['IV', example.blob.slice(2, 26)],
    ['tag', example.blob.slice(-32)],
    ['id', example.id],
    ['check value', example.check],
    ['link', example.link],
  ];
  for (const [what, value] of named) {
    assert.ok(above.includes(`\`${value}\``), `${DOCUMENT} moved: the table of section 10 does not name the ${what} that the script below it uses or prints`);
  }

  // The document against the vectors. It agrees with itself by now, so a difference here was
  // made on the other side, or on every line of the example at once.
  const vector = vectors.blobs.find((each) => each.name === 'text-ascii');
  const [first] = vectors.links;
  const moved = `${VECTORS} moved, or the example of ${DOCUMENT} was replaced as a whole: the document agrees with itself, and`;
  assert.equal(example.blob, vector.blob_hex, `${moved} the blob of its script is not the vector text-ascii`);
  assert.equal(example.key, vector.key, `${moved} the key of its script is not the key of the vector text-ascii`);
  assert.deepEqual(
    [example.id, example.key, example.check, example.link],
    [first.id, first.key, first.check, first.link],
    `${moved} its link is not the first link of the file`,
  );
});
