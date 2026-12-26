import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { integrationCatalogs } from '../integration-catalogs.js';
import { aidefendData } from '../main.js';

const catalog = integrationCatalogs['mitre-atlas'];
const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
function embedded(name) {
  const match = html.match(new RegExp(`const ${name} = (\\{[\\s\\S]*?\\n\\s*\\});`));
  assert.ok(match, `${name} is present`);
  return JSON.parse(match[1]);
}

test('ATLAS 2026.12 retains the pinned official source and active identifiers', () => {
  assert.equal(catalog.upstream_version, '2026.12');
  assert.equal(catalog.source_artifact.git_revision, '779ecb9dfec0bf7f1642e64d6e68196a326c69c8');
  assert.equal(catalog.source_artifact.sha256, 'bfb8d17d7f9759a56e72cb036815c3d9d167e30d7f49c1165ca8ef1580e7ffe8');
  assert.equal(catalog.source_artifact.data_format_version, '6.2.0');
  const ids = new Set(catalog.items.map(x => x.external_id));
  for (const id of ['AML.T0017.004', 'AML.T0067.001', 'AML.T0067.002', 'AML.T0067.003', 'AML.T0146',
    'AML.T0147', 'AML.T0147.000', 'AML.T0147.001', 'AML.T0147.002', 'AML.T0148', 'AML.T0149',
    'AML.T0150', 'AML.T0151', 'AML.T0152', 'AML.T0153']) {
    assert.ok(ids.has(id), id);
  }
  for (const id of ['AML.T0017.003', 'AML.T0085.002', 'AML.T0085.003', 'AML.T0135', 'AML.T0136',
    'AML.T0137', 'AML.T0137.000', 'AML.T0137.001', 'AML.T0137.002', 'AML.T0137.003',
    'AML.T0138', 'AML.T0139', 'AML.T0140', 'AML.T0141', 'AML.T0142', 'AML.T0143', 'AML.T0144', 'AML.T0145']) {
    assert.ok(ids.has(id), id);
  }
  assert.equal(ids.size, 240);
  assert.equal(catalog.items.filter(item => item.parent_id).length, 99);
  for (const id of ['AML.T0051.002', 'AML.T0018.002', 'AML.T0024.000', 'AML.T0024.001', 'AML.T0024.002', 'AML.T0056', 'AML.T0057']) {
    assert.ok(!ids.has(id), `${id} is not an active catalog item`);
  }
});

test('all five website ATLAS blocks agree with the public identifier catalog', () => {
  const names = embedded('atlasTechNames');
  const descriptions = embedded('atlasTechDescs');
  const hierarchy = embedded('atlasSubTechniques');
  const memberships = embedded('atlasTechToTactics');
  const tactics = embedded('atlasTacticInfo');
  assert.deepEqual(Object.keys(names).sort(), catalog.items.map(x => x.external_id).sort());
  assert.deepEqual(Object.keys(descriptions).sort(), Object.keys(names).sort());
  for (const item of catalog.items) {
    assert.equal(names[item.external_id], item.short_name);
    assert.ok(descriptions[item.external_id].length > 0);
    if (item.parent_id) assert.ok(hierarchy[item.parent_id].includes(item.external_id));
    else assert.deepEqual(memberships[item.external_id].map(name => tactics[name].id).sort(), [...item.tactic_ids].sort());
  }
  assert.equal(Object.keys(tactics).length, catalog.tactics.length);
  for (const tactic of catalog.tactics) assert.equal(tactics[tactic.name].id, tactic.id);
});

test('all ATLAS mappings resolve canonically and renderer claims remain with rendering controls', () => {
  const entries = aidefendData.tactics.flatMap(t => t.techniques.flatMap(c => [c, ...(c.subTechniques || [])]));
  const byId = new Map(catalog.items.map(x => [x.external_id, x]));
  for (const entry of entries) {
    for (const item of entry.defendsAgainst.find(x => x.framework === 'MITRE ATLAS').items) {
      if (item.startsWith('N/A')) continue;
      const target = byId.get(item.split(' ')[0]);
      assert.ok(target, `${entry.id}: ${item}`);
      const canonical = `${target.external_id} ${target.name}`;
      assert.ok(item === canonical || item.startsWith(`${canonical} (`), `${entry.id}: ${item}`);
    }
  }
  for (const id of ['AID-H-006.001', 'AID-D-003.008']) {
    const items = entries.find(c => c.id === id).defendsAgainst.find(x => x.framework === 'MITRE ATLAS').items;
    assert.ok(!items.some(x => x.startsWith('AML.T0077 ')), `${id} must not claim an unimplemented renderer boundary`);
  }
});

test('ATLAS collection mappings preserve data-origin and model-recovery boundaries', () => {
  const entries = aidefendData.tactics.flatMap(t => t.techniques.flatMap(c => [c, ...(c.subTechniques || [])]));
  const idsFor = id => new Set(entries.find(c => c.id === id).defendsAgainst
    .find(f => f.framework === 'MITRE ATLAS').items.map(item => item.split(' ')[0]));
  assert.ok(idsFor('AID-H-013.003').has('AML.T0005.001'), 'behavioral fingerprinting addresses replication');
  assert.ok(!idsFor('AID-H-013.003').has('AML.T0144'), 'a behavioral fingerprint does not recover model internals');
  assert.ok(idsFor('AID-H-005.004').has('AML.T0137.003'), 'deduplication addresses memorized training content');
  assert.ok(idsFor('AID-H-027').has('AML.T0085.002'), 'cache isolation protects retained interactions');
  assert.ok(idsFor('AID-H-005.005').has('AML.T0085.000'), 'vector-store confidentiality protects retrieval sources');
  for (const id of ['AID-H-005.005', 'AID-D-003.007']) {
    assert.ok(!idsFor(id).has('AML.T0137.000'), `${id} does not test training membership`);
    assert.ok(!idsFor(id).has('AML.T0137.002'), `${id} does not reconstruct the training population`);
  }
  const tactics = new Set(catalog.items.find(item => item.external_id === 'AML.T0005').tactic_ids);
  assert.ok(tactics.has('AML.TA0003') && tactics.has('AML.TA0001'), 'replication is present in both official tactics');
});

test('ATLAS mappings follow the implemented training, loading, rendering and accelerator boundaries', () => {
  const owners = new Map(aidefendData.tactics.flatMap(t => t.techniques.flatMap(p => p.subTechniques || [p]))
    .map(control => [control.id, new Set(control.defendsAgainst.find(f => f.framework === 'MITRE ATLAS')
      .items.map(item => item.split(' ')[0]))]));
  const check = (control, threat, expected) => assert.equal(owners.get(control).has(threat), expected, control + ' / ' + threat);
  check('AID-H-008.002', 'AML.T0147.002', true);  // Byzantine-robust aggregation
  check('AID-H-008.001', 'AML.T0147.002', false); // confidential aggregation
  check('AID-H-007.002', 'AML.T0147.001', true);  // instrumented training jobs
  check('AID-H-007.002', 'AML.T0018.000', false);
  check('AID-M-002.002', 'AML.T0018.000', true);  // pre-approved stored bytes
  check('AID-M-002.002', 'AML.T0147.000', true);  // substitution after dataset approval
  check('AID-H-003.007', 'AML.T0147', true);      // behavioral gate on the composed adapter
  check('AID-H-012.004', 'AML.T0147.000', true);  // external rewards used as training inputs
  check('AID-H-012.004', 'AML.T0147.001', false); // the reward transport does not check the training program
  check('AID-H-003.009', 'AML.T0148', true);      // static scanner before load
  check('AID-H-003.009', 'AML.T0076', true);
  check('AID-D-002.001', 'AML.T0076', false);    // model performance monitoring
  check('AID-H-038.002', 'AML.T0149', true);     // privileged inference operations
  check('AID-M-001.002', 'AML.T0018.003', true); // active replica readback of approved interface files
  check('AID-H-007.006', 'AML.T0018.003', true); // expected classification and final application decision
  check('AID-E-003.005', 'AML.T0149', true);     // removal from live adapter-serving workers
  check('AID-H-003.006', 'AML.T0148', true);     // exact artifact parser and installed loader policy
  check('AID-H-006.002', 'AML.T0067.001', true); // outbound link broker
  check('AID-H-006.002', 'AML.T0067.003', true); // commands copied through the controlled assistant UI
  check('AID-I-008.005', 'AML.T0067.001', true); // authentication-bearing navigation
  check('AID-I-008.004', 'AML.T0067.003', true); // supervised desktop execution
  check('AID-H-006.001', 'AML.T0067', false);   // schema validation alone
  check('AID-H-009.004', 'AML.T0153', true);    // accelerator lifecycle
  check('AID-H-032.002', 'AML.T0153', false);   // logical serving-state isolation
  check('AID-H-003.004', 'AML.T0151', true);    // hardware-specific admission and maintenance tests
  check('AID-H-006.002', 'AML.T0150', true);    // complete response on the client-facing hop
  check('AID-D-005.005', 'AML.T0150', false);   // generic utilization cannot distinguish passive observation
  check('AID-D-005.005', 'AML.T0151', true);    // GPU-reported memory error events
  check('AID-H-009.005', 'AML.T0153', true);    // live GPU state on a supported confidential platform
  for (const id of ['AML.T0017.004', 'AML.T0146', 'AML.T0152', 'AML.T0018.002']) {
    assert.ok([...owners.values()].every(threats => !threats.has(id)), id);
  }
});
