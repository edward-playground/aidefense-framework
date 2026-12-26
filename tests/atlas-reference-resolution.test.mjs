import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { frameworkMigrations, resolveAtlasReference } from '../framework-migrations.js';
import { buildThreatQueryPlan } from '../webmcp-query.js';
import { aidefendVersion } from '../aidefend-intro.js';

test('every current ATLAS identifier resolves to its own current concept', () => {
    const catalog = frameworkMigrations.frameworks.atlas;
    assert.equal(catalog.activeItems.length, 240);
    for (const item of catalog.activeItems) {
        const result = resolveAtlasReference(`${item.id} ${item.name}`);
        assert.equal(result.status, 'canonical', item.id);
        assert.equal(result.canonical.id, item.id);
        assert.equal(result.canonical.edition, '2026.12');
    }
});

test('retired ATLAS IDs select semantic successors without searching obsolete text', () => {
    for (const [from,to] of [
        ['AML.T0024.001','AML.T0137.002'],
        ['AML.T0024.002','AML.T0005.001'],
        ['AML.T0056','AML.T0085.003'],
        ['AML.T0018.002','AML.T0148'],
        ['AML.T0051.002','AML.T0157']
    ]) {
        const plan = buildThreatQueryPlan(from);
        assert.equal(plan.resolution.status, 'migrated');
        assert.equal(plan.resolution.mappingCarryForward, 'requires-semantic-review');
        assert.deepEqual(plan.queries, [to]);
    }
    for (const id of ['AML.T0024.000','AML.T0057']) {
        const plan = buildThreatQueryPlan(id);
        assert.equal(plan.resolution.status, 'ambiguous');
        assert.equal(plan.resolution.reasonCode, 'split_concept');
        assert.ok(plan.resolution.candidates.length > 1);
        assert.deepEqual(plan.queries, []);
    }
});

test('historical ATLAS labels and editions preserve meaning when a current ID is reused', () => {
    const id = 'AML.T0018.000';
    assert.equal(resolveAtlasReference(id).status, 'canonical');
    assert.equal(resolveAtlasReference('ATLAS 2026.12 ' + id).canonical.name, 'Manipulate AI Model Artifact: Modify AI Model Weights');
    for (const query of ['ATLAS 2026.10 ' + id, id + ' Poison AI Model', id + ' Manipulate AI Model: Poison AI Model']) {
        const plan = buildThreatQueryPlan(query);
        assert.equal(plan.resolution.status, 'ambiguous');
        assert.deepEqual(plan.resolution.candidates.map(c => c.id), [id, 'AML.T0147']);
        assert.deepEqual(plan.queries, []);
    }
    for (const query of ['ATLAS 2026.12 AML.T0018.002', 'ATLAS 2026.12 ' + id + ' Poison AI Model',
        'ATLAS 2026.10 ' + id + ' Wrong name', 'ATLAS 2026.10 ATLAS 2026.12 ' + id]) {
        assert.equal(resolveAtlasReference(query).status, 'invalid', query);
        assert.deepEqual(buildThreatQueryPlan(query).queries, [], query);
    }
    for (const entry of frameworkMigrations.frameworks.atlas.migrations.filter(m => m.from.edition === '2026.10')) {
        const result = resolveAtlasReference('ATLAS 2026.10 ' + entry.from.id + ' ' + entry.from.name);
        assert.equal(result.mappingCarryForward, 'requires-semantic-review', entry.from.id);
        const candidates = result.status === 'ambiguous' ? result.candidates : [result.canonical];
        assert.deepEqual(candidates.map(item => item.id), entry.successors);
    }
});

test('malformed, conflicting, unknown and mixed ATLAS input never falls back to keywords', () => {
    for (const input of [
        'AML.T9999', 'AML.T0144.99', 'AML.T0144 Wrong name',
        'ATLAS 2026.09 AML.T0144', 'AML.T0144 LLM01:2026',
        'AML.T0144 AITech-1.1', 'AML.T0024.001 AML.T0057'
    ]) {
        assert.deepEqual(buildThreatQueryPlan(input).queries, [], input);
    }
    assert.equal(resolveAtlasReference('generic prompt injection'), null);
});

test('public README badge and current-version text match the authored release', () => {
    const packageJson = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url)));
    const readme = fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
    assert.equal(packageJson.version, aidefendVersion);
    assert.ok(readme.includes(`badge/version-${packageJson.version}-`));
    assert.ok(readme.includes('Version `'+packageJson.version+'` provides:'));
});

test('ATLAS prose and tactic references preserve generic keyword lookup', () => {
    for (const query of ['ATLAS reconnaissance', 'AML.TA0001', 'MITRE ATLAS tactics']) {
        const plan = buildThreatQueryPlan(query);
        assert.deepEqual(plan.queries, [query]);
        assert.equal(plan.canonicalThreatId, null);
    }
});
