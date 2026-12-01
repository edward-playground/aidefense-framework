import assert from 'node:assert/strict';
import test from 'node:test';
import { aidefendData } from '../main.js';
import { techniquePath, readSiteRoute } from '../js/technique-page.js';
import { readableHtml } from '../scripts/build-site.mjs';

test('source-preview links load the application root with the control and guidance', () => {
    const id = 'AID-I-003.002';
    const guidanceId = id + '-G001';
    const options = { staticPages: false };
    assert.equal(techniquePath(id, null, '/', options), '/#t=AID-I-003.002');
    assert.equal(techniquePath(id, guidanceId, '/', options), '/#t=AID-I-003.002&g=AID-I-003.002-G001');
    assert.equal(techniquePath(id, null, '/preview', options), '/preview/#t=AID-I-003.002');
    assert.throws(() => techniquePath('../private', null, '/', options));
    assert.throws(() => techniquePath(id, 'AID-H-001-G001', '/', options));
});

test('every control and guidance round-trips through source and generated-page links', () => {
    const entries = aidefendData.tactics.flatMap(t => t.techniques.flatMap(entry => [entry, ...(entry.subTechniques || [])]));
    for (const entry of entries) {
        for (const staticPages of [false, true]) {
            for (const base of ['/', '/aidefense-framework/']) {
                const options = { staticPages };
                const path = techniquePath(entry.id, null, base, options);
                const url = new URL(path, 'https://aidefend.net');
                assert.equal(url.pathname, staticPages ? base + 'techniques/' + entry.id + '/' : base);
                assert.deepEqual(readSiteRoute(url), { techniqueId: entry.id, guidanceId: null });
                for (const guidance of entry.implementationGuidance || []) {
                    const guidanceUrl = new URL(techniquePath(entry.id, guidance.id, base, options), url);
                    assert.deepEqual(readSiteRoute(guidanceUrl), { techniqueId: entry.id, guidanceId: guidance.id });
                }
            }
        }
    }
});

test('the reconstruction detector links directly to both baseline methods in source and static readers', () => {
    const leaves = aidefendData.tactics.flatMap(t => t.techniques.flatMap(entry => entry.subTechniques || [entry]));
    const reference = leaves.find(entry => entry.id === 'AID-M-003.005');
    const detector = leaves.find(entry => entry.id === 'AID-D-001.002')
        .implementationGuidance.find(method => method.id === 'AID-D-001.002-G005');
    const rawLinks = [...detector.howTo.matchAll(/<a href="(#t=[^"]+)"/g)].map(match => match[1]);
    const rendered = readableHtml(detector.howTo);
    for (const guidanceId of ['AID-M-003.005-G001', 'AID-M-003.005-G002']) {
        assert.ok(reference.implementationGuidance.some(method => method.id === guidanceId));
        const route = { techniqueId: reference.id, guidanceId };
        assert.ok(rawLinks.some(hash => {
            const source = readSiteRoute(new URL(hash.replaceAll('&amp;', '&'), 'https://example.org/preview/'));
            return source.techniqueId === route.techniqueId && source.guidanceId === route.guidanceId;
        }), guidanceId);
        const path = techniquePath(reference.id, guidanceId);
        assert.ok(rendered.includes('<a href="' + path + '">'), guidanceId);
        assert.deepEqual(readSiteRoute(new URL(path, 'https://example.org')), route);
    }
});

test('static readers leave malformed framework links inert', () => {
    for (const target of [
        '#t=unknown',
        '#t=AID-M-003.005&amp;g=AID-D-001.002-G005',
        '#t=AID-M-003.005&amp;g=unknown',
        '#t=AID-M-003.005&amp;extra=unexpected',
    ]) {
        assert.equal(readableHtml('<a href="' + target + '">reference</a>'), '<a>reference</a>');
    }
});
