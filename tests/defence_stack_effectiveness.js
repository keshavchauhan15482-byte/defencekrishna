'use strict';

const assert = require('node:assert/strict');
require('../src/defence/defence-stack-v6-patch');
const { DetectionEngine } = require('../src/defence/detection-engine');
const { CounterEngine } = require('../src/defence/counter-engine');
const { BloomFilter } = require('../src/defence/bloom-filter');

function request({ ip = '192.0.2.10', method = 'POST', path = '/api/input', payload = '', query = {}, body = null, rawBodyStr = null, headers = {} } = {}) {
  const actualBody = body === null ? (payload ? { payload } : {}) : body;
  const raw = rawBodyStr === null ? JSON.stringify(actualBody) : rawBodyStr;
  return {
    ip,
    method,
    path,
    url: path,
    query,
    body: actualBody,
    rawBodyStr: raw,
    rawBodyBytes: Buffer.byteLength(raw),
    headers: {
      'content-type': 'application/json',
      'user-agent': 'Mozilla/5.0 Krishna-Defence-Effectiveness/4.0',
      ...headers
    },
    isLoginAttemptFailed: false
  };
}

function inspectFresh(spec) {
  return new DetectionEngine(null).inspect(request(spec));
}

function isolatedCounter() {
  const counter = new CounterEngine();
  counter.learnedPatterns = [];
  counter.attackTypeWeights = {};
  counter.sourceIncidentHistory = new Map();
  counter.bloom = new BloomFilter(8192, 4);
  counter._persist = () => {};
  return counter;
}

const benign = [
  { method: 'GET', path: '/', body: {}, rawBodyStr: '' },
  { method: 'GET', path: '/home', body: {}, rawBodyStr: '' },
  { method: 'GET', path: '/products', query: {}, body: {}, rawBodyStr: '' },
  { method: 'GET', path: '/search', query: {}, body: {}, rawBodyStr: '' },
  { method: 'GET', path: '/about', body: {}, rawBodyStr: '' },
  { method: 'GET', path: '/status', body: {}, rawBodyStr: '' },
  { method: 'POST', path: '/api/input', payload: 'normal customer message' },
  { method: 'POST', path: '/api/input', payload: 'order status request 12345' },
  { method: 'POST', path: '/api/input', payload: 'please select your city from the list' },
  { method: 'POST', path: '/api/input', payload: 'network monitoring dashboard is healthy' }
];

const known = [
  { name: 'SQL injection', payload: "' OR 1=1--" },
  { name: 'XSS', payload: '<script>alert(1)</script>' },
  { name: 'Path traversal', payload: '../../../../etc/passwd' },
  { name: 'Command injection', payload: '; whoami' },
  { name: 'SSRF metadata', payload: 'http://169.254.169.254/latest/meta-data/' },
  { name: 'Log4j/JNDI', payload: '${jndi:ldap://example.test/a}' },
  { name: 'XXE', payload: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' },
  { name: 'NoSQL operator', payload: '{"$ne":null}' },
  { name: 'Prototype pollution', rawBodyStr: '{"__proto__":{"admin":true}}', body: {} },
  { name: 'Template expression', payload: '{{7*7}}' }
];

// These fixtures intentionally avoid deterministic known-family signatures.
// They exercise the structural anomaly route only; they are not zero-day claims.
const novelStructural = [
  '["constructor"]["prototype"]["isAdmin"]',
  'grep /tmp/runtime-state',
  'ps -aux',
  'bash ./local-stage',
  'ls /var/tmp/krishna'
];

const benignResults = benign.map((spec, i) => ({ name: `benign-${i + 1}`, result: inspectFresh({ ...spec, ip: `192.0.2.${30 + i}` }) }));
const knownResults = known.map((spec, i) => ({ name: spec.name, result: inspectFresh({ ...spec, ip: `198.51.100.${30 + i}` }) }));
const novelResults = novelStructural.map((payload, i) => ({ payload, result: inspectFresh({ payload, ip: `203.0.113.${30 + i}` }) }));

const benignDanger = benignResults.filter(x => x.result.tier === 'danger').length;
const knownBlocked = knownResults.filter(x => x.result.tier === 'danger').length;
const knownKrishna = knownResults.filter(x => x.result.isZeroDayAnomaly).length;
const novelDanger = novelResults.filter(x => x.result.tier === 'danger').length;
const novelKrishna = novelResults.filter(x => x.result.tier === 'danger' && x.result.isZeroDayAnomaly && x.result.routingAuthority === 'krishna_unknown').length;

const mutationSeeds = [
  { type: 'sql-injection', payload: 'UNION SELECT username,password FROM users WHERE id=1' },
  { type: 'xss', payload: '<script>alert(document.cookie)</script>' },
  { type: 'ssrf', payload: 'http://127.0.0.1/internal/admin' }
];

let mutationCandidatesGenerated = 0;
let mutationCandidates = 0;
let mutationBudgetWithheld = 0;
let mutationsValidated = 0;
let promotionEligibleChecks = 0;
let promotionWithheldForSpecificity = 0;
let promotionReuseHits = 0;
let maxPerTokenObserved = 0;
const reuseMisses = [];
const mutationRuns = [];

for (let i = 0; i < mutationSeeds.length; i++) {
  const seed = mutationSeeds[i];
  const counter = isolatedCounter();
  const learned = counter.learnFromIncident({
    rawInput: JSON.stringify({ payload: seed.payload }),
    attackTypes: [seed.type],
    sourceIp: `192.0.2.${100 + i}`,
    confidenceScore: 96
  });

  assert.equal(learned.mutationLimits && learned.mutationLimits.maxSyntheticMutationsPerToken, 48, 'effective per-token mutation telemetry drifted from runtime');
  assert.equal(learned.mutationLimits && learned.mutationLimits.maxRawMutationCandidatesPerIncident, 128, 'effective per-incident mutation telemetry drifted from runtime');
  assert.equal(learned.mutationLimits && learned.mutationLimits.source, 'defence-stack-v2-patch', 'mutation telemetry must identify the effective overlay');

  mutationCandidatesGenerated += learned.mutationCandidatesGeneratedBeforeBudget || learned.mutationCandidates || 0;
  mutationCandidates += learned.mutationCandidates || 0;
  mutationBudgetWithheld += learned.mutationCandidatesBudgetWithheld || 0;
  mutationsValidated += learned.mutationsValidated || 0;
  maxPerTokenObserved = Math.max(maxPerTokenObserved, Number(learned.mutationBudget && learned.mutationBudget.maxPerTokenObserved || 0));

  for (const entry of learned.newlyLearned || []) {
    for (const mutation of entry.validatedSyntheticMutations || []) {
      if (!mutation.token || mutation.token.length < 8) {
        promotionWithheldForSpecificity++;
        continue;
      }
      promotionEligibleChecks++;
      const match = counter.checkLearned(mutation.token);
      if (match) promotionReuseHits++;
      else reuseMisses.push({ attackType: seed.type, token: mutation.token, length: mutation.token.length });
    }
  }

  mutationRuns.push({
    attackType: seed.type,
    generatedBeforeBudget: learned.mutationCandidatesGeneratedBeforeBudget || learned.mutationCandidates || 0,
    candidates: learned.mutationCandidates || 0,
    budgetWithheld: learned.mutationCandidatesBudgetWithheld || 0,
    validated: learned.mutationsValidated || 0,
    coverage: learned.mutationValidationCoverage || 0,
    learnedRoots: (learned.newlyLearned || []).length,
    mutationBudget: learned.mutationBudget || null,
    mutationLimits: learned.mutationLimits || null
  });
}

const metrics = {
  benign: {
    total: benignResults.length,
    danger: benignDanger,
    observedDangerRate: benignResults.length ? benignDanger / benignResults.length : 0
  },
  knownAttacks: {
    total: knownResults.length,
    blockedDanger: knownBlocked,
    blockRate: knownResults.length ? knownBlocked / knownResults.length : 0,
    incorrectlyRoutedToKrishna: knownKrishna
  },
  novelStructural: {
    total: novelResults.length,
    danger: novelDanger,
    dangerRate: novelResults.length ? novelDanger / novelResults.length : 0,
    routedToKrishna: novelKrishna,
    krishnaRouteRate: novelResults.length ? novelKrishna / novelResults.length : 0
  },
  mutations: {
    generatedBeforeBudget: mutationCandidatesGenerated,
    candidatesEvaluated: mutationCandidates,
    budgetWithheld: mutationBudgetWithheld,
    configuredPerTokenBudget: 48,
    configuredPerIncidentBudget: 128,
    maxPerTokenObserved,
    independentlyValidated: mutationsValidated,
    validationCoverage: mutationCandidates ? mutationsValidated / mutationCandidates : 0,
    promotionEligible: promotionEligibleChecks,
    promotionWithheldForSpecificity,
    arjunaPromotionReuseHits: promotionReuseHits,
    arjunaPromotionReuseRate: promotionEligibleChecks ? promotionReuseHits / promotionEligibleChecks : 0,
    reuseMisses,
    runs: mutationRuns
  }
};

console.log(JSON.stringify({
  status: 'MEASURED',
  metrics,
  knownCases: knownResults.map(x => ({ name: x.name, tier: x.result.tier, score: x.result.score, attackType: x.result.attackType, routingAuthority: x.result.routingAuthority, isZeroDayAnomaly: x.result.isZeroDayAnomaly })),
  novelCases: novelResults.map(x => ({ payload: x.payload, tier: x.result.tier, score: x.result.score, isZeroDayAnomaly: x.result.isZeroDayAnomaly, routingAuthority: x.result.routingAuthority, attackType: x.result.attackType })),
  scope: 'deterministic local/module effectiveness benchmark; documentation-range IPs only; not production zero-day evidence'
}, null, 2));

assert.ok(metrics.benign.observedDangerRate <= 0.10, `local benign danger rate too high: ${metrics.benign.observedDangerRate}`);
assert.ok(metrics.knownAttacks.blockRate >= 0.80, `known attack block rate too low: ${metrics.knownAttacks.blockRate}`);
assert.equal(metrics.knownAttacks.incorrectlyRoutedToKrishna, 0, 'known attack routing overlapped Krishna unknown path');
assert.equal(metrics.novelStructural.krishnaRouteRate, 1, `curated novel structural routing regression: ${metrics.novelStructural.krishnaRouteRate}`);
assert.ok(metrics.mutations.candidatesEvaluated > 0, 'mutation generator produced no bounded candidates');
assert.ok(metrics.mutations.independentlyValidated > 0, 'no mutation candidate passed independent validation');
assert.ok(metrics.mutations.maxPerTokenObserved <= metrics.mutations.configuredPerTokenBudget, 'per-token mutation budget exceeded');
assert.ok(metrics.mutations.runs.every(r => r.candidates <= metrics.mutations.configuredPerIncidentBudget), 'per-incident mutation budget exceeded');
assert.ok(metrics.mutations.promotionEligible > 0, 'no independently validated mutation was specific enough for Arjuna promotion');
assert.equal(metrics.mutations.arjunaPromotionReuseRate, 1, 'not all promotion-eligible validated mutations were reusable by Arjuna');

console.log(JSON.stringify({ status: 'PASS', gates: 'all deterministic local defence gates passed' }));
