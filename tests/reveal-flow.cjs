const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('public/assets/app.js', 'utf8');
const start = source.indexOf("$('#form').addEventListener('submit'");
const end = source.indexOf("$('#form-email').addEventListener('submit'", start);
assert(start >= 0 && end > start, 'Scan handler not found');

let submit;
let finishPerformance;
const performance = new Promise((resolve) => { finishPerformance = resolve; });
const elements = new Map();
function element(selector) {
  if (!elements.has(selector)) {
    elements.set(selector, {
      value: selector === '#url' ? 'example.com' : '',
      addEventListener(_type, callback) { submit = callback; },
      scrollIntoView() {},
    });
  }
  return elements.get(selector);
}
const state = { piliers: [], revealRun: 0 };
const context = {
  $: element,
  etat: state,
  post: (_endpoint, payload) => {
    if (!payload.groupe) return performance;
    return Promise.resolve({ url: 'https://example.com/', audit_token: payload.groupe, piliers: [{ id: payload.groupe }] });
  },
  peindre() {}, afficheAnalyse() {}, animeAnalyse: async () => {},
  actualiseCarteAnalyse() {}, attendre() {}, afficheErreur(error) { throw error; },
};
vm.runInNewContext(source.slice(start, end), context);

(async () => {
  const pending = submit({ preventDefault() {} });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(state.revealReady.entretien, true, 'Maintenance should complete while performance is pending');
  assert.equal(state.revealReady.performance, undefined);
  finishPerformance({ piliers: [{ id: 'performance' }], audit_token: 'performance' });
  await pending;
  assert.equal(state.revealReady.performance, true);
  console.log('Scan results are revealed independently.');
})().catch((error) => { console.error(error); process.exitCode = 1; });
