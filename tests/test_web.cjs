const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const test = require('node:test');

function harness(fetchImpl) {
  const redirects = [];
  let click;
  const button = {
    setAttribute() {}, addEventListener(_, handler) { click = handler; }, disabled: false,
  };
  const host = { attachShadow: () => ({ append() {} }) };
  const document = {
    getElementById: () => null,
    createElement: (tag) => tag === 'button' ? button : tag === 'div' ? host : {},
    body: { append() {} },
  };
  const location = {
    href: 'https://comfy.example/', origin: 'https://comfy.example', pathname: '/',
    assign: (url) => redirects.push(url),
  };
  const alerts = [];
  const window = { fetch: fetchImpl, location, alert: (message) => alerts.push(message) };
  const context = vm.createContext({ window, document, URL, fetch: (...args) => window.fetch(...args), app: { registerExtension() {} } });
  const source = fs.readFileSync('web/aegio.js', 'utf8').replace(/^import .*?;\s*/, '');
  vm.runInContext(source + '\nglobalThis.startWatch = watchForExpiredSession; globalThis.mount = mountSignOut;', context);
  return { context, window, redirects, alerts, button, click: () => click() };
}

test('unrelated 401 does not redirect; expired Aegio session does', async () => {
  let checks = 0;
  const h = harness(async (url) => {
    if (url === '/aegio/session') {
      checks++;
      return { ok: true, json: async () => ({ configured: true, authenticated: false }) };
    }
    return { status: 401 };
  });
  h.context.startWatch();
  await h.window.fetch('https://other.example/api');
  assert.equal(checks, 0);
  assert.equal(h.redirects.length, 0);
  await h.window.fetch('/api/queue');
  assert.equal(checks, 1);
  assert.deepEqual(h.redirects, ['/aegio/login']);
});

test('logout error keeps user on page and permits retry', async () => {
  const h = harness(async () => ({ ok: false, status: 500 }));
  h.context.mount();
  await h.click();
  assert.equal(h.button.disabled, false);
  assert.equal(h.redirects.length, 0);
  assert.equal(h.alerts.length, 1);
});

test('successful logout redirects', async () => {
  const h = harness(async () => ({ ok: true, status: 200 }));
  h.context.mount();
  await h.click();
  assert.deepEqual(h.redirects, ['/aegio/login']);
});
