const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const test = require('node:test');

function harness(fetchImpl) {
  const redirects = [];
  const appends = [];
  let setup;
  let click;
  const button = {
    setAttribute() {}, addEventListener(_, handler) { click = handler; }, disabled: false,
  };
  const host = { attachShadow: () => ({ append() {} }) };
  const document = {
    getElementById: () => null,
    createElement: (tag) => tag === 'button' ? button : tag === 'div' ? host : {},
    body: { append: (node) => appends.push(node) },
  };
  const location = {
    href: 'https://comfy.example/', origin: 'https://comfy.example', pathname: '/',
    assign: (url) => redirects.push(url),
  };
  const alerts = [];
  const window = { fetch: fetchImpl, location, alert: (message) => alerts.push(message) };
  const context = vm.createContext({
    window, document, URL,
    requestAnimationFrame: (callback) => callback(),
    fetch: (...args) => window.fetch(...args),
    app: { registerExtension: (extension) => { setup = extension.setup; } },
  });
  const source = fs.readFileSync('web/aegio.js', 'utf8').replace(/^import .*?;\s*/, '');
  vm.runInContext(source + '\nglobalThis.startWatch = watchForExpiredSession; globalThis.mount = mountSignOut;', context);
  return { context, window, redirects, alerts, appends, button, click: () => click(), setup: () => setup() };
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

test('setup only mounts sign-out for an authenticated session', async () => {
  const unauthenticated = harness(async () => ({
    ok: true, json: async () => ({ configured: true, authenticated: false }),
  }));
  unauthenticated.setup();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(unauthenticated.appends.length, 0);

  const authenticated = harness(async () => ({
    ok: true, json: async () => ({ configured: true, authenticated: true }),
  }));
  authenticated.setup();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(authenticated.appends.length, 1);
});

test('successful logout redirects', async () => {
  const h = harness(async () => ({ ok: true, status: 200 }));
  h.context.mount();
  await h.click();
  assert.deepEqual(h.redirects, ['/aegio/login']);
});
