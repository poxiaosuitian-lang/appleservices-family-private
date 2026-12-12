// Offline fixtures: delayed requests exercise login without contacting Apple.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const web = path.join(__dirname, '../internal/dashboard/web');

(async () => {
  const browser = await chromium.launch({ headless: true, ...(process.env.BROWSER_CHANNEL ? { channel: process.env.BROWSER_CHANNEL } : {}) });
  try {
    const page = await browser.newPage();
    const errors = [], mutations = [], views = [];
    const accounts = Array.from({ length: 40 }, (_, i) => ({ id: `fixture-${i}`, name: `Fixture ${i}`, running: true, authenticated: true }));
    const devices = Array.from({ length: 20 }, (_, i) => ({ name: `Device ${i}`, model: 'iPhone' }));
    const snapshot = selected => ({ selected, accounts, devices, login_account: 'fixture@example.test', status: { running: true, authenticated: true, state: 'online', pid: 1 }, control_ready: true });
    let holdView = false, delayedView, delayedLogin;
    page.on('pageerror', error => errors.push(error.message));
    // Keep polling deterministic; individual refreshes are exercised below.
    await page.addInitScript(() => {
      const interval = window.setInterval;
      window.setInterval = (callback, delay, ...args) => delay === 2500 ? 0 : interval(callback, delay, ...args);
    });
    await page.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.hostname !== 'dashboard.test') return route.abort();
      if (url.pathname === '/api/proxy' && route.request().method() === 'GET') {
        return route.fulfill({ json: { configured: false } });
      }
      if (url.pathname === '/api/view') {
        const selected = url.searchParams.get('account') || 'fixture-0';
        views.push(selected);
        if (holdView) {
          holdView = false;
          delayedView = () => route.fulfill({ json: snapshot(selected) });
          return;
        }
        return route.fulfill({ json: snapshot(selected) });
      }
      if (['/api/accounts/add', '/api/start'].includes(url.pathname)) {
        mutations.push({ path: url.pathname, account: url.searchParams.get('account'), body: route.request().postDataJSON() });
        delayedLogin = result => route.fulfill({ json: result });
        return;
      }
      if (url.pathname.startsWith('/api/')) {
        mutations.push({ path: url.pathname });
        return route.fulfill({ json: { ok: false } });
      }
      const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (!['index.html', 'app.js', 'app.css'].includes(file)) return route.abort();
      return route.fulfill({ contentType: file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html', body: fs.readFileSync(path.join(web, file), 'utf8') });
    });
    await page.goto('http://dashboard.test');
    await page.waitForFunction(() => current?.selected === 'fixture-0' && !pollRequest);

    const initial = snapshot('fixture-0');
    // A saved iCloud checkpoint must not refresh in the background after
    // the worker reports a restriction, even if the timer is already queued.
    for (const [state, label] of [['account_inactive', '非活跃'], ['account_disabled', '已停用'], ['account_locked', '已锁定']]) {
      const view = structuredClone(initial);
      Object.assign(view.status, { state, running: false, authenticated: false, verification_required: true });
      Object.assign(view.accounts[0], { state, running: false, authenticated: false, icloud_activated: true });
      Object.assign(view, {
        icloud_activated: true, storage: { total_bytes: 100, used_bytes: 0, available_bytes: 100 },
        storage_stale: true, storage_checked_at: '2025-01-01T00:00:00Z', storage_plan: { plans: [] },
        storage_plan_stale: true, storage_plan_checked_at: '2025-01-01T00:00:00Z'
      });
      await page.evaluate(v => {
        scheduleAutoRefresh(v, true);
        if (autoRefreshScheduled) throw new Error('restricted account scheduled a refresh');
        const healthy = structuredClone(v);
        healthy.status = { running: true, authenticated: true, state: 'online' };
        render(healthy);
        if (!autoRefreshScheduled) throw new Error('missing pending refresh in test fixture');
        render(v);
      }, view);
      await page.waitForFunction(() => !autoRefreshScheduled);
      assert.equal(await page.locator('#statusBadge').innerText(), label);
      assert((await page.locator('#accountList .account-item').first().innerText()).includes(label));
      assert.match(await page.locator('#sessionDescription').innerText(), /iforgot\.apple\.com/);
      assert.equal(await page.locator('#renewState').innerText(), '已暂停');
      for (const id of ['storageCacheNote', 'planCacheNote']) assert.match(await page.locator('#' + id).textContent(), /本地缓存/);
      for (const id of ['storageButton', 'familyRefreshButton', 'codeButton']) assert(await page.locator('#' + id).isDisabled());
      assert.equal(await page.locator('#smsPanel').evaluate(e => e.hidden), true);
      assert.deepEqual(mutations, []);
    }
    assert.equal(await page.evaluate(() => {
      const key = autoRefreshKey('storage', 'orphan');
      localStorage.setItem(autoRefreshAttemptKey(key), JSON.stringify({status: 'refreshing', at: Date.now() - 151000}));
      return autoRefreshAttempted(key);
    }), false);
    for (const state of ['verification_required', 'reconnect_required', 'awaiting_device_code', 'auto_reconnecting']) {
      const view = structuredClone(initial);
      const challenge = state === 'awaiting_device_code';
      const automatic = state === 'auto_reconnecting';
      Object.assign(view.status, { state, authenticated: false, verification_required: challenge || state === 'verification_required' });
      Object.assign(view.accounts[0], { state, authenticated: false });
      await page.evaluate(v => render(v), view);
      assert.equal(await page.locator('#smsPanel').evaluate(e => e.hidden), !challenge);
      assert.equal(await page.locator('#startButton').evaluate(e => e.hidden), challenge || automatic);
      if (automatic) assert.match(await page.locator('#sessionTitle').innerText(), /自动重新登录/);
      assert(!(await page.locator('#sessionDescription').innerText()).includes('绑定手机号'));
      assert((await page.locator('#accountList .account-item').first().innerText()).includes(challenge ? '待验证' : automatic ? '连接中' : '需重连'));
    }
    await page.evaluate(v => render(v), initial);

    // Repeated unchanged views preserve nodes and keyboard focus.
    assert.equal(await page.evaluate(() => {
      const account = $('accountList').firstChild, device = $('deviceGrid').firstChild;
      account.focus();
      for (let i = 0; i < 10; i++) render(structuredClone(current));
      return account === $('accountList').firstChild && device === $('deviceGrid').firstChild && document.activeElement === account;
    }), true);
    await page.evaluate(() => {
      const next = structuredClone(current);
      next.accounts[0].name = 'Updated fixture';
      next.devices[0].name = 'Updated device';
      render(next);
    });
    assert.match(await page.locator('#accountList').innerText(), /Updated fixture/);
    assert.match(await page.locator('#deviceGrid').innerText(), /Updated device/);

    // A scheduled cache refresh must yield when the user opens login.
    await page.evaluate(() => {
      scheduleAutoRefresh({ storage: { total_bytes: 1 }, storage_stale: true, storage_checked_at: 'fixture' }, true);
      openLogin('add');
    });
    await page.waitForFunction(() => !autoRefreshScheduled);
    await page.evaluate(() => scheduleAutoRefresh({ storage: { total_bytes: 1 }, storage_stale: true }, true));
    assert.equal(await page.evaluate(() => autoRefreshScheduled), false);
    assert.deepEqual(mutations, []);

    // A slow old-account read must not delay the new account after submission.
    holdView = true;
    const oldView = page.waitForRequest(request => request.url().includes('/api/view'));
    await page.evaluate(() => { void poll(); });
    await oldView;
    await page.locator('#appleID').fill('new@example.test');
    await page.locator('#password').fill('synthetic-password');
    await page.locator('#loginForm button[type=submit]').click();
    await page.waitForFunction(() => loginSubmitting);
    assert.equal(await page.locator('#loginForm button[type=submit]').innerText(), '正在添加…');
    assert.equal(await page.locator('#loginForm').getAttribute('aria-busy'), 'true');
    assert(await page.locator('#password').isDisabled());
    assert.equal(await page.locator('#password').inputValue(), '');
    await page.evaluate(() => $('loginForm').dispatchEvent(new Event('submit', { cancelable: true })));
    assert.equal(mutations.length, 1);
    assert.equal(mutations[0].body.password, 'synthetic-password');
    const readsBeforeCompletion = views.length;
    accounts.push({ id: 'new-fixture', name: 'New fixture' });
    await delayedLogin({ ok: true, account_id: 'new-fixture', message: '正在连接 Apple，请稍等' });
    await page.waitForFunction(() => current?.selected === 'new-fixture' && !busy && !pollRequest);
    assert.equal(views.length, readsBeforeCompletion + 1);
    assert.equal(views.at(-1), 'new-fixture');
    assert.equal(await page.locator('#loginDialog').evaluate(dialog => dialog.open), false);
    await delayedView();
    assert.equal(await page.evaluate(() => selectedAccount), 'new-fixture');
    assert.doesNotMatch(await page.locator('#lastUpdated').innerText(), /中断/);
    assert.equal(await page.evaluate(() => JSON.stringify(localStorage).includes('synthetic-password')), false);

    // A failed request unlocks and focuses the password field for retry.
    await page.locator('#addAccountButton').click();
    await page.locator('#appleID').fill('retry@example.test');
    await page.locator('#password').fill('synthetic-retry');
    await page.locator('#loginForm button[type=submit]').click();
    await page.waitForFunction(() => loginSubmitting);
    await delayedLogin({ ok: false, message: 'Fixture login failed' });
    await page.waitForFunction(() => !loginSubmitting && !pollRequest);
    assert.equal(await page.locator('#loginDialog').evaluate(dialog => dialog.open), true);
    assert(await page.locator('#loginForm button[type=submit]').isEnabled());
    assert.equal(await page.locator('#password').inputValue(), '');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'password');
    assert.match(await page.locator('#notice').innerText(), /Fixture login failed/);

    // Reconnect captures its original mode even if the dialog is closed mid-request.
    await page.locator('#closeLogin').click();
    await page.evaluate(() => openLogin('reconnect'));
    await page.locator('#password').fill('synthetic-reconnect');
    await page.locator('#loginForm button[type=submit]').click();
    await page.waitForFunction(() => loginSubmitting);
    await page.locator('#closeLogin').click();
    await page.locator('#addAccountButton').click();
    assert.equal(await page.evaluate(() => loginMode), 'reconnect');
    assert.equal(mutations.at(-1).path, '/api/start');
    assert.equal(mutations.at(-1).account, 'new-fixture');
    await delayedLogin({ ok: true, message: 'Fixture reconnect started' });
    await page.waitForFunction(() => !busy && !pollRequest);

    // Remembered password allows blank-password reconnect without re-typing it.
    const withSaved = snapshot('fixture-0');
    withSaved.status.password_remembered = true;
    await page.evaluate(v => { render(v); openLogin('reconnect'); }, withSaved);
    assert.equal(await page.locator('#password').getAttribute('required'), null);
    assert.equal(await page.locator('#rememberPassword').isChecked(), true);
    await page.locator('#loginForm button[type=submit]').click();
    await page.waitForFunction(() => loginSubmitting);
    assert.equal(mutations.at(-1).path, '/api/start');
    assert.equal(mutations.at(-1).body.password, '');
    assert.equal(mutations.at(-1).body.remember_password, true);
    await delayedLogin({ ok: true, message: 'Reused saved password' });
    await page.waitForFunction(() => !busy && !pollRequest);

    // Sidebar switching also supersedes a slow read without waiting for the timer.
    holdView = true;
    const pendingView = page.waitForRequest(request => request.url().includes('/api/view'));
    await page.evaluate(() => { void poll(); });
    await pendingView;
    await page.locator('#accountList .account-item').nth(1).click();
    await page.waitForFunction(() => current?.selected === 'fixture-1' && !pollRequest);
    await delayedView();
    assert.equal(await page.evaluate(() => selectedAccount), 'fixture-1');
    assert.deepEqual(errors, []);
    console.log('PASS: immediate login feedback, single refresh, stale-request cancellation, retry, reconnect, cache refresh deferral and stable list nodes (offline)');
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
