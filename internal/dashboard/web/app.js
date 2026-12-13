'use strict';
const $ = id => document.getElementById(id), token = document.querySelector('meta[name="app-token"]').content;
let loginMode = 'reconnect', loginAccount = '', current = null, busy = false, privateCode = '', privateCodeKind = '', hideAt = 0, codeTotalMs = 60000, lastState = '', lastQuery = '', lastRefresh = '', lastRequest = '', noticeTimer, selectedAccount = localStorage.getItem('selected-account') || '', familyInfo = null, familyAccount = '', familyCheckedAt = '', familyStale = false, storageAccount = '', storageCheckedAt = '', planAccount = '', planCheckedAt = '', poolOrganizerAccount = localStorage.getItem('family-organizer-account') || '', poolOrganizerName = localStorage.getItem('family-organizer-name') || '', purchaseAction = '', purchaseLabel = '', hmeInfo = null, hmeAccount = '', hmeCandidate = '', hmeFilter = 'active', hmeVisible = 100, hmeEditing = '', activationInfo = null, activationAccount = '', autoRefreshScheduled = false;
let storeAuthReady = false, storeAuthAccount = '', storeAuthPID = 0, storeAuthRefresh = '';
let giftOwner = '', giftPID = 0;
let purchaseFlowRunning = false;
let subscriptionStatusLoading = false;
let verificationContext = '';
let appPasswordOwner = '', appPasswordPID = 0;
let serverSyncAccount = '', serverSyncPID = 0;
let loginSubmitting = false, accountsRenderKey = '', devicesRenderKey = '';

const themeMedia = window.matchMedia?.('(prefers-color-scheme: dark)');
let themePref = localStorage.getItem('appleservices:theme') || 'light';
function applyTheme(pref) {
  themePref = ['light', 'dark', 'auto'].includes(pref) ? pref : 'light';
  const resolved = themePref === 'auto' ? (themeMedia?.matches ? 'dark' : 'light') : themePref;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themePref = themePref;
  const btn = $('themeToggle');
  if (btn) {
    const label = themePref === 'auto' ? '外观：跟随系统（点击切换浅色）' : themePref === 'dark' ? '外观：深色模式（点击切换跟随系统）' : '外观：浅色模式（点击切换深色）';
    btn.title = label;
    btn.setAttribute('aria-label', label);
  }
}
applyTheme(themePref);
themeMedia?.addEventListener?.('change', () => { if (themePref === 'auto') applyTheme('auto'); });
$('themeToggle')?.addEventListener('click', () => {
  const next = themePref === 'light' ? 'dark' : themePref === 'dark' ? 'auto' : 'light';
  try { localStorage.setItem('appleservices:theme', next); } catch {}
  applyTheme(next);
});

const autoRefreshState = new Map();
const autoRefreshOwner = (globalThis.crypto?.randomUUID?.() || Math.random().toString(36).slice(2));
function autoRefreshLeaseKey(account) { return 'appleservices:auto-refresh:' + account; }
function autoRefreshAttemptKey(key) { return 'appleservices:auto-attempt:' + key; }
function acquireAutoRefreshLease(account) {
  try {
    const key = autoRefreshLeaseKey(account), now = Date.now();
    let lease = {};
    try { lease = JSON.parse(localStorage.getItem(key) || '{}'); } catch {}
    if (lease.owner && lease.owner !== autoRefreshOwner && Number(lease.expires) > now) return false;
    localStorage.setItem(key, JSON.stringify({ owner: autoRefreshOwner, expires: now + 150000 }));
    return JSON.parse(localStorage.getItem(key) || '{}').owner === autoRefreshOwner;
  } catch { return true; }
}
function renewAutoRefreshLease(account) {
  try {
    const key = autoRefreshLeaseKey(account), lease = JSON.parse(localStorage.getItem(key) || '{}');
    if (lease.owner === autoRefreshOwner) localStorage.setItem(key, JSON.stringify({ owner: autoRefreshOwner, expires: Date.now() + 150000 }));
  } catch {}
}
function releaseAutoRefreshLease(account) {
  try {
    const key = autoRefreshLeaseKey(account), lease = JSON.parse(localStorage.getItem(key) || '{}');
    if (lease.owner === autoRefreshOwner) localStorage.removeItem(key);
  } catch {}
}
function autoRefreshAttemptStatus(key) {
  try {
    const value = JSON.parse(localStorage.getItem(autoRefreshAttemptKey(key)) || '{}');
    // An interrupted tab must not leave the cache marked busy indefinitely.
    if (value.status === 'refreshing' && !(Number(value.at) + 150000 > Date.now())) return '';
    return value.status || '';
  } catch { return ''; }
}
function autoRefreshAttempted(key) { return !!autoRefreshAttemptStatus(key); }
function markAutoRefreshAttempt(key, status = 'refreshing') {
  try { localStorage.setItem(autoRefreshAttemptKey(key), JSON.stringify({ status, owner: autoRefreshOwner, at: Date.now() })); } catch {}
}
function clearAutoRefreshAttempt(key) { try { localStorage.removeItem(autoRefreshAttemptKey(key)); } catch {} }

const time = value => {
  if (!value || value.startsWith('0001')) return '—';
  return new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', timeZone: 'Asia/Singapore', hour12: false }).format(new Date(value));
};
async function api(path, data, { signal, account } = {}) {
  const targetAccount = account !== undefined ? account : selectedAccount;
  const suffix = path === 'view' && !targetAccount ? '' : (targetAccount ? '?account=' + encodeURIComponent(targetAccount) : '');
  const response = await fetch('/api/' + path + suffix, {
    method: data === undefined ? 'GET' : 'POST',
    headers: { 'X-App-Token': token, 'Content-Type': 'application/json' },
    body: data === undefined ? undefined : JSON.stringify(data),
    cache: 'no-store',
    signal
  });
  if (!response.ok) {
    if ((path === 'sync-profiles' || path === 'sync-recovery' || path === 'proxy' || path === 'proxy/test') && response.status === 400) {
      const error = await response.json();
      throw new Error(error.message || '操作失败，请检查输入');
    }
    throw new Error(response.status === 403 ? '请刷新面板后重试' : '操作未完成，请稍后重试');
  }
  return response.json();
}
function notice(message, error = false) {
  $('notice').textContent = message;
  $('notice').classList.toggle('error', error);
  $('notice').hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { $('notice').hidden = true; }, 6500);
}
function activity(text, when = new Date().toISOString()) {
  const list = $('activityList');
  list.querySelector('.empty-activity')?.remove();
  const entry = document.createElement('div');
  entry.className = 'activity-entry';
  const label = document.createElement('span');
  label.textContent = text;
  const stamp = document.createElement('time');
  stamp.textContent = time(when);
  entry.append(label, stamp);
  list.prepend(entry);
  while (list.children.length > 5) list.lastElementChild.remove();
}

function renderCodeSlots(chars) {
  const box = $('codeDisplay');
  box.replaceChildren();
  for (let i = 0; i < 6; i++) {
    if (i === 3) {
      const sep = document.createElement('span');
      sep.className = 'otp-sep';
      box.append(sep);
    }
    const slot = document.createElement('span');
    slot.className = 'otp-digit';
    slot.textContent = chars[i] || '•';
    box.append(slot);
  }
}
function clearCode() {
  privateCode = '';
  privateCodeKind = '';
  hideAt = 0;
  $('codeCardTitle').textContent = '验证码';
  $('codeDisplay').classList.remove('shown');
  renderCodeSlots(['•', '•', '•', '•', '•', '•']);
  $('codeTimerFill')?.setAttribute('width', '0');
  $('codeDetail').textContent = codeIdleMessage(current);
  $('copyButton').disabled = true;
}
function deviceVerificationNeeded(status) {
  return !!status?.running && !!status.authenticated && status.state === 'device_identity_refresh_required';
}
function codeIdleMessage(view) {
  if (view?.local_code_available && !view?.status?.running) return '本机生成，是否有效以 Apple 验证结果为准。';
  if (deviceVerificationNeeded(view?.status)) return '设备会话需验证，可停止后台后取本机验证码。';
  const status = view?.status || {};
  if (status.state === 'awaiting_device_code' && status.local_verification === 'request_failed') return '验证码发送请求未完成，请改用其他验证方式';
  if (status.state === 'awaiting_device_code' && status.local_verification === 'failed') return '本机验证未完成，请使用受信任设备或短信验证码';
  return '';
}
function showCode(result) {
  privateCode = result.code;
  privateCodeKind = result.code_kind || '';
  $('codeCardTitle').textContent = privateCodeKind === 'circle' ? '设备配对码' : privateCodeKind === 'local-device' ? '本机验证码' : '登录验证码';
  hideAt = new Date(result.hide_at).getTime();
  if (!Number.isFinite(hideAt)) hideAt = Date.now() + 60000;
  codeTotalMs = Math.max(1000, hideAt - Date.now());
  renderCodeSlots(String(privateCode).padEnd(6, '•').slice(0, 6).split(''));
  $('codeDisplay').classList.add('shown');
  $('copyButton').disabled = false;
  tickCode();
  if (result.message) notice(result.message);
}
function tickCode() {
  if (!privateCode) return;
  const remainingMs = Math.max(0, hideAt - Date.now());
  const seconds = Math.ceil(remainingMs / 1000);
  if (!seconds) { clearCode(); return; }
  const ratio = Math.min(1, Math.max(0, remainingMs / codeTotalMs));
  $('codeTimerFill')?.setAttribute('width', String(Math.round(ratio * 1000)));
  $('codeDetail').textContent = (privateCodeKind === 'circle' ? '官方客户端配对码 · ' : privateCodeKind === 'local-device' ? '本机生成 · ' : '') + seconds + ' 秒后自动隐藏';
}

function deviceIcon(device) {
  const label = (device.model + ' ' + device.name).toLowerCase();
  if (label.includes('windows')) {
    return '<svg viewBox="0 0 28 28" fill="none" aria-hidden="true"><rect x="4.5" y="4.5" width="8.5" height="8.5" rx="2" fill="currentColor" fill-opacity="0.16" stroke="currentColor" stroke-width="1.6"/><rect x="15" y="4.5" width="8.5" height="8.5" rx="2" fill="currentColor" fill-opacity="0.1" stroke="currentColor" stroke-width="1.6"/><rect x="4.5" y="15" width="8.5" height="8.5" rx="2" fill="currentColor" fill-opacity="0.1" stroke="currentColor" stroke-width="1.6"/><rect x="15" y="15" width="8.5" height="8.5" rx="2" fill="currentColor" fill-opacity="0.16" stroke="currentColor" stroke-width="1.6"/></svg>';
  }
  if (label.includes('iphone') || label.includes('ipad')) {
    return '<svg viewBox="0 0 28 28" fill="none" aria-hidden="true"><rect x="8" y="3.2" width="12" height="21.6" rx="3.2" fill="currentColor" fill-opacity="0.08" stroke="currentColor" stroke-width="1.65"/><path d="M12.2 6.2h3.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><path d="M12.4 22h3.2" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-opacity="0.55"/></svg>';
  }
  return '<svg viewBox="0 0 28 28" fill="none" aria-hidden="true"><rect x="4.5" y="5.5" width="19" height="13" rx="2.2" fill="currentColor" fill-opacity="0.08" stroke="currentColor" stroke-width="1.65"/><path d="M2.5 21.2h23" stroke="currentColor" stroke-width="1.75" stroke-linecap="round"/><path d="M11.5 18.8h5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-opacity="0.55"/></svg>';
}

function renderDevices(devices, status = current?.status || {}) {
  const key = JSON.stringify([selectedAccount, devices || [], devices?.length ? null : [status.state, status.running]]);
  if (key === devicesRenderKey) return;
  devicesRenderKey = key;
  const grid = $('deviceGrid');
  grid.replaceChildren();
  if (!devices?.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    const state = status?.state || '';
    if (state === 'device_identity_refresh_required' || state === 'device_query_failed') {
      empty.textContent = '设备列表读取失败，请重新连接当前账号后再试';
    } else if (state === 'refresh_failed') {
      empty.textContent = '登录续期暂未完成，设备列表暂不可用';
    } else if (status?.running) {
      empty.textContent = '正在同步设备列表…';
    } else {
      empty.textContent = '暂无设备';
    }
    grid.append(empty);
    return;
  }
  for (const device of [...devices].sort((a, b) => Number(b.installation) - Number(a.installation))) {
    const card = document.createElement('article');
    card.className = 'device-card' + (device.installation ? ' installation' : '');
    const icon = document.createElement('div');
    icon.className = 'device-icon';
    icon.innerHTML = deviceIcon(device);
    const info = document.createElement('div');
    info.className = 'device-info';
    const name = document.createElement('h3');
    name.textContent = device.name || 'Apple 设备';
    const model = document.createElement('p');
    model.textContent = device.model || '已关联设备';
    info.append(name, model);
    const tags = document.createElement('div');
    tags.className = 'device-tags';
    if (device.installation) {
      const tag = document.createElement('span');
      tag.className = 'device-tag blue';
      tag.textContent = '本机登记';
      tags.append(tag);
    }
    if (device.trusted === true) {
      const tag = document.createElement('span');
      tag.className = 'device-tag green';
      tag.textContent = '受信任';
      tags.append(tag);
    }
    if (device.current && !device.installation) {
      const tag = document.createElement('span');
      tag.className = 'device-tag';
      tag.textContent = '当前认证设备';
      tags.append(tag);
    }
    if (tags.children.length) info.append(tags);
    card.append(icon, info);
    grid.append(card);
  }
}

function gib(value) { return value ? (value / 1073741824).toLocaleString('zh-CN', { maximumFractionDigits: 0 }) + 'GB' : '—'; }
function autoRefreshKey(kind, checkedAt) { return selectedAccount + '|' + kind + '|' + (checkedAt || 'none'); }
function cacheLabel(kind, checkedAt, stale) {
  if (restrictionLabel(current?.status?.state)) return '本地缓存 · ' + time(checkedAt);
  if (!stale) return '已保存 · ' + (checkedAt ? time(checkedAt) : '刚刚');
  const key = autoRefreshKey(kind, checkedAt), state = autoRefreshState.get(key) || autoRefreshAttemptStatus(key);
  if (state === 'refreshing') return '正在后台核验 Apple…';
  if (state === 'failed') return '自动核验失败 · ' + (checkedAt ? time(checkedAt) : '刚刚');
  return '等待后台核验 · ' + (checkedAt ? time(checkedAt) : '刚刚');
}

function renderStorage(info, { checkedAt = '', stale = false } = {}) {
  storageAccount = selectedAccount;
  storageCheckedAt = checkedAt || '';
  const note = $('storageCacheNote'), visual = $('storageVisual');
  if (!info) {
    $('storageSummary').textContent = '';
    note.textContent = '尚无本地状态';
    note.classList.remove('stale');
    if (visual) visual.hidden = true;
    return;
  }
  const format = x => (x / 1073741824).toLocaleString('zh-CN', { maximumFractionDigits: 2 }) + ' GB';
  $('storageSummary').textContent = '已用 ' + format(info.used_bytes) + ' / ' + format(info.total_bytes) + ' · 可用 ' + format(info.available_bytes);
  note.textContent = cacheLabel('storage', checkedAt, stale);
  note.classList.toggle('stale', !!stale);
  if (visual) {
    visual.hidden = false;
    const ratio = info.total_bytes > 0 ? Math.min(1, Math.max(0, info.used_bytes / info.total_bytes)) : 0;
    const width = ratio > 0 ? Math.max(18, Math.round(ratio * 1000)) : 0;
    $('storageBarFill')?.setAttribute('width', String(width));
    visual.classList.toggle('high-usage', ratio >= 0.85);
    $('storageUsedStat').textContent = format(info.used_bytes);
    $('storageAvailStat').textContent = format(info.available_bytes);
    $('storageTotalStat').textContent = format(info.total_bytes);
    $('storagePercentStat').textContent = (ratio * 100).toLocaleString('zh-CN', { maximumFractionDigits: 1 }) + '%';
  }
}

function updateFamilyCacheMeta(checkedAt = '', stale = false, hasInfo = !!familyInfo) {
  familyCheckedAt = checkedAt || '';
  familyStale = !!stale;
  const shell = $('familyCard');
  shell.classList.remove('cache-stale');
  if (!hasInfo) {
    $('familyCacheNote').textContent = '尚无本地状态';
    $('familyRefreshButton').textContent = '读取 Apple 状态';
    return;
  }
  $('familyCacheNote').textContent = '上次刷新 · ' + (familyCheckedAt ? time(familyCheckedAt) : '刚刚');
  $('familyRefreshButton').textContent = '刷新家庭状态';
}

let renderedFamilyMother = false;
function selectedIsMother(view) {
  return isMotherAccount(view?.accounts?.find(account => account.id === view.selected) || {});
}
function renderFamily(info, { checkedAt = '', stale = false, animate = true } = {}) {
  renderedFamilyMother = current?.selected === selectedAccount && selectedIsMother(current);
  familyInfo = info || null;
  familyAccount = selectedAccount;
  const shell = $('familyCard'), card = $('familyStatus'), metrics = $('familyMetrics'), map = $('familyMap'), controls = $('familyControls'), removeControls = $('familyRemoveControls');
  card.className = 'family-status';
  updateFamilyCacheMeta(checkedAt, stale, !!info);
  $('familyDetail').textContent = '';
  $('familySafety').textContent = '';
  $('familySafety').hidden = true;
  if (!info) {
    $('familySummary').textContent = '尚未读取家庭状态';
    $('familyStatusChip').textContent = '待读取';
    metrics.hidden = true; map.hidden = true; controls.hidden = true; removeControls.hidden = true;
    return;
  }
  if (info.organizer_account) {
    poolOrganizerAccount = info.organizer_account;
    poolOrganizerName = info.organizer_name || info.organizer_account;
    localStorage.setItem('family-organizer-account', poolOrganizerAccount);
    localStorage.setItem('family-organizer-name', poolOrganizerName);
  }
  metrics.hidden = false;
  const standaloneMother = renderedFamilyMother && !info.member && !info.organizer;
  controls.hidden = !!info.member || standaloneMother;
  removeControls.hidden = !info.organizer;
  map.hidden = !info.member;
  if (info.member) {
    card.classList.add(info.organizer ? 'organizer' : 'member');
    $('familySummary').textContent = info.organizer ? '当前账号是家庭母号' : '已加入家庭 · ' + info.members + ' 位成员';
    $('familyStatusChip').textContent = info.organizer ? '母号' : '家庭成员';
  } else if (standaloneMother) {
    card.classList.add('organizer');
    $('familySummary').textContent = 'iCloud+ 母号 · 尚未组建家庭';
    $('familyStatusChip').textContent = '母号';
  } else if (info.eligibility_known && info.eligible) {
    card.classList.add('eligible');
    $('familySummary').textContent = '尚未加入家庭 · 当前可加入';
    $('familyStatusChip').textContent = '可加入';
  } else {
    $('familySummary').textContent = '当前没有可确认的家庭成员资格';
    $('familyStatusChip').textContent = '未确认';
  }
  $('familyMemberCount').textContent = info.members || '0';
  $('familyRole').textContent = info.organizer ? '组织者' : info.member ? '成员' : standaloneMother ? '母号' : '未加入';
  $('familyStorageState').textContent = standaloneMother ? '尚未共享' : !info.storage_known ? '未返回' : info.storage_participating && info.storage_available && info.storage_enabled ? '已启用' : info.storage_available ? '可加入' : '未共享';
  $('familyStorageBytes').textContent = gib(info.storage_bytes);
  if (info.member) {
    const selected = current?.accounts?.find(account => account.id === selectedAccount);
    const currentName = selected?.name || selectedAccount || '当前账号';
    $('familyOrganizerName').textContent = info.organizer_name || poolOrganizerName || '池外组织者';
    $('familyCurrentName').textContent = currentName;
    $('familyCurrentAvatar').textContent = (currentName || 'A').slice(0, 1).toUpperCase();
    map.classList.toggle('self-organizer', !!info.organizer);
  }
  if (animate) {
    shell.classList.remove('family-updated');
    requestAnimationFrame(() => shell.classList.add('family-updated'));
    window.setTimeout(() => shell.classList.remove('family-updated'), 700);
  }
}

function resetHME() {
  hmeInfo = null; hmeAccount = ''; hmeCandidate = ''; hmeVisible = 100; hmeEditing = '';
  $('hmeCandidatePanel').hidden = true;
  $('hmeReachablePanel').hidden = true;
  $('hmeReachableCodeForm').hidden = true;
  $('hmeReachableEmail').value = '';
  $('hmeReachableCode').value = '';
  $('hmeSearch').value = '';
  renderHME(null);
}

function renderActivation(view) {
  const activated = !!view?.icloud_activated, ready = !!view?.activation_ready && !activated, card = $('activationCard');
  if (activationAccount && activationAccount !== selectedAccount) { activationInfo = null; activationAccount = ''; }
  card.hidden = !ready;
  if (!ready) return;
  $('activationState').textContent = activationInfo?.required ? '需要同意条款' : '待检查';
  $('activationSummary').textContent = '';
  const versions = activationInfo?.required ? '地区 ' + activationInfo.region + ' · iCloud ' + activationInfo.icloud_version + ' · 媒体服务 ' + (activationInfo.media_version || '无更新') : '';
  $('activationVersions').textContent = versions;
  $('activationVersions').hidden = !versions;
  for (const [id, url] of [['activationICloudTerms', activationInfo?.icloud_terms_url], ['activationMediaTerms', activationInfo?.media_terms_url]]) {
    const link = $(id);
    link.hidden = !url;
    if (url) link.href = url;
  }
  $('activationCheckButton').hidden = !!activationInfo?.required;
  $('activationCheckButton').disabled = busy;
  $('activationAcceptButton').hidden = !activationInfo?.required;
  $('activationAcceptButton').disabled = busy;
}

function hmeDate(value) {
  if (!value) return '时间未知';
  const stamp = Number(value);
  const date = new Date(stamp < 100000000000 ? stamp * 1000 : stamp);
  return Number.isNaN(date.getTime()) ? '时间未知' : new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);
}
function showHMECandidate(candidate) {
  hmeCandidate = candidate || '';
  $('hmeCandidateAddress').textContent = hmeCandidate || '—';
  $('hmeCandidatePanel').hidden = !hmeCandidate;
  if (hmeCandidate) {
    $('hmeCreateLabel').value = '';
    $('hmeCreateNote').value = '';
    $('hmeCreateLabel').focus();
  }
}
function hmeForwardOptions(info) {
  const values = [info?.selected_forward_to, ...(info?.forward_to_emails || [])].map(value => (value || '').trim()).filter(Boolean);
  return values.filter((value, index) => values.findIndex(item => item.toLowerCase() === value.toLowerCase()) === index);
}
function renderHMEForwarding(info) {
  const panel = $('hmeForwardSettings'), select = $('hmeForwardSelect'), selected = (info?.selected_forward_to || '').trim(), options = hmeForwardOptions(info);
  panel.hidden = !info;
  $('hmeReachablePanel').hidden = !info;
  select.replaceChildren();
  $('hmeForwardCurrent').textContent = selected || 'Apple 未返回当前目标';
  for (const address of options) {
    const option = document.createElement('option');
    option.value = address;
    option.textContent = address + (address.toLowerCase() === selected.toLowerCase() ? ' · 当前' : '');
    select.append(option);
  }
  if (selected) select.value = selected;
  const hasAlternative = options.some(value => value.toLowerCase() !== selected.toLowerCase());
  $('hmeForwardHint').textContent = '';
  $('hmeForwardHint').hidden = true;
  select.disabled = !hasAlternative;
  $('hmeForwardButton').disabled = busy || !hasAlternative || !selected || select.value.toLowerCase() === selected.toLowerCase();
}
function renderHME(info) {
  hmeInfo = info || null;
  hmeAccount = selectedAccount;
  renderHMEForwarding(info);
  const list = $('hmeList');
  list.replaceChildren();
  $('hmeActiveCount').textContent = info?.active_count ?? '—';
  $('hmeInactiveCount').textContent = info?.inactive_count ?? '—';
  if (!info) {
    $('hmeSummary').textContent = '尚未读取地址';
    const empty = document.createElement('div');
    empty.className = 'hme-empty';
    empty.textContent = '尚未读取当前子号的地址';
    list.append(empty);
    $('hmeMoreButton').hidden = true;
    return;
  }
  const query = $('hmeSearch').value.trim().toLowerCase();
  const aliases = (info.aliases || []).filter(item => (hmeFilter === 'all' || (hmeFilter === 'active') === !!item.active) && (!query || [item.email, item.label, item.note, item.origin].some(value => (value || '').toLowerCase().includes(query))));
  $('hmeSummary').textContent = '共 ' + (info.aliases?.length || 0) + ' 个地址 · ' + (aliases.length === info.aliases?.length ? '显示全部' : '当前筛选 ' + aliases.length + ' 个');
  if (!aliases.length) {
    const empty = document.createElement('div');
    empty.className = 'hme-empty';
    empty.textContent = query ? '没有匹配的地址' : '当前分类没有地址';
    list.append(empty);
  }
  for (const item of aliases.slice(0, hmeVisible)) {
    const row = document.createElement('article');
    row.className = 'hme-row' + (item.active ? '' : ' inactive');
    const identity = document.createElement('div');
    identity.className = 'hme-identity';
    const email = document.createElement('strong');
    email.textContent = item.email;
    const meta = document.createElement('small');
    meta.textContent = (item.label || '无标签') + ' · ' + hmeDate(item.create_timestamp);
    identity.append(email, meta);
    if (item.note) {
      const note = document.createElement('p');
      note.textContent = item.note;
      identity.append(note);
    }
    const forward = document.createElement('div');
    forward.className = 'hme-forward';
    const state = document.createElement('span');
    state.className = 'hme-state ' + (item.active ? 'active' : 'inactive');
    state.textContent = item.active ? '转发中' : '已停用';
    const destination = document.createElement('small');
    destination.textContent = item.forward_to_email ? '转发至 ' + item.forward_to_email : (item.origin || 'iCloud+');
    forward.append(state, destination);
    const actions = document.createElement('div');
    actions.className = 'hme-actions';
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'icon-button';
    copy.title = '复制邮箱';
    copy.setAttribute('aria-label', '复制 ' + item.email);
    copy.textContent = '⧉';
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(item.email); notice('邮箱地址已复制'); }
      catch { notice('复制失败', true); }
    });
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'text-button';
    edit.textContent = '编辑';
    edit.addEventListener('click', () => {
      hmeEditing = item.email;
      $('hmeEditAddress').textContent = item.email;
      $('hmeEditLabel').value = item.label || '';
      $('hmeEditNote').value = item.note || '';
      $('hmeEditDialog').showModal();
      $('hmeEditLabel').focus();
    });
    actions.append(copy, edit);
    if (item.active) {
      const deactivate = document.createElement('button');
      deactivate.type = 'button';
      deactivate.className = 'text-button danger-text';
      deactivate.textContent = '停用';
      deactivate.addEventListener('click', () => {
        if (confirm('停用 ' + item.email + '？停用后将停止转发邮件，但可以恢复。')) action('hme-deactivate', { code: item.email });
      });
      actions.append(deactivate);
    } else {
      const reactivate = document.createElement('button');
      reactivate.type = 'button';
      reactivate.className = 'text-button';
      reactivate.textContent = '恢复';
      reactivate.addEventListener('click', () => action('hme-reactivate', { code: item.email }));
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'text-button danger-text';
      remove.textContent = '永久删除';
      remove.addEventListener('click', () => {
        if (confirm('永久删除 ' + item.email + '？删除后无法恢复，也不能再使用这个地址。')) action('hme-delete', { code: item.email });
      });
      actions.append(reactivate, remove);
    }
    row.append(identity, forward, actions);
    list.append(row);
  }
  $('hmeMoreButton').hidden = aliases.length <= hmeVisible;
}

function isMotherAccount(account) {
  return !!account.family_organizer || (!!account.icloud_plus && !account.family_member);
}
function renderOrganizerOptions(accounts, selected) {
  const select = $('familyOrganizer'), previous = select.value;
  select.replaceChildren();
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = '选择母号';
  select.append(placeholder);
  for (const account of accounts) {
    if (account.id === selected || !account.icloud_activated || restrictionLabel(account.state) || !isMotherAccount(account)) continue;
    const option = document.createElement('option');
    option.value = account.id;
    option.textContent = (account.name || account.id) + ' · 母号';
    select.append(option);
  }
  if ([...select.options].some(option => option.value === previous)) select.value = previous;
  else if ([...select.options].some(option => option.value === poolOrganizerAccount)) select.value = poolOrganizerAccount;
}
function renderFamilyMemberOptions(accounts, organizerID) {
  const select = $('familyRemoveMember'), previous = select.value;
  select.replaceChildren();
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = '选择家庭成员';
  select.append(placeholder);
  for (const account of accounts) {
    if (account.id === organizerID || !account.family_member || account.family_organizer || account.family_organizer_account !== organizerID) continue;
    const option = document.createElement('option');
    option.value = account.id;
    option.textContent = (account.name || account.id) + ' · ' + account.id;
    select.append(option);
  }
  if ([...select.options].some(option => option.value === previous)) select.value = previous;
}

const codeEntryStates = new Set(['awaiting_sms', 'awaiting_existing_sms', 'awaiting_device_code', 'awaiting_account_validation']);
function restrictionLabel(state) {
  switch (state) {
    case 'account_inactive': return '非活跃';
    case 'account_disabled': return '已停用';
    case 'account_locked': return '已锁定';
    default: return '';
  }
}
function needsReconnect(state) {
  return state === 'reconnect_required' || state === 'verification_required' || !!restrictionLabel(state);
}

function renderAccounts(view) {
  const list = $('accountList');
  if (!list) return;
  const accounts = view.accounts || [];
  const key = JSON.stringify([view.selected, accounts.map(account => [account.id, account.name, account.state, account.running, account.authenticated, account.icloud_activated, account.icloud_plus, account.family_organizer, account.family_member, account.family_stale, account.family_organizer_account, account.has_pending, account.pending_kind])]);
  if (key === accountsRenderKey) return;
  accountsRenderKey = key;
  const cachedOrganizers = accounts.filter(isMotherAccount);
  if (cachedOrganizers.length === 1) {
    poolOrganizerAccount = cachedOrganizers[0].id;
    poolOrganizerName = cachedOrganizers[0].name || cachedOrganizers[0].id;
    localStorage.setItem('family-organizer-account', poolOrganizerAccount);
    localStorage.setItem('family-organizer-name', poolOrganizerName);
  } else if (!cachedOrganizers.some(account => account.id === poolOrganizerAccount)) {
    poolOrganizerAccount = ''; poolOrganizerName = '';
    localStorage.removeItem('family-organizer-account');
    localStorage.removeItem('family-organizer-name');
  }
  renderOrganizerOptions(accounts, view.selected);
  renderFamilyMemberOptions(accounts, view.selected);
  list.replaceChildren();
  for (const account of accounts) {
    // A remembered dropdown choice is not evidence of Family Sharing membership.
    const organizer = isMotherAccount(account);
    const child = !!account.family_member && !account.family_organizer;
    const item = document.createElement('button');
    item.type = 'button';
    item.className = 'account-item' + (account.id === view.selected ? ' active' : '') + (organizer ? ' family-organizer' : '');
    const avatar = document.createElement('span');
    avatar.className = 'account-avatar';
    avatar.textContent = organizer ? '★' : (account.name || '?').slice(0, 1).toUpperCase();
    const copy = document.createElement('span');
    copy.className = 'account-item-copy';
    const strong = document.createElement('strong');
    strong.textContent = account.name || account.id;
    if (organizer || child) {
      const role = document.createElement('span');
      role.className = 'account-role';
      role.textContent = child ? '子号' : '母号';
      strong.append(role);
    }
    const small = document.createElement('small');
    const partial = deviceVerificationNeeded(account);
    const pendingHint = account.has_pending ? (account.pending_kind === 'unlock' ? '待审批解锁' : '待审批请求') : '';
    const baseState = restrictionLabel(account.state) || (partial ? '设备需验证' : account.running ? (account.authenticated ? '在线' : needsReconnect(account.state) ? '需重连' : codeEntryStates.has(account.state) ? '待验证' : '连接中') : account.icloud_activated ? 'iCloud 已激活' : '已停止');
    const state = pendingHint ? pendingHint + ' · ' + baseState : baseState;
    small.textContent = account.family_organizer ? '家庭组织者 · ' + state : child ? '家庭成员 · ' + state : organizer ? 'iCloud+ · ' + state : account.running && account.authenticated && !partial && !pendingHint ? '在线工作区' : state;
    copy.append(strong, small);
    const dot = document.createElement('i');
    dot.className = restrictionLabel(account.state) || account.has_pending ? 'waiting' : account.running && account.authenticated && !partial ? 'on' : account.running ? 'waiting' : account.icloud_activated ? 'activated' : '';
    item.append(avatar, copy, dot);
    item.addEventListener('click', () => {
      selectedAccount = account.id;
      localStorage.setItem('selected-account', account.id);
      familyInfo = null; familyAccount = ''; familyCheckedAt = ''; familyStale = false;
      storageAccount = ''; storageCheckedAt = ''; planAccount = ''; planCheckedAt = '';
      purchaseAction = ''; purchaseLabel = ''; activationInfo = null; activationAccount = '';
      current = {
        accounts: current?.accounts || accounts,
        selected: account.id,
        account: account.account || '',
        icloud_activated: !!account.icloud_activated,
        family_stale: !!account.family_stale,
        status: {
          running: !!account.running,
          authenticated: !!account.authenticated,
          state: account.state || ''
        },
        devices: []
      };
      $('purchaseButton').textContent = '开通 iCloud+ · 50GB';
      $('appPasswordInput').value = '';
      renderAppPassword(null, false);
      renderFamily(null);
      renderStorage(null);
      renderPlans(null);
      resetHME();
      clearCode();
      render(current);
      poll({ fresh: true });
    });
    list.append(item);
  }
}

function openLogin(mode) {
  if (loginSubmitting) { notice('正在连接 Apple，请稍等'); return; }
  if (mode === 'reconnect' && current?.accounts?.length === 0) mode = 'add';
  loginMode = mode;
  loginAccount = selectedAccount;
  $('appleID').value = mode === 'reconnect' ? (current?.login_account || '') : '';
  $('appleID').readOnly = mode === 'reconnect' && !!$('appleID').value;
  const hasSavedPassword = mode === 'reconnect' && !!current?.status?.password_remembered;
  $('password').value = '';
  $('password').required = !hasSavedPassword;
  $('password').placeholder = hasSavedPassword ? '已加密记住密码，留空直接复用（或输入新密码）' : '输入 Apple 账户密码';
  $('rememberPassword').checked = mode === 'add' ? true : hasSavedPassword;
  $('twofactor').value = 'trusted-device';
  $('loginDialog').querySelector('h2').textContent = mode === 'add' ? '添加 Apple 账户' : '重新连接当前账号';
  renderLoginState();
  $('loginDialog').showModal();
  if (hasSavedPassword) {
    $('loginForm').querySelector('button[type="submit"]')?.focus();
  } else {
    ($('appleID').readOnly ? $('password') : $('appleID')).focus();
  }
}

async function reconnectWithSavedPassword() {
  if (busy || loginSubmitting) { notice('正在连接 Apple，请稍等'); return; }
  const canReuse = !!current?.status?.password_remembered && !!current?.login_account;
  const passwordRejected = /拒绝了当前密码|重新输入当前账号密码/.test(current?.message || '');
  if (!canReuse || passwordRejected) {
    openLogin('reconnect');
    return;
  }
  const targetAccount = selectedAccount;
  const creds = { apple_id: current.login_account, password: '', twofactor: 'trusted-device', remember_password: true };
  busy = true;
  loginSubmitting = true;
  renderLoginState();
  try {
    const result = await api('start', creds, { account: targetAccount });
    if (!result.ok) throw new Error(result.message);
    notice(result.message || '已使用本机加密保存的密码重新连接 Apple');
    activity(result.message || '已使用已保存密码重新连接');
  } catch (error) {
    notice(error.message, true);
    if (/密码/.test(error.message || '')) openLogin('reconnect');
  } finally {
    busy = false;
    loginSubmitting = false;
    renderLoginState();
    await poll();
  }
}

function renderLoginState() {
  const form = $('loginForm'), submit = form.querySelector('button[type="submit"]');
  form.setAttribute('aria-busy', String(loginSubmitting));
  submit.disabled = busy;
  submit.textContent = loginSubmitting ? (loginMode === 'add' ? '正在添加…' : '正在连接…') : busy ? '请稍候…' : '登录';
  for (const id of ['appleID', 'password', 'twofactor', 'rememberPassword']) $(id).disabled = loginSubmitting;
}

function scheduleAutoRefresh(view, activated) {
  if (busy || document.querySelector('dialog[open]') || autoRefreshScheduled || !activated || restrictionLabel(view.status?.state)) return;
  const candidates = [];
  if (view.storage && view.storage_stale) candidates.push({ kind: 'storage', action: 'storage-info', checkedAt: view.storage_checked_at });
  if (view.storage_plan && view.storage_plan_stale) candidates.push({ kind: 'plan', action: 'storage-plan', checkedAt: view.storage_plan_checked_at });
  if (!candidates.length) { releaseAutoRefreshLease(selectedAccount); return; }
  const target = candidates.find(item => { const key = autoRefreshKey(item.kind, item.checkedAt); return !autoRefreshState.has(key) && !autoRefreshAttempted(key); });
  if (!target) { releaseAutoRefreshLease(selectedAccount); return; }
  const account = selectedAccount, key = autoRefreshKey(target.kind, target.checkedAt);
  if (!acquireAutoRefreshLease(account)) return;
  markAutoRefreshAttempt(key);
  autoRefreshState.set(key, 'refreshing');
  autoRefreshScheduled = true;
  if (target.kind === 'storage') renderStorage(view.storage, { checkedAt: view.storage_checked_at, stale: true });
  if (target.kind === 'plan') renderPlans(view.storage_plan, { checkedAt: view.storage_plan_checked_at, stale: true });
  window.setTimeout(() => {
    autoRefreshScheduled = false;
    if (account !== selectedAccount || restrictionLabel(current?.status?.state) || busy || document.querySelector('dialog[open]')) {
      autoRefreshState.delete(key);
      clearAutoRefreshAttempt(key);
      releaseAutoRefreshLease(account);
      return;
    }
    renewAutoRefreshLease(account);
    action(target.action, {}, { silent: true, automatic: true, autoKey: key });
  }, 80);
}

function hasPaidStorage(view) { return !!view?.storage && !view.storage_stale && view.storage.paid_bytes > 0; }

function renderAppPassword(view, online) {
  const info = view?.app_password, state = info?.state || '', pid = view?.status?.pid || 0;
  const manual = ['verification_required', 'unknown', 'failed'].includes(state);
  const available = !!view && online && view.control_ready && state !== 'pending';
  const input = $('appPasswordInput');
  if (appPasswordOwner !== selectedAccount || appPasswordPID !== pid || !online || !manual) input.value = '';
  appPasswordOwner = selectedAccount;
  appPasswordPID = pid;
  const labels = {ready: '已加密保存', pending: '正在配置…', verification_required: '需要 Apple 验证', unknown: '结果待确认', failed: '配置未完成', not_subscribed: '未配置'};
  $('appPasswordSummary').textContent = '应用专用密码：' + (labels[state] || '未配置');
  $('appPasswordEnsure').hidden = state === 'ready';
  $('appPasswordEnsure').disabled = busy || !available;
  $('appPasswordMessage').textContent = manual ? (info.message || '请在 Apple 账户页面完成验证并生成应用专用密码，再加密保存。') : '';
  $('appPasswordMessage').hidden = !manual;
  $('appPasswordForm').hidden = !manual;
  input.disabled = busy || !available;
  $('appPasswordSave').disabled = busy || !available || !input.value.trim();
}

let securityQuestionsKey = '';
function renderSecurityQuestions(view, ready) {
  const status = view.security_questions, questions = status?.questions || [];
  const key = JSON.stringify([selectedAccount, view.status?.pid, questions, !!status?.birthday_saved]);
  if (key !== securityQuestionsKey) {
    securityQuestionsKey = key;
    const fields = $('securityQuestionsFields');
    fields.replaceChildren();
    for (const question of questions) {
      const label = document.createElement('label'), caption = document.createElement('span'), input = document.createElement('input');
      caption.textContent = question.question + (question.saved ? '（已加密保存）' : '');
      input.type = 'password'; input.autocomplete = 'new-password'; input.maxLength = 128;
      input.dataset.questionId = String(question.id); input.placeholder = question.saved ? '留空保留原答案' : '填写此问题的答案';
      label.append(caption, input); fields.append(label);
    }
    const label = document.createElement('label'), caption = document.createElement('span'), input = document.createElement('input');
    caption.textContent = status?.birthday_saved ? '生日（已加密保存，留空保留）' : '生日';
    input.type = 'date'; input.id = 'securityBirthday'; input.autocomplete = 'off'; input.min = '1900-01-01';
    input.max = new Date().toLocaleDateString('sv-SE');
    label.append(caption, input); fields.append(label);
  }
  $('securityQuestionsSummary').textContent = status?.blocked ? (status.blocked_reason === 'rejected' ? 'Apple 未接受上次答案，已暂停自动提交。请修正答案后保存。' : status.blocked_reason === 'additional-verification' ? '答案已加密保存，Apple 仍要求后续安全验证。请在 Apple 账户页面完成后，点击读取验证问题继续。' : '上次安全验证未完成，已暂停自动提交。请检查账号状态后再点击读取验证问题。')
    : questions.length ? '已保存 ' + questions.filter(q => q.saved).length + ' / ' + questions.length + ' 个答案'
    : '';
  $('securityQuestionsRead').disabled = busy || !ready;
  $('securityQuestionsSave').disabled = busy || !ready;
  $('securityQuestionsClear').disabled = busy || !ready || (!questions.some(q => q.saved) && !status?.birthday_saved);
  $('securityQuestionsFields').querySelectorAll('input').forEach(input => { input.disabled = busy || !ready; });
}

const storeRegionNames = new Intl.DisplayNames(['zh-CN'], { type: 'region', fallback: 'none' });
const shortStoreRegions = { US: '美区', CN: '中国大陆', HK: '港区', TW: '台区', JP: '日区', GB: '英区', DE: '德区', KR: '韩区' };
let checkingStoreFor = '';

function renderStoreRegion(view, online, working) {
  const button = $('storeRegion');
  const store = view.itunes_store;
  const checking = working || (checkingStoreFor !== '' && checkingStoreFor === view.selected);
  const code = view.store_region_code;
  const country = /^[A-Z]{2}$/.test(code || '') ? storeRegionNames.of(code) : '';
  const label = country && (shortStoreRegions[code] || country);
  button.hidden = !online || !view.selected;
  button.disabled = button.hidden || busy || !view.control_ready || !!checking;
  button.classList.toggle('verified', !!country && !checking);
  $('storeRegionLabel').textContent = checking ? '检查中…' : label ||
    (store?.phase === 'blocked' ? '检查失败' : store?.phase === 'missing' ? '地区未知' : '查地区');
  const detail = checking ? '正在检查 Mac Store 地区' : country
    ? `Mac Store · ${country}（${code}），点击重新检查` : '通过 Mac Store 检查地区';
  button.title = detail;
  button.setAttribute('aria-label', detail);
}

function render(view) {
  if (view === current && selectedAccount && view?.selected && view.selected !== selectedAccount) return;
  const restrictedLabel = restrictionLabel(view.status?.state);
  const accountRestricted = !!restrictedLabel;
  const restrictionChanged = restrictedLabel !== restrictionLabel(current?.status?.state);
  current = view;
  renderLoginState();
  selectedAccount = view.selected || selectedAccount;
  if (view.accounts) renderAccounts(view);
  if (view.family) {
    const changed = familyAccount !== selectedAccount || !familyInfo || renderedFamilyMother !== selectedIsMother(view) || familyCheckedAt !== view.family_checked_at || JSON.stringify(familyInfo) !== JSON.stringify(view.family);
    if (changed) renderFamily(view.family, { checkedAt: view.family_checked_at, stale: view.family_stale, animate: false });
    else updateFamilyCacheMeta(view.family_checked_at, view.family_stale, true);
  } else if (familyAccount === selectedAccount && familyInfo) renderFamily(null);
  if (view.storage) {
    if (restrictionChanged || storageAccount !== selectedAccount || storageCheckedAt !== view.storage_checked_at || $('storageCacheNote').textContent !== cacheLabel('storage', view.storage_checked_at, view.storage_stale)) renderStorage(view.storage, { checkedAt: view.storage_checked_at, stale: view.storage_stale });
  } else if (storageAccount === selectedAccount && storageCheckedAt) renderStorage(null);
  if (view.storage_plan) {
    if (restrictionChanged || planAccount !== selectedAccount || planCheckedAt !== view.storage_plan_checked_at || $('planCacheNote').textContent !== cacheLabel('plan', view.storage_plan_checked_at, view.storage_plan_stale)) renderPlans(view.storage_plan, { checkedAt: view.storage_plan_checked_at, stale: view.storage_plan_stale });
  } else if (planAccount === selectedAccount && planCheckedAt) renderPlans(null);
  renderActivation(view);

  const status = view.status || {}, online = !accountRestricted && status.running && status.authenticated, activated = !accountRestricted && !!view.icloud_activated, reconnectRequired = !online && needsReconnect(status.state), waiting = status.verification_required && !reconnectRequired, running = status.running || view.launching, starting = running && !online && !waiting && !reconnectRequired;
  const partial = deviceVerificationNeeded(status);
  renderAppPassword(view, online);
  $('serverSyncButton').disabled = !online || !view.control_ready;
  $('serverSyncResult').hidden = !$('serverSyncResult').textContent || $('serverSyncResult').dataset.account !== selectedAccount;
  if ($('serverSyncDialog').open && (serverSyncAccount !== selectedAccount || serverSyncPID !== (status.pid || 0))) $('serverSyncDialog').close();
  const nextVerificationContext = JSON.stringify([selectedAccount, status.pid || 0, status.state || '']);
  if (verificationContext !== nextVerificationContext) {
    verificationContext = nextVerificationContext;
    $('smsCode').value = '';
    clearCode();
  }
  const deviceCode = ['awaiting_device_code', 'awaiting_account_validation'].includes(status.state);
  const localVerificationFailed = status.state === 'awaiting_device_code' && status.local_verification === 'failed';
  const localVerificationRequestFailed = status.state === 'awaiting_device_code' && status.local_verification === 'request_failed';
  const mail = view.primary_mail, mailWorking = ['checking', 'submitted'].includes(mail?.phase) && online && Date.now() - Date.parse(mail?.updated_at || '') < 120000;
  $('primaryMailSummary').textContent = mail?.message || '尚未检查';
  $('primaryMailAddress').textContent = mail?.email || '';
  $('primaryMailAddress').hidden = !mail?.email;
  $('primaryMailCheck').disabled = busy || !online || !view.control_ready || mailWorking;
  $('primaryMailEnsure').disabled = busy || !online || !view.control_ready || mailWorking;
  $('primaryMailEnsure').hidden = mail?.phase === 'ready' || !!mail?.submitted;
  $('primaryMailEnsure').textContent = mail?.auto_create ? '继续检查并创建' : '检查并创建邮箱';
  const itunes = view.itunes_store, itunesReady = !!itunes?.onboarded || itunes?.phase === 'ready', itunesWorking = itunes?.phase === 'checking' && online && Date.now() - Date.parse(itunes?.updated_at || '') < 120000;
  renderStoreRegion(view, online, itunesWorking);
  const itunesBadge = $('itunesStoreBadge');
  if (itunesBadge) {
    itunesBadge.textContent = itunesWorking ? '检查中…' : itunes?.phase === 'blocked' ? '检查失败' : itunesReady ? '已开通' : itunes?.phase === 'missing' ? '未开通' : '未检查';
    itunesBadge.classList.toggle('ready', itunesReady && !itunesWorking && itunes?.phase !== 'blocked');
    itunesBadge.classList.toggle('pending', itunesWorking);
  }
  if ($('itunesStoreCheck')) $('itunesStoreCheck').disabled = busy || !online || !view.control_ready || itunesWorking;
  if ($('itunesStoreOnboard')) {
    $('itunesStoreOnboard').hidden = itunesReady;
    $('itunesStoreOnboard').disabled = busy || !online || !view.control_ready || itunesWorking;
  }
  renderSecurityQuestions(view, online && view.control_ready && !mailWorking);
  const sessionCard = $('sessionCard');
  if (sessionCard) {
    sessionCard.classList.toggle('is-online', !!online && !partial);
    sessionCard.classList.toggle('is-waiting', !!(waiting || starting || partial));
  }

  if (storeAuthAccount !== selectedAccount || storeAuthPID !== (status.pid || 0) || !online) {
    $('purchaseResult').hidden = true;
    $('purchaseResult').textContent = '';
  }
  if (storeAuthAccount !== selectedAccount || storeAuthPID !== (status.pid || 0) || (typeof view.store_session_ready !== 'boolean' && storeAuthRefresh !== (status.last_refresh_at || '')) || !online) {
    storeAuthReady = false;
    storeAuthAccount = selectedAccount;
    storeAuthPID = status.pid || 0;
    storeAuthRefresh = status.last_refresh_at || '';
    $('storeAuthSummary').textContent = '未验证';
  }
  if (typeof view.store_session_ready === 'boolean') {
    const wasReady = storeAuthReady;
    storeAuthReady = !!view.store_session_ready && !!online && !!view.control_ready;
    storeAuthRefresh = status.last_refresh_at || '';
    if (storeAuthReady) $('storeAuthSummary').textContent = '已验证';
    else if (wasReady) $('storeAuthSummary').textContent = '购买会话待验证，点击开通时自动检查。';
  }

  if (giftOwner !== selectedAccount || giftPID !== (status.pid || 0) || !online) {
    $('giftCode').value = '';
    $('giftResult').textContent = '';
    giftOwner = selectedAccount;
    giftPID = status.pid || 0;
  }
  const giftUnavailable = busy || !online || !view.control_ready || !view.gift_card_available;
  $('giftCode').disabled = giftUnavailable;
  $('giftRedeemButton').disabled = giftUnavailable || !/^X[A-Z0-9]{15}$/.test($('giftCode').value.trim().toUpperCase());
  if (online && !view.gift_card_available) $('giftResult').textContent = '请重新连接当前账号';

  const titles = {
    initializing: '正在初始化本机身份',
    signing_in: '正在登录 Apple 账户',
    starting: '正在建立后台连接',
    failed: '后台登录未完成',
    refresh_failed: '登录刷新暂未完成',
    account_inactive: 'Apple 账户当前处于非活跃状态',
    account_disabled: 'Apple 账户已停用',
    account_locked: 'Apple 账户已因安全原因被锁定',
    auto_reconnecting: '正在自动重新登录',
    verification_required: '需要重新连接账户',
    reconnect_required: '需要重新连接账户',
    awaiting_sms: '完成短信验证',
    awaiting_existing_sms: '输入已有短信验证码',
    awaiting_device_code: '输入设备验证码',
    awaiting_account_validation: '验证 Apple 账户',
    awaiting_pairing: '等待设备配对',
    awaiting_pairing_code: '输入设备配对码',
    verifying_pairing: '正在验证设备配对'
  };
  $('sessionTitle').textContent = online ? (status.push_issue === 'reconnecting' ? '登录正常 · 推送重连中' : status.state === 'refresh_failed' ? '已登录 · 续期暂未完成' : '登录持续在线') : (view.launching && !status.running ? '正在连接 Apple' : (titles[status.state] || (status.state === 'failed' && !activated ? '后台异常停止' : starting ? '正在连接 Apple' : waiting ? '需要短信验证' : activated ? 'iCloud 已激活' : '连接你的 Apple 账户')));
  $('sessionDescription').textContent = online ? (status.push_issue === 'reconnecting' ? '正在恢复推送连接…' : '') : view.launching && !status.running ? (view.message || '') : accountRestricted ? '已暂停后台操作。请前往 iforgot.apple.com 请求访问，恢复后再重新连接。' : reconnectRequired ? '自动续期未完成，可点击“重新连接”恢复登录。' : waiting ? (localVerificationRequestFailed ? '验证码发送请求未完成；请在受信任设备上获取验证码，或改用短信验证。' : localVerificationFailed ? '本机验证未完成，请使用受信任设备或短信验证码。' : deviceCode ? '请使用已登录该账号的受信任 Apple 设备上的验证码完成验证。' : status.state === 'awaiting_existing_sms' ? '请填写此前已经收到的短信验证码；本次不会再次发送。' : '请使用绑定手机号收到的验证码完成登录。') : status.state === 'failed' ? '本次登录未完成，请重新连接。' : '';

  if (partial) {
    $('sessionTitle').textContent = 'iCloud 在线 · 设备管理需验证';
    $('sessionDescription').textContent = '点击“重新登录”恢复设备管理。';
  }

  const pairingStates = {
    awaiting_approval: '收到官方客户端配对请求，请在登录请求中允许。',
    awaiting_client_proof: '等待官方客户端校验配对验证码。',
    code_exchanged: '配对证明已通过，已交换本机验证码；等待官方客户端结果。',
    exchange_complete_no_voucher: '验证码交换已完成。本机没有加密数据的信任凭据；官方验证结果仍需核实。',
    request_rejected: '配对请求参数未通过校验，尚未批准。',
    exchange_failed: '本次配对未完成。',
    exchange_session_missing: '未找到这次请求对应的已批准配对。',
    exchange_account_mismatch: '配对请求的账号与当前账号不一致。',
    exchange_response_failed: '本机无法处理这一步的配对请求。',
    exchange_send_failed: '本机未能发送配对响应。',
    exchange_commit_failed: '配对响应已发出，本机未能确认这一步已完成。',
    interrupted: '推送连接变化，原配对事务已终止，请重新发起验证。'
  };
  const capabilities = [];
  const pairingFailed = ['exchange_failed', 'exchange_session_missing', 'exchange_account_mismatch', 'exchange_response_failed', 'exchange_send_failed', 'exchange_commit_failed', 'request_rejected', 'interrupted'].includes(status.pairing_state);
  if (privateCodeKind === 'circle' && status.pairing_state !== 'awaiting_client_proof') clearCode();
  if (status.push_issue === 'token_changed') capabilities.push('推送凭据已变化，请停止后台后重新连接，以更新设备登记。');
  if (status.pairing_state) capabilities.push(pairingStates[status.pairing_state] || '正在处理客户端配对。');
  else if (status.pairing_unsupported) capabilities.push('后台是旧版本，尚不支持客户端配对，请更新并重启后台。');
  if (pairingFailed) capabilities.push('请在 iPhone 上重新发起配对。如果登录页提供“没有收到验证码？”，也可选择短信或电话验证。');
  $('capabilityNotice').classList.toggle('error', pairingFailed);
  $('capabilityNotice').hidden = !capabilities.length;
  $('capabilityNotice').textContent = capabilities.join(' ');

  $('statusBadge').className = 'status-badge' + (partial ? ' waiting' : online ? ' online' : waiting || starting ? ' waiting' : '');
  $('statusBadge').replaceChildren();
  const dot = document.createElement('i');
  $('statusBadge').append(dot, document.createTextNode(restrictedLabel || (partial ? '设备需验证' : online ? '在线' : reconnectRequired ? '需重连' : waiting ? '待验证' : starting ? '连接中' : '未连接')));

  $('authState').textContent = restrictedLabel || (partial ? '仅 iCloud 已认证' : online ? '已认证' : reconnectRequired ? '需重连' : waiting ? '等待验证' : starting ? '认证中' : '未登录');
  $('pushState').textContent = status.push_connected ? '已连接' : status.push_issue === 'reconnecting' ? '重连中' : '未连接';
  const refreshMins = Number(view.refresh_interval_minutes) || 120;
  const refreshLabel = refreshMins >= 60 && refreshMins % 60 === 0 ? `每 ${refreshMins / 60} 小时` : `每 ${refreshMins} 分钟`;
  $('renewState').textContent = accountRestricted ? '已暂停' : online ? refreshLabel : activated ? '按需验证' : '等待登录';
  for (const [id, active] of [['authDot', online && !partial], ['pushDot', status.push_connected], ['renewDot', online]]) $(id).classList.toggle('active', !!active);

  $('accountTag').hidden = !view.account;
  $('accountTag').textContent = view.account;
  $('sidebarAccount').replaceChildren(document.createTextNode(view.account || '本机账户'));
  const sub = document.createElement('small');
  sub.textContent = 'Windows 工作空间';
  $('sidebarAccount').append(sub);

  $('startButton').hidden = running && !reconnectRequired;
  $('startButton').textContent = accountRestricted ? '恢复后重连' : reconnectRequired || status.state === 'failed' ? '重新连接' : '连接账户';
  $('startButton').disabled = busy || starting;
  $('reloginButton').hidden = !running || reconnectRequired;
  $('reloginButton').disabled = busy || starting;
  $('renewButton').hidden = !online;
  $('renewButton').disabled = busy || !view.control_ready;
  $('stopButton').hidden = !status.running;
  $('stopButton').disabled = busy;

  $('sessionHint').textContent = (online || accountRestricted) && time(status.last_refresh_at) !== '—' ? '上次续期 ' + time(status.last_refresh_at) : '';
  $('deviceCount').textContent = status.device_count || '—';
  $('navCount').textContent = status.device_count || '—';

  const storageRefreshing = autoRefreshAttemptStatus(autoRefreshKey('storage', view.storage_checked_at)) === 'refreshing';
  const offlineCode = !accountRestricted && !!view.local_code_available && !status.running;
  $('codeButton').textContent = offlineCode ? '显示本机验证码' : '显示验证码';
  $('codeButton').disabled = busy || (!offlineCode && (!view.control_ready || !view.code_ready || !online || partial));
  $('devicesButton').disabled = busy || !online || !view.control_ready;
  $('storageButton').disabled = busy || storageRefreshing || (!activated && (!online || !view.control_ready));
  $('subscriptionStatusButton').disabled = $('storageButton').disabled;
  $('subscriptionStatusButton').textContent = subscriptionStatusLoading ? '正在查询…' : '查询当前状态';
  $('purchaseButton').disabled = busy || purchaseFlowRunning || !online || !view.control_ready || hasPaidStorage(view);

  if (hasPaidStorage(view)) {
    $('purchaseButton').textContent = 'iCloud+ 已开通';
  } else {
    $('purchaseButton').textContent = purchaseFlowRunning ? '正在检查并开通…' : '开通 iCloud+ · 50GB';
  }

  const cloudHint = hasPaidStorage(view) ? 'iCloud+ 已开通 · ' + gib(view.storage.paid_bytes) : !online ? '账户未在线' : !view.control_ready ? '等待后台连接' : busy ? '正在处理…' : !purchaseAction ? '点击开通以检查 50GB 方案' : purchaseAction === 'storage-skill-purchase-us' && !storeAuthReady ? '可开通 · ' + purchaseLabel : '报价已核验 · ' + purchaseLabel;
  $('icloudAccessHint').textContent = cloudHint;
  $('purchaseAvailability').textContent = subscriptionStatusLoading ? '正在查询…' : hasPaidStorage(view) ? 'iCloud+ 已开通 · ' + gib(view.storage.paid_bytes) : view.storage && !view.storage_stale ? '个人 iCloud+ 未开通 · 总容量 ' + gib(view.storage.total_bytes) : cloudHint;
  $('icloudLoginLink').hidden = online;
  $('purchaseButton').title = $('purchaseButton').disabled ? cloudHint : '确认开通 iCloud+ 50GB';

  if (familyAccount && familyAccount !== selectedAccount) renderFamily(null);
  const selectedFamily = familyAccount === selectedAccount ? familyInfo : null;
  $('familyRefreshButton').disabled = busy || !activated;
  $('familyOrganizer').disabled = busy || !online || !!selectedFamily?.member || selectedIsMother(view);
  $('familyAddButton').disabled = busy || !online || !view.control_ready || !!selectedFamily?.member || selectedIsMother(view) || !$('familyOrganizer').value;
  $('familyJoinStorageButton').disabled = busy || !activated || !selectedFamily?.member || !selectedFamily?.storage_known || !selectedFamily?.storage_available || selectedFamily?.storage_participating;
  $('familyRemoveMember').disabled = busy || accountRestricted || !selectedFamily?.organizer;
  $('familyRemoveButton').disabled = busy || accountRestricted || !selectedFamily?.organizer || !$('familyRemoveMember').value;
  if ($('familyDisbandButton')) $('familyDisbandButton').disabled = busy || accountRestricted || !selectedFamily?.organizer || (selectedFamily?.children || 0) > 0;

  const ownHME = hasPaidStorage(view) && !view.storage_stale;
  const hmeEligible = ownHME || (!!selectedFamily?.member && !selectedFamily?.organizer && selectedFamily?.storage_known && selectedFamily?.storage_participating && selectedFamily?.storage_available && selectedFamily?.storage_enabled);
  $('hmeCard').hidden = !hmeEligible;
  const hmeReady = hmeEligible && (ownHME || !familyStale) && online && view.control_ready && view.hide_my_email_available;
  $('hmeListButton').disabled = busy || !hmeReady;
  $('hmeGenerateButton').disabled = busy || !hmeReady;
  $('hmeReserveButton').disabled = busy || !hmeReady || !hmeCandidate || !$('hmeCreateLabel').value.trim();
  if (hmeEligible && !view.hide_my_email_available && !hmeInfo) $('hmeSummary').textContent = online ? '当前后台版本不支持隐私邮箱，请重新连接此账号完成升级。' : '重新连接此账号后可读取隐私邮箱。';
  if (hmeAccount && hmeAccount !== selectedAccount) resetHME();

  const forwardChoice = $('hmeForwardSelect').value, forwardCurrent = hmeInfo?.selected_forward_to || '';
  $('hmeForwardButton').disabled = busy || !hmeReady || !forwardChoice || forwardChoice.toLowerCase() === forwardCurrent.toLowerCase();
  $('hmeReachableEmail').disabled = busy || !hmeReady || !$('hmeReachableCodeForm').hidden;
  $('hmeReachableStartButton').disabled = busy || !hmeReady || !$('hmeReachableEmail').value.trim() || !$('hmeReachableCodeForm').hidden;
  $('hmeReachableCode').disabled = busy;
  $('hmeReachableCodeForm').querySelector('button').disabled = busy;

  $('smsPanel').hidden = !codeEntryStates.has(status.state);
  $('smsPanel').querySelector('h3').textContent = deviceCode ? '输入受信任设备上的验证码' : '输入短信验证码';
  $('smsPanel').querySelector('p').textContent = localVerificationRequestFailed ? '验证码发送请求未完成；请在受信任设备上获取验证码，或重新连接并选择短信验证。' : localVerificationFailed ? '本机验证未完成。请填写受信任设备上的六位验证码，或重新连接并选择短信验证。' : deviceCode ? '请在已登录该账号的受信任 Apple 设备上获取六位验证码。' : status.state === 'awaiting_existing_sms' ? '提交已经收到的短信码；本次不会再次发送短信。' : '验证码已发送到账户绑定的手机号。';
  const codeLabel = deviceCode ? '六位设备验证码' : '六位短信验证码';
  $('smsCode').placeholder = codeLabel;
  $('smsCode').setAttribute('aria-label', codeLabel);
  $('smsCode').disabled = busy;
  $('resendButton').hidden = status.state !== 'awaiting_sms';
  $('resendButton').disabled = busy;
  $('smsForm').querySelector('button[type="submit"]').disabled = busy;

  $('pairingPanel').hidden = !['awaiting_pairing_code', 'verifying_pairing'].includes(status.state);
  $('pairingCode').disabled = busy || status.state === 'verifying_pairing';
  $('pairingForm').querySelector('button').disabled = busy || status.state === 'verifying_pairing';

  $('deviceUpdate').textContent = status.last_device_query_at && !status.last_device_query_at.startsWith('0001') ? '最近同步 ' + time(status.last_device_query_at) + ' · ' + status.device_count + ' 台设备' : '尚未同步';
  renderDevices(view.devices);

  const pending = view.pending;
  const manualApproval = status.running && status.auto_approve_requests === false;
  const anyPoolPending = (view.accounts || []).some(item => item.has_pending);
  $('requests').classList.toggle('has-pending', !!pending);
  const reqSymbol = $('requestContent')?.querySelector('.request-symbol');
  if (reqSymbol) reqSymbol.textContent = pending ? '!' : '✓';
  $('requestDot').hidden = !pending && !anyPoolPending;
  $('requestTag').textContent = pending
    ? (pending.kind === 'circle' ? '待配对' : pending.kind === 'unlock' ? '待解锁审批' : '待手动确认')
    : (view.auto_approve_requests ? '自动审批已开启' : manualApproval ? '手动审批' : '等待请求');
  $('requestTag').classList.toggle('pending', !!pending);
  $('requestTag').classList.toggle('ready', !pending && !!view.auto_approve_requests);
  $('requestTitle').textContent = pending
    ? (pending.kind === 'unlock' ? '收到 Mac 解锁账户请求' : pending.kind === 'circle' ? '官方客户端配对验证' : '收到新的 Apple 登录请求')
    : '没有待处理的登录请求';
  $('requestText').textContent = pending
    ? (pending.kind === 'unlock'
      ? 'Apple 请求使用此虚拟 Mac 解锁你的 Apple 账户（iforgot.apple.com）。点击“允许解锁账户”后即可返回网页继续操作。'
      : pending.kind === 'circle'
        ? '允许后会显示配对码，请输入到发起验证的官方客户端。'
        : (manualApproval ? '当前账号使用手动审批。' : '') + '请确认这是你正在进行的登录。')
    : '';
  $('allowButton').textContent = pending?.kind === 'unlock'
    ? '允许解锁账户'
    : pending?.kind === 'circle'
      ? '允许并显示配对码'
      : '允许并显示验证码';
  $('requestActions').hidden = !pending;
  $('allowButton').disabled = busy;
  $('denyButton').disabled = busy;

  $('lastUpdated').textContent = running ? '后台运行中 · ' + time(status.updated_at) : '后台未运行';
  if (!privateCode) $('codeDetail').textContent = codeIdleMessage(view);
  if (online && lastState !== status.state) activity(partial ? '设备管理需要重新验证' : '后台登录已连接');
  if (!online && lastState === 'online') { activity('后台登录状态已变化'); clearCode(); }
  lastState = status.state;
  if (status.last_device_query_at && !status.last_device_query_at.startsWith('0001') && lastQuery !== status.last_device_query_at) {
    activity('设备列表已同步 · ' + status.device_count + ' 台', status.last_device_query_at);
    lastQuery = status.last_device_query_at;
  }
  if (status.refresh_count && lastRefresh !== status.last_refresh_at) {
    activity('登录续期成功', status.last_refresh_at);
    lastRefresh = status.last_refresh_at;
  }
  if (pending && lastRequest !== pending.id) {
    activity(pending.kind === 'unlock' ? '收到 Mac 解锁账户请求' : pending.kind === 'circle' ? '收到客户端配对请求' : '收到新的登录请求', pending.received_at);
    lastRequest = pending.id;
  }
  if (view.message && !running && !accountRestricted) $('sessionDescription').textContent = view.message;
  scheduleAutoRefresh(view, activated);
}

let pollRequest = null;
function poll({ fresh = false } = {}) {
  if (pollRequest && !fresh) return pollRequest.promise;
  // Account changes and completed mutations need a new snapshot immediately.
  // Abort the obsolete read so it cannot delay or overwrite the next view.
  pollRequest?.controller.abort();
  const request = { controller: new AbortController(), promise: null };
  pollRequest = request;
  const requested = selectedAccount;
  request.promise = (async () => {
    try {
      const view = await api('view', undefined, { signal: request.controller.signal });
      if (pollRequest === request && requested === selectedAccount) render(view);
    } catch (error) {
      if (pollRequest === request && requested === selectedAccount && error.name !== 'AbortError') $('lastUpdated').textContent = '面板连接暂时中断';
    } finally {
      if (pollRequest === request) pollRequest = null;
    }
  })();
  return request.promise;
}

function renderPlans(info, { checkedAt = '', stale = false } = {}) {
  planAccount = selectedAccount;
  planCheckedAt = checkedAt || '';
  const list = $('planList'), note = $('planCacheNote');
  list.replaceChildren();
  list.hidden = true;
  purchaseAction = '';
  purchaseLabel = '';
  $('purchaseButton').textContent = '开通 iCloud+ · 50GB';
  if (!info?.plans?.length) {
    $('planSummary').textContent = info ? (stale ? '50GB 方案待重新读取' : '无 50GB 可购方案') : '尚未读取 50GB 方案';
    note.textContent = info ? cacheLabel('plan', checkedAt, stale) : '尚无本地状态';
    note.classList.toggle('stale', !!info && !!stale);
    return;
  }
  note.textContent = cacheLabel('plan', checkedAt, stale);
  note.classList.toggle('stale', !!stale);
  const target = info.plans.find(plan => plan.bytes === 50 * 1024 * 1024 * 1024 && plan.available);
  $('planSummary').textContent = stale ? '50GB 方案待重新读取' : target ? '有 50GB 可购方案' : '无 50GB 可购方案';
  if (!stale && target?.currency === 'CNY' && target.price_minor === 600 && target.period === 'month') {
    purchaseAction = 'storage-purchase';
    purchaseLabel = 'CNY 6.00/月';
  } else if (!stale && target?.currency === 'USD' && target.price_minor === 99 && target.period === 'month') {
    purchaseAction = 'storage-skill-purchase-us';
    purchaseLabel = 'USD 0.99/月';
  }
}

function purchaseOutcomeMessage(result) {
  if (!result.ok) {
    if (result.stage === 'purchase-store-token-expired') return '购买会话已失效；再次点击“开通 iCloud+ · 50GB”会重新检查并请求确认。';
    if (result.stage === 'purchase-store-session') return '购买会话已失效；再次点击开通会自动检查，当前未提交购买。';
    if (['payment-confirmation', 'billing-confirmation'].includes(result.apple_hint)) return 'Apple 返回付款或账单相关提示，请检查该账号的可用付款方式或 Apple 账户余额。可在官方客户端兑换同地区礼品卡，到账后再次点击开通；此提示不能单独确定错误原因。';
    if (result.stage === 'purchase-skill-buy') return 'Apple 未接受此次购买。HTTP 200 仅表示收到响应，不代表已开通；具体原因请查看下方 Apple 错误码。若尚未添加付款方式，请先完成付款准备。';
    return result.message || '购买结果尚未确认，请先核对订阅和容量，不要重复提交。';
  }
  const purchase = result.purchase;
  if (purchase?.state === 'completed' && purchase.quota_verified) return '订阅和付费容量已核验，iCloud+ 已开通。';
  if (purchase?.state === 'authentication-required') return 'Apple 要求重新验证购买会话，订阅尚未完成。';
  if (['handoff', 'confirmation-required'].includes(purchase?.state)) return 'Apple 要求进一步确认，请在官方客户端处理并核对订阅；当前尚未确认开通。';
  return '购买结果尚未确认，请先核对订阅与容量；不要重复提交购买。';
}

async function action(name, extra = {}, options = {}) {
  if (busy) return;
  if (name.startsWith('hme-') && !name.startsWith('hme-server-') && familyStale && !(hasPaidStorage(current) && !current?.storage_stale)) {
    notice('请先手动刷新家庭状态，再操作隐私邮箱', true);
    return;
  }
  const actionAccount = selectedAccount, actionPID = current?.status?.pid || 0, actionRefresh = current?.status?.last_refresh_at || '', actionVerificationContext = verificationContext;
  const familyAction = name.startsWith('family-'), hmeAction = name.startsWith('hme-');
  let giftResponseReceived = false;
  busy = true;
  document.body.classList.add('busy');
  if (familyAction) $('familyCard').classList.add('is-loading');
  if (hmeAction) $('hmeCard').classList.add('is-loading');
  if (current && current.selected === selectedAccount) render(current);
  try {
    const result = await api('action', { action: name, ...extra }, { account: actionAccount });
    if (name.startsWith('app-password-') && current && actionAccount === selectedAccount && actionPID === (current.status?.pid || 0)) {
      current.app_password = result.app_password || {state: result.ok ? 'unknown' : 'failed', message: result.message || '应用专用密码状态尚未确认'};
    }
    if (result.family && actionAccount === selectedAccount) {
      const checkedAt = new Date().toISOString();
      if (current) { current.family = result.family; current.family_checked_at = checkedAt; current.family_stale = false; }
      renderFamily(result.family, { checkedAt, stale: false });
    }
    if (name === 'storage-purchase-prepare-us' && actionAccount === selectedAccount) {
      $('purchaseResult').textContent = (result.message || '购买预检查未完成，未提交购买') + (result.stage ? ' · ' + result.stage : '') + (result.http_status ? ' · HTTP ' + result.http_status : '') + (result.apple_code ? ' · Apple 错误码：' + result.apple_code : '');
      $('purchaseResult').hidden = false;
    }
    if (name.startsWith('gift-') && actionAccount === selectedAccount && actionPID === (current?.status?.pid || 0)) {
      giftResponseReceived = true;
      const gift = result.gift_card;
      $('giftResult').textContent = (result.message || '兑换结果未确认') + (gift?.state === 'completed' ? ' · 入账 ' + gift.credited + ' · 余额 ' + gift.balance : '') + (result.apple_code ? ' · Apple 错误码 ' + result.apple_code : '');
    }
    const purchaseRequest = ['storage-purchase', 'storage-skill-purchase-us'].includes(name);
    if (purchaseRequest && actionAccount === selectedAccount) {
      result.message = purchaseOutcomeMessage(result);
      const code = result.apple_code ? ' · Apple 错误码：' + result.apple_code : '';
      $('purchaseResult').textContent = result.message + code;
      $('purchaseResult').hidden = false;
      if (name === 'storage-skill-purchase-us' && !(result.purchase?.state === 'completed' && result.purchase?.quota_verified)) result.ok = false;
    }
    if (!result.ok) {
      const detail = (result.stage ? ' · ' + result.stage : '') + (result.http_status ? ' · HTTP ' + result.http_status : '') + (result.apple_code ? ' · Apple 错误码：' + result.apple_code : '') + (result.apple_hint ? ' · ' + result.apple_hint : '');
      if (name === 'devices' && result.stage === 'device_identity_refresh_required') {
        notice(result.message || '设备管理登录态需要补齐', true);
        openLogin('reconnect');
        return;
      }
      if (name === 'validate-account' && result.stage === 'reconnect-required') {
        notice(result.message || '请重新连接当前账号', true);
        openLogin('reconnect');
        return;
      }
      if (name === 'hme-reachable-start' && result.stage === 'reconnect-required') {
        notice(result.message || '请重新连接当前子号', true);
        openLogin('reconnect');
        return;
      }
      if (['purchase-store-session', 'purchase-store-token-expired'].includes(result.stage)) {
        storeAuthReady = false;
        if (current && actionAccount === selectedAccount) current.store_session_ready = false;
        $('storeAuthSummary').textContent = '购买会话待验证，点击开通时自动检查。';
      }
      if (name === 'storage-skill-auth-local') {
        storeAuthReady = false;
        $('storeAuthSummary').textContent = (result.message || '购买会话验证未完成') + detail;
      }
      if (purchaseRequest || name === 'storage-purchase-prepare-us') $('planSummary').textContent = (result.message || '购买请求未完成') + detail;
      throw new Error((result.message || '操作未完成') + detail);
    }
    if (result.activation && actionAccount === selectedAccount) {
      activationInfo = result.activation;
      activationAccount = selectedAccount;
      if (current && result.activation.completed) { current.icloud_activated = true; current.activation_ready = false; }
      renderActivation(current);
    }
    if (result.store_authentication?.ready && actionAccount === selectedAccount && actionPID === (current?.status?.pid || 0) && actionRefresh === (current?.status?.last_refresh_at || '')) {
      storeAuthReady = true;
      storeAuthAccount = selectedAccount;
      $('storeAuthSummary').textContent = '购买会话已认证';
    }
    if (result.storage && actionAccount === selectedAccount) {
      const checkedAt = new Date().toISOString();
      if (current) { current.storage = result.storage; current.storage_checked_at = checkedAt; current.storage_stale = false; }
      renderStorage(result.storage, { checkedAt, stale: false });
    }
    if (result.storage_plan && actionAccount === selectedAccount) {
      const checkedAt = new Date().toISOString();
      if (current) { current.storage_plan = result.storage_plan; current.storage_plan_checked_at = checkedAt; current.storage_plan_stale = false; }
      renderPlans(result.storage_plan, { checkedAt, stale: false });
    }
    if (result.hide_my_email && actionAccount === selectedAccount) renderHME(result.hide_my_email);
    if (actionAccount === selectedAccount) {
      if (result.stage === 'hme-forward-pending') $('hmeSummary').textContent = result.message;
      if (result.stage === 'hme-reachable-code') { $('hmeReachableCodeForm').hidden = false; $('hmeReachableEmail').readOnly = true; $('hmeReachableCode').focus(); }
      if (['hme-reachable-completed', 'hme-reachable-added'].includes(result.stage)) { $('hmeReachableCodeForm').hidden = true; $('hmeReachableEmail').readOnly = false; $('hmeReachableCode').value = ''; }
      if (result.hme_candidate) showHMECandidate(result.hme_candidate);
      if (name === 'hme-reserve') showHMECandidate('');
    }
    if (result.family) {
      if (name === 'family-remove-member') activity('家庭成员已移出并完成双边核验');
      else if (name === 'family-disband') activity('家庭已解散并完成核验');
      else if (result.family.member) activity('家庭成员状态已确认');
      if (result.family.storage_participating) activity('家庭共享储存已启用');
    }
    if (result.purchase && actionAccount === selectedAccount) {
      $('planSummary').textContent = purchaseOutcomeMessage(result);
    }
    if (name === 'family-add-self' && !result.family) {
      const readback = await api('action', { action: 'family-info' }, { account: actionAccount });
      if (!readback.ok || !readback.family?.member || readback.family.self !== 1) throw new Error(readback.message || '家庭加入后的目标账号回读未完成');
      result.family = readback.family;
      let checkedAt = new Date().toISOString();
      if (actionAccount === selectedAccount) {
        if (current) { current.family = result.family; current.family_checked_at = checkedAt; current.family_stale = false; }
        renderFamily(result.family, { checkedAt, stale: false });
      }
      if (result.family.storage_known && result.family.storage_available && !result.family.storage_participating) {
        const joined = await api('action', { action: 'family-join-storage' }, { account: actionAccount });
        if (!joined.ok || !joined.family?.storage_participating || !joined.family?.storage_enabled) throw new Error(joined.message || '已加入家庭，但共享储存尚未生效');
        result.family = joined.family;
        checkedAt = new Date().toISOString();
        if (actionAccount === selectedAccount) {
          if (current) { current.family = result.family; current.family_checked_at = checkedAt; current.family_stale = false; }
          renderFamily(result.family, { checkedAt, stale: false });
        }
        result.message = '池内账号已加入家庭并启用共享 iCloud+ 储存';
      }
    }
    if (options.autoKey) { autoRefreshState.delete(options.autoKey); clearAutoRefreshAttempt(options.autoKey); }
    if (result.code && (!result.account_id || result.account_id === actionAccount) && actionAccount === selectedAccount && actionPID === (current?.status?.pid || 0) && actionVerificationContext === verificationContext) showCode(result);
    else if (!options.silent && result.stage === 'device_identity_refresh_required') notice(result.message || '设备管理需要重新验证', true);
    else if (!options.silent && !options.regionOnly && result.message) notice(result.message);
    await poll({ fresh: true });
    return result;
  } catch (error) {
    if (options.autoKey) { autoRefreshState.set(options.autoKey, 'failed'); markAutoRefreshAttempt(options.autoKey, 'failed'); }
    if (name === 'gift-redeem' && !giftResponseReceived && actionAccount === selectedAccount && actionPID === (current?.status?.pid || 0)) {
      $('giftResult').textContent = '兑换结果未确认，请核对官方账户余额后再操作；不会自动重试。';
    }
    if (!options.silent) notice(error.message, true);
  } finally {
    busy = false;
    if (options.autoKey) releaseAutoRefreshLease(actionAccount);
    document.body.classList.remove('busy');
    if (familyAction) $('familyCard').classList.remove('is-loading');
    if (hmeAction) $('hmeCard').classList.remove('is-loading');
    if (current && current.selected === selectedAccount) render(current);
  }
}

$('reloadView').addEventListener('click', poll);
$('codeButton').addEventListener('click', () => {
  if (current?.selected !== selectedAccount) return;
  const local = current.local_code_available && !current.status?.running;
  action(local ? 'local-device-code' : 'code');
});
$('devicesButton').addEventListener('click', () => action('devices'));
$('renewButton').addEventListener('click', () => action('validate-account'));
$('storageButton').addEventListener('click', () => action('storage-info'));
$('primaryMailCheck').addEventListener('click', () => action('mail-check'));
$('primaryMailEnsure').addEventListener('click', () => action('mail-ensure'));
async function checkStoreRegion(event) {
  if (busy || !selectedAccount || current?.selected !== selectedAccount || $('itunesStoreCheck').disabled) return;
  checkingStoreFor = selectedAccount;
  try {
    await action('itunes-check-us', {}, { regionOnly: event.currentTarget === $('storeRegion') });
  } finally {
    checkingStoreFor = '';
    if (current?.selected === selectedAccount) render(current);
  }
}
$('storeRegion').addEventListener('click', checkStoreRegion);
$('itunesStoreCheck').addEventListener('click', checkStoreRegion);
$('itunesStoreOnboard')?.addEventListener('click', () => action('itunes-onboard-us').finally(loadGlobalProxy));
$('appPasswordEnsure').addEventListener('click', () => {
  if (!$('appPasswordEnsure').disabled && current?.selected === selectedAccount) action('app-password-ensure');
});
$('appPasswordInput').addEventListener('input', () => {
  if (current) renderAppPassword(current, current.status?.running && current.status?.authenticated);
});
$('appPasswordForm').addEventListener('submit', async event => {
  event.preventDefault();
  const input = $('appPasswordInput'), code = input.value.trim(), enabled = !$('appPasswordSave').disabled;
  input.value = '';
  if (!code || !enabled || current?.selected !== selectedAccount) return;
  await action('app-password-save', {code});
});
$('subscriptionStatusButton').addEventListener('click', async () => {
  if ($('subscriptionStatusButton').disabled || subscriptionStatusLoading) return;
  const account = selectedAccount;
  subscriptionStatusLoading = true;
  try {
    const result = await action('storage-info');
    if (result?.ok && result.storage && selectedAccount === account) {
      notice(result.storage.paid_bytes > 0 ? 'iCloud+ 已开通 · ' + gib(result.storage.paid_bytes) : '个人 iCloud+ 未开通 · 总容量 ' + gib(result.storage.total_bytes));
    }
  } finally {
    subscriptionStatusLoading = false;
    if (current) render(current);
  }
});
$('securityQuestionsRead').addEventListener('click', async () => {
  const account = selectedAccount;
  if (current?.security_questions?.blocked && current.security_questions.blocked_reason !== 'rejected') {
    const result = await action('security-resume');
    if (!result?.ok || account !== selectedAccount) return;
  }
  await action('mail-check');
});
$('securityQuestionsClear').addEventListener('click', async () => {
  document.querySelectorAll('#securityQuestionsFields input').forEach(input => { input.value = ''; });
  await action('security-clear');
});
$('securityQuestionsForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  const account = selectedAccount, autoCreate = !!current?.primary_mail?.auto_create;
  let birthday = $('securityBirthday').value;
  const answers = [...document.querySelectorAll('#securityQuestionsFields input[data-question-id]')]
    .filter(input => input.value.trim()).map(input => ({id:Number(input.dataset.questionId), answer:input.value}));
  if (!answers.length && !birthday) { notice('请填写需要保存的答案或生日', true); return; }
  document.querySelectorAll('#securityQuestionsFields input').forEach(input => { input.value = ''; });
  try {
    const result = await action('security-save', {security_answers:answers, security_birthday:birthday});
    if (result?.ok && answers.length && account === selectedAccount) await action(autoCreate ? 'mail-ensure' : 'mail-check');
  } finally { birthday = ''; answers.forEach(answer => { answer.answer = ''; }); }
});
$('activationCheckButton').addEventListener('click', () => action('activation-plan'));
$('activationAcceptButton').addEventListener('click', () => {
  if (!activationInfo?.required) return;
  const tuple = activationInfo.region + ':' + activationInfo.icloud_version + ':' + (activationInfo.media_version || '');
  if (!confirm('确认接受 ' + activationInfo.region + ' 区 iCloud ' + activationInfo.icloud_version + ' 与媒体服务 ' + (activationInfo.media_version || '无更新') + ' 条款，并继续生成本账号 NAC 完成激活？')) return;
  action('activation-accept', { code: tuple });
});
$('familyRefreshButton').addEventListener('click', () => action('family-info'));
$('familyOrganizer').addEventListener('change', () => { if (current) render(current); });
$('familyRemoveMember').addEventListener('change', () => { if (current) render(current); });
$('familyAddButton').addEventListener('click', () => {
  const organizer = $('familyOrganizer').value;
  if (!organizer) return;
  const label = $('familyOrganizer').selectedOptions[0]?.textContent || organizer;
  if (!confirm('将当前账号加入 ' + label + ' 的家庭，并在可用时启用共享 iCloud+？购买共享和位置共享保持关闭。')) return;
  action('family-add-self', { code: organizer });
});
$('familyJoinStorageButton').addEventListener('click', () => action('family-join-storage'));
$('familyRemoveButton').addEventListener('click', () => {
  const target = $('familyRemoveMember').value;
  if (!target) return;
  const label = $('familyRemoveMember').selectedOptions[0]?.textContent || target;
  if (!confirm('确认将 ' + label + ' 移出当前家庭？该账号会立即失去共享 iCloud+，之后仍可重新拉入。购买共享和位置共享不会开启。')) return;
  action('family-remove-member', { code: target });
});
$('familyDisbandButton')?.addEventListener('click', () => {
  if (!familyInfo?.organizer || (familyInfo?.children || 0) > 0) return;
  if (!confirm('确认解散当前家庭？所有成员会立即退出家庭并失去共享 iCloud+，母号将恢复为未组建家庭状态。')) return;
  action('family-disband');
});
$('hmeListButton').addEventListener('click', () => action('hme-list'));
$('hmeGenerateButton').addEventListener('click', () => action('hme-generate'));
$('hmeForwardSelect').addEventListener('change', () => {
  const choice = $('hmeForwardSelect').value, currentTarget = hmeInfo?.selected_forward_to || '';
  $('hmeForwardButton').disabled = busy || !choice || choice.toLowerCase() === currentTarget.toLowerCase();
});
$('hmeForwardButton').addEventListener('click', () => {
  const target = $('hmeForwardSelect').value, currentTarget = hmeInfo?.selected_forward_to || '';
  if (!target || target.toLowerCase() === currentTarget.toLowerCase()) return;
  if (!confirm('确认将当前账号的所有隐私邮箱统一转发到 ' + target + '？')) return;
  action('hme-forward', { code: target });
});
$('hmeReachableEmail').addEventListener('input', () => { if (current) render(current); });
$('hmeReachableStartButton').addEventListener('click', () => {
  const address = $('hmeReachableEmail').value.trim();
  if (!address) return;
  if (!confirm('确认通过 Apple 账户协议向 ' + address + ' 发送验证邮件？验证成功后将自动把当前子号的所有隐私邮箱切换到该目标。')) return;
  action('hme-reachable-start', { code: address });
});
$('hmeReachableCodeForm').addEventListener('submit', event => {
  event.preventDefault();
  const code = $('hmeReachableCode').value.trim();
  $('hmeReachableCode').value = '';
  if (code) action('hme-reachable-verify', { code });
});
$('hmeCreateLabel').addEventListener('input', () => { if (current) render(current); });
$('hmeCancelCandidate').addEventListener('click', () => showHMECandidate(''));
$('hmeReserveButton').addEventListener('click', () => {
  const label = $('hmeCreateLabel').value.trim(), note = $('hmeCreateNote').value.trim();
  if (!hmeCandidate || !label) return;
  if (!confirm('确认创建 ' + hmeCandidate + ' 并开始转发邮件？')) return;
  action('hme-reserve', { code: hmeCandidate, label, note });
});
$('hmeSearch').addEventListener('input', () => { hmeVisible = 100; renderHME(hmeInfo); });
for (const button of document.querySelectorAll('[data-hme-filter]')) {
  button.addEventListener('click', () => {
    hmeFilter = button.dataset.hmeFilter;
    hmeVisible = 100;
    for (const item of document.querySelectorAll('[data-hme-filter]')) item.classList.toggle('active', item === button);
    renderHME(hmeInfo);
  });
}
$('hmeMoreButton').addEventListener('click', () => { hmeVisible += 100; renderHME(hmeInfo); });
$('closeHMEEdit').addEventListener('click', () => { $('hmeEditDialog').close(); hmeEditing = ''; });
$('hmeEditDialog').addEventListener('close', () => { hmeEditing = ''; });
$('hmeEditForm').addEventListener('submit', event => {
  event.preventDefault();
  const email = hmeEditing, label = $('hmeEditLabel').value.trim(), note = $('hmeEditNote').value.trim();
  if (!email || !label) return;
  $('hmeEditDialog').close();
  action('hme-update', { code: email, label, note });
});
$('giftCode').addEventListener('input', () => { if (current) render(current); });
$('giftRedeemForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || !current?.status?.running || !current?.status?.authenticated || !current?.control_ready || !current?.gift_card_available) return;
  const code = $('giftCode').value.trim().toUpperCase();
  if (!/^X[A-Z0-9]{15}$/.test(code)) return;
  if (!confirm('确认将这张充值礼品卡兑换到 ' + (current?.login_account || current?.account || '当前账号') + '？兑换码将被消耗；本次只提交兑换，不会自动购买订阅。')) return;
  $('giftCode').value = '';
  $('giftResult').textContent = '正在检查兑换会话并提交兑换…';
  await action('gift-redeem', { code });
});
$('purchaseButton').addEventListener('click', async () => {
  if (busy || purchaseFlowRunning || !current?.status?.running || !current?.status?.authenticated || !current?.control_ready || hasPaidStorage(current)) return;
  const account = selectedAccount, pid = current.status.pid;
  const sameSession = () => selectedAccount === account && current?.status?.pid === pid && current?.status?.authenticated && current?.control_ready;
  purchaseFlowRunning = true;
  try {
    $('purchaseResult').hidden = false;
    $('purchaseResult').textContent = '正在检查容量、50GB 方案与购买会话…';
    const quota = await action('storage-info');
    if (!quota?.ok || !sameSession()) return;
    if (hasPaidStorage(current)) {
      $('purchaseResult').textContent = 'iCloud+ 已开通';
      $('purchaseResult').hidden = false;
      return;
    }
    const plans = await action('storage-plan');
    if (!plans?.ok || !sameSession()) return;
    const requestedAction = purchaseAction, price = purchaseLabel;
    if (!requestedAction || !price) {
      $('purchaseResult').textContent = '当前没有可开通的已核验 50GB 月付方案。';
      $('purchaseResult').hidden = false;
      notice('当前没有可开通的已核验 50GB 月付方案。', true);
      return;
    }
    if (requestedAction === 'storage-skill-purchase-us') {
      if (!current.purchase_preparation_available) { notice('请重新连接账号加载新版购买预检查。', true); openLogin('reconnect'); return; }
      const prepared = await action('storage-purchase-prepare-us');
      if (!prepared?.ok || !sameSession() || purchaseAction !== requestedAction || purchaseLabel !== price || hasPaidStorage(current)) return;
    }
    if (!sameSession()) return;
    if (!confirm('确认给 ' + (current.login_account || current.account || '当前账号') + ' 开通 iCloud+ 50GB（' + price + '）？这是会产生真实扣款并自动续费的订阅。')) return;
    await action(requestedAction);
  } finally {
    purchaseFlowRunning = false;
    if (current) render(current);
  }
});
$('addAccountButton').addEventListener('click', () => openLogin('add'));
$('addAccountButtonSecondary').addEventListener('click', () => openLogin('add'));
$('removeAccountButton').addEventListener('click', async () => {
  if (busy) return;
  if (!selectedAccount) { notice('当前是内置账号，先在左侧选择要移除的账号', true); return; }
  if (!confirm('确定移除该账号并彻底删除配对的本地 Mac 环境（含设备身份、本地会话与缓存，不可恢复）？')) return;
  busy = true;
  try {
    const result = await api('accounts/remove', { id: selectedAccount });
    if (!result.ok) throw new Error(result.message);
    notice(result.message);
    selectedAccount = '';
    localStorage.removeItem('selected-account');
    await loadGlobalProxy();
  } catch (error) {
    notice(error.message, true);
  } finally {
    busy = false;
    await poll();
  }
});
$('copyButton').addEventListener('click', async () => {
  if (!privateCode) return;
  try { await navigator.clipboard.writeText(privateCode); notice('验证码已复制'); }
  catch { notice('复制失败，请手动输入屏幕上的验证码', true); }
});
$('allowButton').addEventListener('click', () => { if (current?.pending) action('allow', { request_id: current.pending.id }); });
$('denyButton').addEventListener('click', () => { if (current?.pending) action('deny', { request_id: current.pending.id }); });
$('startButton').addEventListener('click', () => reconnectWithSavedPassword());
$('reloginButton').addEventListener('click', () => {
  if (!$('reloginButton').disabled && current?.selected === selectedAccount) reconnectWithSavedPassword();
});
$('closeLogin').addEventListener('click', () => { $('password').value = ''; $('loginDialog').close(); });
$('loginDialog').addEventListener('close', () => { $('password').value = ''; });
$('loginForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  busy = true;
  loginSubmitting = true;
  const mode = loginMode;
  const creds = { apple_id: $('appleID').value.trim(), password: $('password').value, twofactor: $('twofactor').value, remember_password: $('rememberPassword').checked };
  $('password').value = '';
  renderLoginState();
  try {
    if (mode === 'reconnect' && loginAccount !== selectedAccount) throw new Error('当前账号已切换，请重新打开连接窗口');
    const result = await api(mode === 'add' ? 'accounts/add' : 'start', creds);
    if (!result.ok) throw new Error(result.message);
    if (mode === 'add' && result.account_id) {
      selectedAccount = result.account_id;
      localStorage.setItem('selected-account', selectedAccount);
      familyInfo = null; familyAccount = ''; familyCheckedAt = ''; familyStale = false;
      storageAccount = ''; storageCheckedAt = ''; planAccount = ''; planCheckedAt = '';
      purchaseAction = ''; purchaseLabel = ''; activationInfo = null; activationAccount = '';
      storeAuthReady = false; storeAuthAccount = ''; storeAuthPID = 0; storeAuthRefresh = '';
      giftOwner = ''; giftPID = 0;
      clearCode(); resetHME(); renderFamily(null); renderStorage(null); renderPlans(null);
    }
    $('loginDialog').close();
    notice(result.message);
  } catch (error) {
    notice(error.message, true);
  } finally {
    busy = false;
    loginSubmitting = false;
    creds.password = '';
    renderLoginState();
    if ($('loginDialog').open) $('password').focus();
    if (current?.selected === selectedAccount) render(current);
    await poll({ fresh: true });
  }
});
$('smsForm').addEventListener('submit', event => {
  event.preventDefault();
  const code = $('smsCode').value;
  $('smsCode').value = '';
  action(current?.status?.state === 'awaiting_account_validation' ? 'submit-account-code' : 'submit-sms', { code });
});
$('resendButton').addEventListener('click', () => action('resend-sms'));
$('pairingForm').addEventListener('submit', event => {
  event.preventDefault();
  const code = $('pairingCode').value;
  $('pairingCode').value = '';
  action('submit-pairing', { code });
});
$('stopButton').addEventListener('click', () => { $('stopDialog').showModal(); });
$('cancelStop').addEventListener('click', () => { $('stopDialog').close(); });
$('confirmStop').addEventListener('click', async () => {
  if (busy) return;
  busy = true;
  $('stopDialog').close();
  try {
    const result = await api('stop', { account: selectedAccount });
    if (!result.ok) throw new Error(result.message);
    clearCode();
    notice(result.message);
    await poll();
  } catch (error) {
    notice(error.message, true);
  } finally {
    busy = false;
    await poll();
  }
});

function applyRoute() {
  const route = (location.hash || '#overview').slice(1);
  const page = ['overview', 'icloud', 'devices', 'requests'].includes(route) ? route : 'overview';
  const titles = {
    icloud: ['iCloud+', '查询云端储存容量，核验报价并开通可用的订阅方案。', '订阅与云端容量'],
    overview: ['设备与登录', '在一处管理设备身份、后台守护状态、家庭共享与安全验证码。', '你的 Apple 工作空间'],
    devices: ['我的设备', '查看和刷新当前账号关联的受信任硬件与本机虚拟身份。', '已关联硬件与身份'],
    requests: ['登录请求', '实时审批 Apple 发来的登录确认、Mac 解锁账户请求与官方客户端配对。', '安全审批与解锁']
  };
  document.querySelector('main').className = 'view-' + page;
  document.querySelector('.page-header h1').textContent = titles[page][0];
  document.querySelector('.page-header p').textContent = titles[page][1];
  if ($('pageEyebrow')) $('pageEyebrow').textContent = titles[page][2];
  for (const item of document.querySelectorAll('nav a')) {
    const selected = item.getAttribute('href') === '#' + page;
    item.classList.toggle('selected', selected);
    if (selected) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  }
}
for (const link of document.querySelectorAll('nav a')) link.addEventListener('click', applyRoute);
window.addEventListener('hashchange', applyRoute);
applyRoute();
requestAnimationFrame(() => requestAnimationFrame(() => document.body.classList.add('ui-ready')));
poll();
setInterval(poll, 2500);
setInterval(tickCode, 250);
window.addEventListener('pagehide', clearCode);

let syncProfiles = [], syncDefaultKeySaved = false, syncTokenEditing = false, syncConfigBusy = false, syncPending = null, syncImported = null;
let syncProfileLoad = null;
function syncTokenMode() {
  const profile = syncProfiles.find(item => item.id === $('serverSyncProfile').value);
  const unchanged = !!profile && profile.url === $('serverSyncURL').value.trim().replace(/\/+$/, '');
  const profileSaved = unchanged && !!profile.key_saved;
  const hasSaved = profileSaved || syncDefaultKeySaved;
  const showInput = !hasSaved || syncTokenEditing;
  $('serverSyncToken').hidden = !showInput;
  $('serverSyncToken').required = !hasSaved;
  $('serverSyncToken').placeholder = profileSaved ? '已加密保存，留空不更换' : syncDefaultKeySaved ? '留空使用已保存的默认密钥' : '请输入此服务器的密钥';
  $('serverSyncTokenSaved').hidden = showInput;
  $('serverSyncTokenSavedText').textContent = profileSaved
    ? '已加密保存，直接点“确认同步”即可（无需填写）'
    : '已启用默认密钥，留空自动复用（无需填写）';
}
function renderSyncVerification(result, preserveSource) {
  const source = $('serverSyncOTPSource');
  const previous = source.value;
  source.replaceChildren();
  if (result.device_code_supported || result.verification !== 'sms') source.add(new Option('iPhone / Mac', 'trusted_device'));
  if (result.verification === 'sms') source.add(new Option('手机短信', 'sms'));
  if (preserveSource && [...source.options].some(option => option.value === previous)) source.value = previous;
  updateSyncCodePlaceholder();
}
function updateSyncCodePlaceholder() {
  $('serverSyncOTP').placeholder = $('serverSyncOTPSource').value === 'sms' ? '手机短信中的六位验证码' : 'iPhone 或 Mac 上的六位验证码';
}
$('serverSyncOTPSource').addEventListener('change', () => {
  $('serverSyncOTP').value = '';
  updateSyncCodePlaceholder();
});
function resetSyncLogin() {
  syncPending = null; syncImported = null;
  $('serverSyncOTP').value = ''; $('serverSyncOTP').required = false;
  $('serverSyncOTPRow').hidden = true;
  $('serverSyncSubmit').textContent = '确认同步';
}
function syncFeedback(message, failed = false) {
  $('serverSyncFeedback').textContent = message;
  $('serverSyncFeedback').classList.toggle('error', failed);
}
function syncResult(account, message, failed = false) {
  const result = $('serverSyncResult');
  result.dataset.account = account;
  result.textContent = message;
  result.classList.toggle('stale', failed);
  result.hidden = account !== selectedAccount;
}
function syncConfigLock(locked) {
  syncConfigBusy = locked;
  for (const element of $('serverSyncForm').querySelectorAll('input, select, button')) {
    if (element.id !== 'serverSyncClose') element.disabled = locked;
  }
  $('serverSyncDelete').disabled = locked || !$('serverSyncProfile').value;
}
function selectSyncProfile(id) {
  resetSyncLogin();
  const profile = syncProfiles.find(item => item.id === id);
  $('serverSyncProfile').value = profile?.id || '';
  $('serverSyncURL').value = profile?.url || '';
  $('serverSyncToken').value = '';
  syncTokenEditing = false;
  syncTokenMode();
  $('serverSyncDelete').disabled = !profile;
  $('serverRecoveryEnabled').checked = profile?.recovery_enabled ?? true;
  $('serverRecoveryStatus').textContent = profile?.recovery_enabled === true
    ? (profile.recovery_status?.message || '已启用，等待服务器请求')
    : profile && profile.recovery_enabled === undefined
      ? '同步完成后启用'
      : '';
  syncFeedback('');
}
function renderSyncProfiles(data) {
  if (!Array.isArray(data?.profiles)) throw new Error('服务器配置读取失败，请重新打开同步窗口。');
  syncProfiles = data.profiles;
  syncDefaultKeySaved = !!data.default_key_saved;
  const select = $('serverSyncProfile');
  select.replaceChildren(new Option('新增服务器', ''));
  syncProfiles.forEach((profile, index) => select.add(new Option(`${index + 1}. ${profile.url}`, profile.id)));
  selectSyncProfile(data.selected);
}
async function saveSyncProfile() {
  if (!$('serverSyncForm').reportValidity()) return null;
  const data = await api('sync-profiles', {operation:'save', id:$('serverSyncProfile').value,
    url:$('serverSyncURL').value.trim(), token:$('serverSyncToken').value});
  $('serverSyncToken').value = '';
  renderSyncProfiles(data);
  return syncProfiles.find(item => item.id === data.selected);
}
$('serverSyncButton').addEventListener('click', async () => {
  if ($('serverSyncButton').disabled) return;
  if (syncConfigBusy && !syncProfileLoad) {
    syncResult(selectedAccount, '上一次服务器操作仍在处理，请稍后再试。');
    return;
  }
  syncProfileLoad?.abort();
  const load = new AbortController();
  syncProfileLoad = load;
  serverSyncAccount = selectedAccount; serverSyncPID = current?.status?.pid || 0;
  $('serverSyncAccount').textContent = current?.login_account || current?.account || '当前账号';
  selectSyncProfile('');
  $('serverSyncDialog').showModal();
  syncConfigLock(true);
  syncFeedback('正在读取服务器配置…');
  const timeout = setTimeout(() => load.abort(), 15000);
  let loaded = false;
  try {
    const data = await api('sync-profiles', undefined, {signal:load.signal});
    if (syncProfileLoad !== load) return;
    renderSyncProfiles(data);
    loaded = true;
  } catch (error) {
    if (syncProfileLoad === load) {
      const message = load.signal.aborted ? '读取配置超时，请关闭后重新打开。' : error.message;
      syncFeedback(message, true);
      syncResult(serverSyncAccount, message, true);
    }
  } finally {
    clearTimeout(timeout);
    if (syncProfileLoad === load) {
      syncProfileLoad = null;
      syncConfigLock(!loaded);
      // A failed read locks this incomplete form only until it is closed.
      syncConfigBusy = false;
    }
  }
});
$('serverSyncClose').addEventListener('click', () => $('serverSyncDialog').close());
$('serverSyncDialog').addEventListener('close', () => {
  if ($('serverSyncDialog').open) return;
  if (syncProfileLoad) {
    const load = syncProfileLoad;
    syncProfileLoad = null;
    load.abort();
    syncConfigLock(false);
  }
  syncTokenEditing = false;
  $('serverSyncToken').value = '';
  resetSyncLogin();
});
$('serverSyncProfile').addEventListener('change', async () => {
  const id = $('serverSyncProfile').value;
  selectSyncProfile(id);
  if (!id) return;
  syncConfigLock(true);
  try { await api('sync-profiles', {operation:'select', id}); }
  catch (error) { syncFeedback(error.message, true); }
  finally { syncConfigLock(false); }
});
$('serverSyncTokenChange').addEventListener('click', () => {
  syncTokenEditing = true;
  syncTokenMode();
  $('serverSyncToken').focus();
});
$('serverSyncToken').addEventListener('input', resetSyncLogin);
$('serverSyncURL').addEventListener('input', () => {
  resetSyncLogin();
  syncTokenMode();
});
$('serverSyncSave').addEventListener('click', async () => {
  if (syncConfigBusy || !$('serverSyncForm').reportValidity()) return;
  syncConfigLock(true);
  try { await saveSyncProfile(); syncFeedback('配置已加密保存'); }
  catch (error) { syncFeedback(error.message, true); }
  finally { syncConfigLock(false); }
});
$('serverSyncDelete').addEventListener('click', async () => {
  if (syncConfigBusy || !$('serverSyncProfile').value || !confirm('删除这个服务器配置？')) return;
  syncConfigLock(true);
  try { renderSyncProfiles(await api('sync-profiles', {operation:'delete',id:$('serverSyncProfile').value})); syncFeedback('配置已删除'); }
  catch (error) { syncFeedback(error.message, true); }
  finally { syncConfigLock(false); }
});
$('serverSyncForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy || syncConfigBusy) { syncFeedback('正在处理其他操作，请稍后再试', true); return; }
  if (selectedAccount !== serverSyncAccount || current?.status?.pid !== serverSyncPID) { syncFeedback('账号连接已变化，请重新打开同步窗口', true); return; }
  const account = serverSyncAccount, pid = serverSyncPID;
  const sameSession = () => $('serverSyncDialog').open && selectedAccount === account && current?.status?.pid === pid;
  syncConfigLock(true);
  busy = true;
  syncFeedback('正在保存服务器配置…');
  syncResult(account, '正在同步…');
  let completed = false;
  try {
    const pending = syncPending;
    const recoveryEnabled = $('serverRecoveryEnabled').checked;
    const profile = syncImported || await saveSyncProfile();
    if (!sameSession()) return;
    if (!profile) throw new Error('服务器配置未保存，请检查地址和密钥。');
    if (!syncImported) {
      if (current?.app_password?.state !== 'ready') {
        syncFeedback('正在配置应用专用密码…');
        const prepared = await api('action', {action:'app-password-ensure'});
        if (!sameSession()) return;
        if (prepared.app_password) current.app_password = prepared.app_password;
        if (!prepared.ok || prepared.app_password?.state !== 'ready') {
          throw new Error(prepared.message || '应用专用密码尚未配置，请完成账户验证后重试');
        }
      }
      syncFeedback('正在同步 Web 会话和 IMAP…');
      const imported = await api('action', {action:'hme-server-sync',profile_id:profile.id,note:profile.url,label:current?.account || ''});
      if (!sameSession()) return;
      if (!imported.ok) throw new Error(imported.message || '账号同步未完成');
      syncImported = profile;
    }
    const code = pending ? $('serverSyncOTP').value.trim() : '';
    $('serverSyncOTP').value = '';
    syncFeedback(pending ? '正在验证…' : 'Web 和 IMAP 已同步，正在登录 Apple 新通道…');
    const loginAction = pending && pending.device_code_supported && $('serverSyncOTPSource').value === 'trusted_device' ? 'hme-server-login-device' : 'hme-server-login';
    const result = await api('action', {action:loginAction,profile_id:profile.id,note:profile.url,
      ...(pending ? {request_id:pending.challenge,label:code} : {})});
    if (!sameSession()) return;
    if (result.server_login?.state === 'otp_required') {
      syncPending = result.server_login;
      renderSyncVerification(syncPending, !!pending);
      $('serverSyncOTPRow').hidden = false; $('serverSyncOTP').required = true;
      $('serverSyncSubmit').textContent = '验证并完成';
      syncFeedback(result.message || '请输入受信任设备上的六位验证码');
      syncResult(account, '同步尚待验证');
      return;
    }
    if (!result.ok || result.server_login?.state !== 'ready') {
      syncPending = null; $('serverSyncOTPRow').hidden = true; $('serverSyncOTP').required = false;
      $('serverSyncSubmit').textContent = '完成服务器登录';
      throw new Error(result.message || '服务器新通道尚未就绪');
    }
    await api('sync-recovery', {profile_id:profile.id,url:profile.url,enabled:recoveryEnabled});
    if (!sameSession()) return;
    completed = true;
    syncResult(account, '已同步到服务器');
    $('serverSyncDialog').close();
    notice(result.message || 'Web、IMAP 和 Apple 新通道均已就绪');
  } catch (error) {
    if (sameSession()) {
      syncFeedback(error.message, true);
      syncResult(account, error.message, true);
    }
  }
  finally {
    if (!completed && !sameSession() && selectedAccount === account) syncResult(account, '同步窗口已关闭，结果待核实。');
    busy = false; syncConfigLock(false);
    if (current) render(current);
    if (sameSession() && syncPending) $('serverSyncOTP').focus();
  }
});

$('serverRecoveryEnabled').addEventListener('change', async () => {
  const profile = syncProfiles.find(item => item.id === $('serverSyncProfile').value);
  if (!profile) return;
  const enabled = $('serverRecoveryEnabled').checked;
  if (enabled && !profile.recovery_enabled && !syncImported) {
    $('serverRecoveryStatus').textContent = '同步完成后启用';
    return;
  }
  syncConfigLock(true);
  try {
    await api('sync-recovery', {profile_id:profile.id,url:profile.url,enabled});
    profile.recovery_enabled = enabled;
    $('serverRecoveryStatus').textContent = enabled ? '已启用，等待服务器请求' : '已关闭';
  } catch (error) { $('serverRecoveryEnabled').checked = !enabled; syncFeedback(error.message, true); }
  finally { syncConfigLock(false); }
});

let globalProxyState = { enabled: false, configured: false, active_count: 0, summary: '未配置（走本机默认网络 / Clash）' };
function renderGlobalProxy(info) {
  globalProxyState = info || { enabled: false, configured: false, active_count: 0, summary: '未配置（走本机默认网络 / Clash）' };
  const btn = $('proxyToggleButton');
  const label = $('proxyToggleText');
  if (btn && label) {
    const active = !!globalProxyState.enabled && !!globalProxyState.configured;
    btn.classList.toggle('active', active);
    if (active) {
      const suffix = globalProxyState.active_count > 0 ? ` (${globalProxyState.active_count}个开通中)` : '';
      label.textContent = '新号代理 · ' + (globalProxyState.host || '已开启') + suffix;
      btn.title = '新号自动代理已开启：' + (globalProxyState.summary || '') + '（仅对添加的新账号生效，开完美区 iTunes 自动切回本机 Clash）';
    } else if (globalProxyState.configured) {
      label.textContent = '新号代理 · 已关闭';
      btn.title = '已保存代理（' + (globalProxyState.summary || '') + '），当前已关闭并走本机 Clash（点击开启）';
    } else {
      label.textContent = '新号代理 · 已关闭';
      btn.title = '未配置新号代理，所有账号走本机默认网络 / Clash（点击配置）';
    }
  }
  const hint = $('proxySavedHint');
  if (hint) {
    if (globalProxyState.configured) {
      const authNote = globalProxyState.password_saved ? '（认证信息已 DPAPI 加密保存，留空输入框则沿用当前代理）' : '（留空输入框则沿用当前代理）';
      hint.textContent = '已保存：' + (globalProxyState.summary || '') + ' ' + authNote;
    } else {
      hint.textContent = '支持 1024proxy 复制格式（hostname:port:username:password）以及 socks5://、http://。';
    }
  }
  const clearBtn = $('proxyClearButton');
  if (clearBtn) clearBtn.disabled = !globalProxyState.configured;
}
function setProxyTestMessage(message, kind = '') {
  const el = $('proxyTestResult');
  if (!el) return;
  el.textContent = message || '';
  el.hidden = !message;
  el.classList.toggle('ok', kind === 'ok');
  el.classList.toggle('error', kind === 'error');
}
function setProxyDialogBusy(locked) {
  ['proxyEnabled', 'proxyInput', 'proxyTestButton', 'proxyClearButton', 'proxySaveButton'].forEach(id => {
    const el = $(id);
    if (el) el.disabled = locked || (id === 'proxyClearButton' && !globalProxyState.configured);
  });
}
async function loadGlobalProxy() {
  try {
    const info = await api('proxy', undefined, { account: '' });
    renderGlobalProxy(info);
  } catch {}
}
$('proxyToggleButton')?.addEventListener('click', async () => {
  await loadGlobalProxy();
  $('proxyEnabled').checked = !!globalProxyState.enabled;
  $('proxyInput').value = '';
  setProxyTestMessage('');
  $('proxyDialog').showModal();
});
$('proxyClose')?.addEventListener('click', () => $('proxyDialog').close());
$('proxyTestButton')?.addEventListener('click', async () => {
  const raw = $('proxyInput').value.trim();
  if (!raw && !globalProxyState.configured) {
    setProxyTestMessage('请先填写代理地址后再测试连通性', 'error');
    return;
  }
  setProxyDialogBusy(true);
  setProxyTestMessage('正在通过代理检测出口 IP（最多 12 秒）…');
  try {
    const res = await api('proxy/test', { proxy: raw }, { account: '' });
    setProxyTestMessage(res.message || (res.ok ? '代理连通成功' : '代理连接失败'), res.ok ? 'ok' : 'error');
  } catch (error) {
    setProxyTestMessage(error.message || '代理测试失败', 'error');
  } finally {
    setProxyDialogBusy(false);
  }
});
$('proxyClearButton')?.addEventListener('click', async () => {
  setProxyDialogBusy(true);
  setProxyTestMessage('');
  try {
    const res = await api('proxy', { clear: true }, { account: '' });
    renderGlobalProxy(res.proxy);
    $('proxyEnabled').checked = false;
    $('proxyInput').value = '';
    notice(res.message || '已清除全局代理配置');
    activity(res.message || '已清除全局代理配置');
  } catch (error) {
    setProxyTestMessage(error.message || '清除失败', 'error');
  } finally {
    setProxyDialogBusy(false);
  }
});
$('proxyForm')?.addEventListener('submit', async event => {
  event.preventDefault();
  const enabled = $('proxyEnabled').checked;
  const raw = $('proxyInput').value.trim();
  if (enabled && !raw && !globalProxyState.configured) {
    setProxyTestMessage('请先填写代理地址后再开启全局代理', 'error');
    return;
  }
  setProxyDialogBusy(true);
  setProxyTestMessage('');
  try {
    const res = await api('proxy', { enabled, proxy: raw }, { account: '' });
    renderGlobalProxy(res.proxy);
    $('proxyInput').value = '';
    $('proxyDialog').close();
    notice(res.message || (enabled ? '全局代理已开启' : '全局代理已关闭'));
    activity(res.message || (enabled ? '全局代理已开启' : '全局代理已关闭'));
  } catch (error) {
    setProxyTestMessage(error.message || '保存代理配置失败', 'error');
  } finally {
    setProxyDialogBusy(false);
  }
});
loadGlobalProxy();
