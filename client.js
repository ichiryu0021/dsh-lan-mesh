window.__ModuleLoader__.load({
  id: 'dsh-lan-mesh',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const NS = 'lan-mesh';
    const SLOT = 'sidebar.footer.action';
    const tw = { display: 'flex', alignItems: 'center', gap: '8px' };
    const zh = {
      trigger: '设备配对', title: 'LAN Mesh 设备配对', loading: '正在读取配对状态…',
      incoming: '待确认请求', outgoing: '等待对方同意', paired: '已配对设备', nearby: '发现的设备',
      manual: '按地址配对', placeholder: 'http://192.168.1.20:47821', request: '请求配对', refresh: '刷新',
      allow: '允许', reject: '拒绝', revoke: '解除配对', close: '关闭', none: '暂无',
      code: '确认码', pending: '等待同意', online: '在线', offline: '离线',
      hint: '请确认设备名称和确认码与对方屏幕一致，再点击“允许”。首次配对后无需再输入口令。',
      incomingNote: '这台电脑收到了配对请求。允许后将为该设备生成专用密钥。',
      pendingNote: '等待对方在其 DSH 的 LAN Mesh 面板点击“允许”。',
      manualNote: '自动发现不可用时，可输入对方的局域网地址。',
      confirmRevoke: '解除与“{name}”的配对？该设备需要重新获得允许才能连接。',
      err: '操作失败：{message}', recent: '最近记录',
      'recent.pair': '配对结束：{target}（{status}）', 'recent.paired': '设备已配对：{target}',
      autoOn: '同账号自动配对已开启', autoOff: '同账号自动配对已关闭',
      autoAnchor: '账号指纹 {label}', autoNoAnchor: '暂无账号锚点（{status}）',
      autoNote: '登录同一个 DeepSeek 账号的电脑会自动完成配对，仅限内网地址；可随时暂停或单独解除。',
      autoPause: '暂停自动配对', autoResume: '开启自动配对',
      autoTag: '自动', sameAccountTag: '同账号',
      autoPausedUntil: '自动配对将在 {time} 恢复',
    };
    const en = {
      trigger: 'Pair devices', title: 'LAN Mesh device pairing', loading: 'Loading pairing status…',
      incoming: 'Incoming requests', outgoing: 'Waiting for approval', paired: 'Paired devices', nearby: 'Discovered devices',
      manual: 'Pair by address', placeholder: 'http://192.168.1.20:47821', request: 'Request pairing', refresh: 'Refresh',
      allow: 'Allow', reject: 'Reject', revoke: 'Unpair', close: 'Close', none: 'None',
      code: 'Confirmation code', pending: 'Pending', online: 'Online', offline: 'Offline',
      hint: 'Check the device name and code against the other computer before clicking Allow. No passphrase is needed after pairing.',
      incomingNote: 'Approve only if you initiated this pairing or recognise the device.',
      pendingNote: 'Waiting for the other computer to click Allow in its LAN Mesh panel.',
      manualNote: 'If discovery is unavailable, enter the peer LAN URL.',
      confirmRevoke: 'Unpair “{name}”? That device must be approved again before it can connect.',
      err: 'Failed: {message}', recent: 'Recent',
      'recent.pair': 'Pairing ended: {target} ({status})', 'recent.paired': 'Paired: {target}',
      autoOn: 'Same-account auto pairing is on', autoOff: 'Same-account auto pairing is off',
      autoAnchor: 'Account fingerprint {label}', autoNoAnchor: 'No account anchor yet ({status})',
      autoNote: 'Computers signed into the same DeepSeek account pair themselves, over private network addresses only. Pause it any time or unpair one device.',
      autoPause: 'Pause auto pairing', autoResume: 'Enable auto pairing',
      autoTag: 'auto', sameAccountTag: 'same account',
      autoPausedUntil: 'Auto pairing resumes at {time}',
    };
    const css = `
      .lm-root{display:contents}
      .lm-trigger{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-width:28px;height:26px;padding:0 8px;border:1px solid var(--dsw-alias-border-l1);border-radius:7px;background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);font:inherit;font-size:12px;cursor:pointer}
      .lm-trigger:hover{background:var(--dsw-alias-bg-layer-2)}
      .lm-trigger.pending{border-color:var(--dsw-alias-brand-primary);color:var(--dsw-alias-brand-primary)}
      .lm-trigger:focus-visible,.lm-btn:focus-visible,.lm-link:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:1px}
      .lm-badge{min-width:16px;height:16px;line-height:16px;padding:0 4px;border-radius:9px;background:var(--dsw-alias-brand-primary);color:var(--dsw-alias-bg-base);font-size:10px;font-weight:600;text-align:center}
      .lm-scrim{position:fixed;inset:0;z-index:1000;background:color-mix(in srgb,var(--dsw-alias-bg-base) 62%,transparent);display:flex;justify-content:center;align-items:flex-start;padding:56px 16px 24px;box-sizing:border-box}
      .lm-panel{width:min(440px,100%);max-height:calc(100vh - 96px);overflow:auto;box-sizing:border-box;background:var(--dsw-alias-bg-overlay);color:var(--dsw-alias-label-primary);border:1px solid var(--dsw-alias-border-l2);border-radius:12px;padding:16px;font-family:var(--dsw-font-family,inherit);font-size:13px;line-height:19px}
      .lm-head{display:flex;align-items:center;gap:8px;margin-bottom:4px}.lm-title{font-size:15px;font-weight:650;flex:1}
      .lm-sub{color:var(--dsw-alias-label-secondary);font-size:12px;margin-bottom:12px}
      .lm-btn{display:inline-flex;align-items:center;justify-content:center;gap:4px;height:28px;padding:0 11px;border:1px solid var(--dsw-alias-border-l2);border-radius:6px;background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);font:inherit;font-size:12px;cursor:pointer;white-space:nowrap}
      .lm-btn:hover:not(:disabled){background:var(--dsw-alias-bg-layer-2)}
      .lm-btn:disabled{opacity:.5;cursor:default}.lm-btn.allow{border-color:var(--dsw-alias-state-success-primary);color:var(--dsw-alias-state-success-primary)}
      .lm-btn.reject,.lm-btn.revoke{border-color:var(--dsw-alias-state-error-primary);color:var(--dsw-alias-state-error-primary)}
      .lm-link{border:0;background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer;font:inherit;font-size:12px;padding:2px 4px}
      .lm-link:hover{color:var(--dsw-alias-label-primary)}
      .lm-section{margin-top:14px}.lm-section-title{font-size:12px;font-weight:600;color:var(--dsw-alias-label-secondary);margin-bottom:6px;letter-spacing:.02em}
      .lm-card{display:flex;flex-direction:column;gap:6px;padding:10px;border:1px solid var(--dsw-alias-border-l1);border-radius:8px;background:var(--dsw-alias-bg-layer-1);margin-bottom:6px}
      .lm-card.incoming{border-color:var(--dsw-alias-brand-primary);background:var(--dsw-alias-bg-layer-2)}
      .lm-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.lm-grow{flex:1;min-width:0}.lm-name{font-weight:600;overflow-wrap:anywhere}.lm-meta{font-size:11px;color:var(--dsw-alias-label-secondary);overflow-wrap:anywhere}
      .lm-code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:20px;font-weight:650;letter-spacing:.12em;color:var(--dsw-alias-brand-primary)}
      .lm-dot{width:7px;height:7px;border-radius:50%;background:var(--dsw-alias-state-idle-primary);display:inline-block}.lm-dot.on{background:var(--dsw-alias-state-success-primary)}
      .lm-alert{padding:8px 10px;border:1px solid var(--dsw-alias-state-error-primary);border-radius:7px;color:var(--dsw-alias-state-error-primary);font-size:12px;margin-bottom:8px;overflow-wrap:anywhere}
      .lm-hint{font-size:12px;color:var(--dsw-alias-label-secondary);margin:6px 0 4px}
      .lm-empty{font-size:12px;color:var(--dsw-alias-label-secondary);padding:4px 0}.lm-input{flex:1;min-width:0;height:28px;padding:0 8px;border:1px solid var(--dsw-alias-border-l2);border-radius:6px;background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary);font:inherit;font-size:12px;box-sizing:border-box}
      .lm-recent{font-size:11px;color:var(--dsw-alias-label-secondary);margin-top:12px;border-top:1px solid var(--dsw-alias-border-l1);padding-top:8px}
      .lm-auto{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:8px 10px;border:1px solid var(--dsw-alias-border-l1);border-radius:7px;background:var(--dsw-alias-bg-layer-1);font-size:12px;margin-bottom:8px}
      .lm-auto.on{border-color:var(--dsw-alias-state-success-primary)}
      .lm-tag{font-size:10px;padding:1px 6px;border-radius:9px;border:1px solid var(--dsw-alias-border-l2);color:var(--dsw-alias-label-secondary)}
      .lm-tag.auto{border-color:var(--dsw-alias-brand-primary);color:var(--dsw-alias-brand-primary)}
    `;
    const fmt = (s, vals) => String(s).replace(/\{(\w+)\}/g, (m, k) => vals[k] === undefined ? m : String(vals[k]));
    async function api(path, payload, method = 'GET') {
      const res = await fetch(path, { method, headers: payload ? { 'content-type': 'application/json' } : {}, body: payload ? JSON.stringify(payload) : undefined });
      let body; try { body = await res.json(); } catch {}
      if (!res.ok || body?.ok === false) { const e = new Error(body?.error?.message || ('HTTP ' + res.status)); e.code = body?.error?.code; throw e; }
      return body.value;
    }
    function createPairingButton(ctx) {
      const t = ctx.locale.bind(NS);
      return function PairingButton() {
      const [open, setOpen] = React.useState(false);
      const [state, setState] = React.useState(null);
      const [error, setError] = React.useState(null);
      const [busy, setBusy] = React.useState(null);
      const [url, setUrl] = React.useState('');
      const seenRef = React.useRef(new Set());
      const load = React.useCallback(async () => {
        try {
          const next = await api('/dsh-lan-mesh/state');
          let fresh = false;
          for (const p of next.incoming ?? []) { const k = 'i:' + p.requestId; if (!seenRef.current.has(k)) { seenRef.current.add(k); fresh = true; } }
          for (const p of next.outgoing ?? []) { const k = 'o:' + p.requestId; if (!seenRef.current.has(k)) { seenRef.current.add(k); fresh = true; } }
          setState(next); setError(null);
          if (fresh) setOpen(true);
        }
        catch (e) { setError(e.message); }
      }, []);
      React.useEffect(() => { void load(); const id = setInterval(() => { void load(); }, 1500); return () => clearInterval(id); }, [load]);
      React.useEffect(() => {
        if (!open) return undefined;
        const onKey = (ev) => { if (ev.key === 'Escape') setOpen(false); };
        document.addEventListener('keydown', onKey);
        return () => document.removeEventListener('keydown', onKey);
      }, [open]);
      const act = async (key, path, payload) => {
        if (busy) return;
        setBusy(key); setError(null);
        try { await api(path, payload, 'POST'); await load(); }
        catch (e) { setError(fmt(t('err'), { message: e.message })); }
        finally { setBusy(null); }
      };
      const inc = state?.incoming ?? []; const out = state?.outgoing ?? []; const paired = state?.paired ?? []; const nearby = state?.discovered ?? [];
      const auto = state?.autoPair ?? {}; const acct = state?.account ?? {};
      const pendingCount = inc.length + out.length;
      const section = (title, children, key) => h('div', { className: 'lm-section', key }, h('div', { className: 'lm-section-title' }, title), children);
      const card = (key, node, extra, buttons, cls) => h('div', { className: 'lm-card' + (cls ? ' ' + cls : ''), key },
        h('div', { className: 'lm-row' }, h('div', { className: 'lm-grow' }, h('div', { className: 'lm-name' }, node.name ?? node.nodeId), h('div', { className: 'lm-meta' }, [node.platform, node.arch, node.ip || node.url].filter(Boolean).join(' · '))), buttons),
        extra);
      let body;
      if (!state) body = h('div', { className: 'lm-empty' }, t('loading'));
      else {
        const blocks = [];
        if (inc.length) blocks.push(section(t('incoming'), [
          h('div', { className: 'lm-hint', key: 'ih' }, t('incomingNote')),
          ...inc.map((p) => card(p.requestId, p.from,
            h('div', { className: 'lm-row', key: 'icode' }, h('span', { className: 'lm-meta' }, t('code')), h('span', { className: 'lm-code' }, p.sasCode)),
            h(React.Fragment, null,
              h('button', { type: 'button', className: 'lm-btn allow', disabled: !!busy, onClick: () => act('a:' + p.requestId, '/dsh-lan-mesh/approve', { requestId: p.requestId }) }, busy === 'a:' + p.requestId ? t('pending') : t('allow')),
              h('button', { type: 'button', className: 'lm-btn reject', disabled: !!busy, onClick: () => act('r:' + p.requestId, '/dsh-lan-mesh/reject', { requestId: p.requestId }) }, t('reject'))), 'incoming')),
        ], 'incoming'));
        if (out.length) blocks.push(section(t('outgoing'), [
          h('div', { className: 'lm-hint', key: 'oh' }, t('pendingNote')),
          ...out.map((p) => card(p.requestId, p.target,
            h('div', { className: 'lm-row', key: 'ocode' }, h('span', { className: 'lm-meta' }, t('code')), h('span', { className: 'lm-code' }, p.sasCode)),
            null)),
        ], 'outgoing'));
        const pairedCards = paired.map((p) => {
          const stateText = h('span', { className: 'lm-meta', key: 'status' }, h('span', { className: 'lm-dot ' + (p.online ? 'on' : '') }), ' ', p.online ? t('online') : t('offline'));
          const autoTag = p.pairedBy === 'account' ? h('span', { className: 'lm-tag auto', key: 'auto' }, t('autoTag')) : null;
          const revoke = h('button', { type: 'button', key: 'revoke', className: 'lm-btn revoke', disabled: !!busy, onClick: () => { if (window.confirm(fmt(t('confirmRevoke'), { name: p.name }))) void act('v:' + p.nodeId, '/dsh-lan-mesh/revoke', { nodeId: p.nodeId }); } }, t('revoke'));
          return card(p.nodeId, p, null, h(React.Fragment, null, stateText, autoTag, revoke));
        });
        blocks.push(section(t('paired'), pairedCards.length ? pairedCards : [h('div', { className: 'lm-empty', key: 'none' }, t('none'))], 'paired'));
        blocks.push(section(t('nearby'), [
          ...(nearby.length ? nearby.map((p) => {
            const requestBtn = h('button', { type: 'button', className: 'lm-btn', disabled: !!busy, onClick: () => act('q:' + p.nodeId, '/dsh-lan-mesh/request', { node: p.nodeId }) }, busy === 'q:' + p.nodeId ? t('pending') : t('request'));
            const extra = p.sameAccount ? h('div', { className: 'lm-row', key: 'sametag' }, h('span', { className: 'lm-tag auto' }, t('sameAccountTag'))) : null;
            return card(p.nodeId, p, extra, requestBtn);
          }) : [h('div', { className: 'lm-empty', key: 'none' }, t('none'))]),
          h('div', { className: 'lm-hint', key: 'mh' }, t('manualNote')),
          h('div', { className: 'lm-row', key: 'manual' },
            h('input', { className: 'lm-input', value: url, placeholder: t('placeholder'), onChange: (ev) => setUrl(ev.target.value), 'aria-label': t('manual') }),
            h('button', { type: 'button', className: 'lm-btn', disabled: !!busy || !url.trim(), onClick: () => { void act('url', '/dsh-lan-mesh/request', { url: url.trim() }).then(() => setUrl('')); } }, t('request'))),
        ], 'nearby'));
        body = h(React.Fragment, null, blocks);
      }
      const recent = state?.recent?.slice(-2) ?? [];
      const icon = h('svg', { width: 15, height: 15, viewBox: '0 0 36 36', fill: 'none', 'aria-hidden': true },
        h('path', { d: 'M8 18h20M12 14l12 9M24 14l-12 9', stroke: 'currentColor', strokeWidth: 2.8, strokeLinecap: 'round' }),
        h('circle', { cx: 8, cy: 18, r: 4, fill: 'currentColor' }),
        h('circle', { cx: 28, cy: 18, r: 4, fill: 'currentColor' }));
      const trigger = h('button', { type: 'button', className: 'lm-trigger' + (pendingCount ? ' pending' : ''), title: t('title'), 'aria-label': t('title'), onClick: () => { setOpen(true); void load(); } },
        icon, h('span', { className: 'lm-label' }, t('trigger')), pendingCount ? h('span', { className: 'lm-badge' }, pendingCount) : null);
      const recentEl = recent.length ? h('div', { className: 'lm-recent' },
        h('div', null, t('recent')),
        recent.map((r, i) => h('div', { key: i }, r.kind === 'paired' ? fmt(t('recent.paired'), r) : fmt(t('recent.pair'), r)))) : null;
      const header = h('div', { className: 'lm-head' },
        h('div', { className: 'lm-title' }, t('title')),
        h('span', { className: 'lm-meta' }, state?.node ? `${state.node.name} · ${state.node.platform}/${state.node.arch}` : ''),
        h('button', { type: 'button', className: 'lm-link', onClick: () => void load() }, t('refresh')),
        h('button', { type: 'button', className: 'lm-link', onClick: () => setOpen(false), 'aria-label': t('close') }, '✕'));
      const alerts = [
        error ? h('div', { className: 'lm-alert', role: 'alert', key: 'error' }, error) : null,
        state?.identityReady === false ? h('div', { className: 'lm-alert', key: 'identity' }, state.identityError || 'Pairing identity unavailable') : null,
      ];
      const autoRow = state ? h('div', { className: 'lm-auto' + (auto.enabled && auto.active ? ' on' : ''), key: 'auto' },
        h('span', { className: 'lm-grow' }, auto.enabled
          ? (auto.active ? t('autoOn') : fmt(t('autoNoAnchor'), { status: acct.status || 'unknown' }))
          : t('autoOff')),
        acct.label ? h('span', { className: 'lm-tag', key: 'anchor' }, fmt(t('autoAnchor'), { label: acct.label })) : null,
        h('button', {
          type: 'button', className: 'lm-btn', disabled: !!busy, key: 'toggle',
          onClick: () => act('auto', '/dsh-lan-mesh/auto', { enabled: !auto.enabled }),
        }, auto.enabled ? t('autoPause') : t('autoResume'))) : null;
      const panel = h('div', { className: 'lm-panel', role: 'dialog', 'aria-modal': true, 'aria-label': t('title') },
        header, h('div', { className: 'lm-sub' }, t('hint')), alerts, autoRow, body, recentEl);
      const scrim = open ? h('div', { className: 'lm-scrim', onMouseDown: (ev) => { if (ev.target === ev.currentTarget) setOpen(false); } }, panel) : null;
      return h(React.Fragment, null, h('style', null, css), h('span', { className: 'lm-root' }, trigger, scrim));
      };
    }
    const inject = ['slots', 'locale'];
    function apply(ctx) {
      ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'lan-mesh: dictionaries');
      const PairingButton = createPairingButton(ctx);
      ctx.slots.inject(SLOT, () => ctx.slots.register({ name: SLOT, id: 'lan-mesh-pairing', order: 40, label: () => ctx.locale.bind(NS)('trigger'), locale: NS }, PairingButton));
    }
    return { inject, apply };
  },
});
