// SPDX-License-Identifier: AGPL-3.0-or-later
/* kassette — écrans propres à kassette : tableau de bord, bibliothèques, journal, export iSCSI, système,
   configuration, sauvegarde. Barre, menus, connexion, premier démarrage, comptes et accès, jetons, Sécurité, Setup,
   alertes, journaux, audit, compte, langue et thème : ksocle (/static/socle/), jamais recopiés ici ; page Système immuable : ksocle.appliance
   (/ksocle/appliance/immuable.js). */
/* global $, esc, toast, aLeRole, LOCALE, actionConfirmee, ICA, SOCLE_ECRANS, avecReauth, dialogue, estAnnulation, textes, coquille,
   ecranPortsSocle, ouvrirAPropos, ouvrirMonCompte */
(function () {
  'use strict';
  const K = window.K;
  const t = K.t;
  let main = null, vue = null, timer = null, robotPrev = {}, hote = '';

  function h(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else if (k === 'text') e.textContent = v;
      else e.setAttribute(k, v === true ? '' : v);
    });
    kids.flat().forEach(k => { if (k !== null && k !== undefined && k !== false) e.append(k.nodeType ? k : String(k)); });
    return e;
  }

  // ------------------------------------------------------------------ appels, confirmations (noyau de ksocle)
  // une lecture est abandonnée quand on quitte l'écran : sa réponse n'écrit jamais dans l'écran suivant
  const api = (method, url, body, opts) => window.api(url, Object.assign({method, body, signal: method === 'GET' && vue ? vue.ctx.signal : undefined}, opts));
  // geste sensible : le serveur redemande mot de passe, code TOTP ou connexion OIDC (dialogue commun), puis le geste est rejoué
  const preuve = (method, url, body) => avecReauth(x => api(method, url, Object.assign({}, body, x.confirmation ? {reauth_password: x.confirmation} : {})));
  const echec = x => { if (!estAnnulation(x)) toast(x.message, true); };
  // dialogue commun ; le titre est le premier <h2> du contenu ; verrou : fermé seulement par le bouton du contenu
  function modal(content, verrou) {
    const titre = content.querySelector('h2');
    const garder = e => { if (e.type === 'click' ? e.target.closest('.voile-dlg') : e.key === 'Escape') e.stopPropagation(); };
    const ecouter = f => ['click', 'keydown'].forEach(n => window[f](n, garder, true));
    const d = dialogue({titre: titre ? titre.textContent : 'kassette', large: true, surFermer: () => ecouter('removeEventListener')});
    if (verrou) { ecouter('addEventListener'); d.el.parentElement.querySelector('.btn-fermer').remove(); }
    if (titre) titre.remove();
    d.el.append(h('div', {class: 'ka'}, content));
    const premier = content.querySelector('input:not([type=checkbox]), select, textarea');
    if (premier) premier.focus();
    return d.fermer;
  }
  function demander(title, extra, cb, danger) {
    const f = h('form', {}, h('h2', {text: title}), extra || '',
      h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', type: 'button', onclick: () => close()}, t('cancel')),
        h('button', {class: danger ? 'btn btn-danger' : 'btn btn-primary', type: 'submit'}, t('confirm'))));
    const close = modal(f);
    f.onsubmit = async e => {
      e.preventDefault();
      const b = f.querySelector('button[type=submit]');
      b.disabled = true;
      try { await cb(form(f)); close(); } catch (x) { b.disabled = false; echec(x); }
    };
  }

  // ------------------------------------------------------------------ écran affiché : rafraîchissement, navigation
  // relu(true) : même écran remis à jour en place ; jamais pendant qu'un dialogue est ouvert
  function relire(ms) {
    clearTimeout(timer);
    timer = setTimeout(() => (document.hidden || $('.dlg') ? relire(ms) : route(true)), ms);
  }
  async function route(soft) {
    const v = vue;
    if (!v || !v.ctx.actif()) return;
    clearTimeout(timer);
    try { await v.fn(soft); } catch (x) {
      echec(x);
      if (soft && v.ctx.actif() && x.status !== 401) relire(5000);
    }
  }
  function aller(hash) { if (location.hash === hash) route(); else location.hash = hash; }
  // écran de kassette dans la page de la coquille (ou dans l'assistant Setup)
  const ecran = (fn, titre, role, nav) => ({titre, role: role || 'reader', nav, fn: async (page, ctx) => {
    main = h('div', {class: 'ka'});
    page.replaceChildren(main);
    vue = {ctx, fn: soft => fn(soft, (ctx.segments || [])[0])};
    ctx.surNettoyage(() => clearTimeout(timer));
    await vue.fn(false);
  }});

  function field(label, input) { return h('div', {}, h('label', {text: label}), input); }
  function inp(name, value, attrs) { return h('input', Object.assign({name, value: value === undefined ? '' : value}, attrs || {})); }
  function sel(name, options, value) {
    const s = h('select', {name});
    options.forEach(o => { const [v, l] = Array.isArray(o) ? o : [o, o]; s.append(h('option', {value: v, selected: String(v) === String(value)}, l)); });
    return s;
  }
  function form(el) {
    const d = {};
    el.querySelectorAll('[name]').forEach(i => {
      if (i.type === 'checkbox') d[i.name] = i.checked;
      else if (i.type === 'number') d[i.name] = i.value === '' ? null : Number(i.value);
      else d[i.name] = i.value;
    });
    return d;
  }
  function bytes(n) {
    if (n === null || n === undefined) return '—';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return n.toLocaleString(LOCALE, {maximumFractionDigits: 1}) + ' ' + u[i];
  }
  function when(ts) { return new Date(ts * 1000).toLocaleString(LOCALE); }

  const SVGNS = 'http://www.w3.org/2000/svg';
  function icon(name, cls) {
    const s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
    s.setAttribute('aria-hidden', 'true');
    const u = document.createElementNS(SVGNS, 'use');
    u.setAttribute('href', '/static/icons.svg#i-' + name);
    s.append(u);
    return s;
  }
  const can = aLeRole;

  // ------------------------------------------------------------------ tableau de bord
  async function dashboard() {
    const st = await api('GET', '/api/v1/status');
    main.innerHTML = '';
    main.append(h('h1', {text: t('dashboard')}));
    const sys = st.system;
    const ip0 = (sys.addresses[0] || {}).address || '';
    const libs = st.libraries;
    const sessions = libs.reduce((n, l) => n + l.sessions.length, 0);
    const inis = libs.reduce((n, l) => n + l.library.initiators.length, 0);
    const drives = libs.reduce((n, l) => n + l.library.drives, 0);
    const running = Object.entries(st.units).filter(([u, s]) => /^vtl/.test(u) && s === 'running').length;
    const expected = libs.reduce((n, l) => n + 1 + l.library.drives, 0);
    const cards = h('div', {class: 'cards'});
    cards.append(h('div', {class: 'card'}, h('h2', {text: t('appliance')}), h('dl', {class: 'kv'},
      h('dt', {text: t('hostname')}), h('dd', {text: sys.hostname}),
      h('dt', {text: t('addresses')}), h('dd', {class: 'mono', text: sys.addresses.map(a => a.address).join(', ') || '—'}),
      h('dt', {text: t('version')}), h('dd', {text: 'kassette ' + st.version + ' · mhVTL ' + (st.mhvtl_version || '—')}),
      h('dt', {text: t('uptime')}), h('dd', {text: Math.floor(sys.uptime / 3600) + ' h ' + Math.floor(sys.uptime % 3600 / 60) + ' min'}),
      h('dt', {text: t('engine')}), h('dd', {class: running === expected ? 'ok' : 'warn', text: running + ' / ' + expected + ' ' + t('daemons_running')}))));
    const d = st.disk;
    cards.append(h('div', {class: 'card'}, h('h2', {text: t('cartridge_storage')}), h('dl', {class: 'kv'},
      h('dt', {text: t('path')}), h('dd', {class: 'mono', text: d.path}),
      h('dt', {text: t('used')}), h('dd', {text: bytes(d.used) + ' / ' + bytes(d.total)}),
      h('dt', {text: t('free')}), h('dd', {class: d.free / d.total < 0.1 ? 'danger' : '', text: bytes(d.free)}))));
    cards.append(h('div', {class: 'card'}, h('h2', {text: t('iscsi')}), h('dl', {class: 'kv'},
      h('dt', {text: t('portals')}), h('dd', {class: 'mono', text: st.portal.join(', ')}),
      h('dt', {text: t('base_name')}), h('dd', {class: 'mono', text: st.base_name}),
      h('dt', {text: t('sessions')}), h('dd', {class: sessions ? 'ok' : 'muted', text: String(sessions)}),
      st.fabrics_error ? h('dt', {text: t('error')}) : '', st.fabrics_error ? h('dd', {class: 'danger', text: st.fabrics_error}) : '')));
    if (st.appbackup && can('admin')) cards.append(h('div', {class: 'card'}, h('h2', {}, h('a', {href: '#/appbackup', text: t('nav_appbackup')})), abState(st.appbackup)));
    // schéma vivant
    const sc = h('div', {class: 'schema'});
    cards.append(h('div', {class: 'card wide'}, h('h2', {text: t('live_schema')}), sc));
    const lt = h('table', {}, h('tr', {}, ...['library', 'profile', 'generation', 'drives', 'slots', 'cartridges', 'sessions'].map(k => h('th', {text: t(k)}))));
    libs.forEach(l => {
      const L = l.library;
      lt.append(h('tr', {}, h('td', {}, h('a', {href: '#/library/' + L.id, text: L.name})), h('td', {text: L.profile.toUpperCase()}),
        h('td', {text: L.generation}), h('td', {text: L.drives}), h('td', {text: L.slots + ' + ' + L.map_slots + ' I/E'}),
        h('td', {text: L.cartridges.length}), h('td', {class: l.sessions.length ? 'ok' : 'muted', text: l.sessions.length ? l.sessions.join(', ') : '0'})));
    });
    cards.append(h('div', {class: 'card wide'}, h('div', {class: 'bar'}, h('h2', {text: t('libraries')}), h('span', {class: 'spacer'}),
      (can('operator') ? h('button', {class: 'btn btn-primary', onclick: () => newLibrary()}, t('new_library')) : '')), libs.length ? lt : h('p', {class: 'muted', text: t('no_library')})));
    main.append(cards);
    const inis_all = libs.flatMap(l => l.library.initiators.map(i => i.iqn));
    const v = {
      url: 'https://' + (ip0.split('/')[0] || location.host) + '/',
      ini: t('sc_allowed_ini', {n: inis}),
      sess: [t('sc_open_sessions', {n: sessions}), sessions ? 'ks-ok' : 'ks-warn'],
      portal: st.portal.join(', '),
      app: sys.hostname + ' · ' + (ip0.split('/')[0] || '') + ' · version ' + st.version,
      tgt: t('sc_targets', {t: libs.length, l: libs.length + drives}),
      daemons: [t('sc_daemons', {l: libs.length, d: drives, r: running, e: expected}), running === expected ? 'ks-ok' : 'ks-warn'],
      disk: t('sc_disk', {u: bytes(d.used), t: bytes(d.total)}),
    };
    for (let i = 0; i < 4; i++) v['iqn' + i] = inis_all[i] || '';
    K.schemaArchitecture(sc, v);
    relire(10000);
  }

  // ------------------------------------------------------------------ bibliothèques
  async function libraries() {
    const st = await api('GET', '/api/v1/status');
    main.innerHTML = '';
    main.append(h('div', {class: 'bar'}, h('h1', {text: t('libraries')}), h('span', {class: 'spacer'}),
      (can('operator') ? h('button', {class: 'btn btn-primary', onclick: () => newLibrary()}, t('new_library')) : '')));
    if (!st.libraries.length) { main.append(h('p', {class: 'muted', text: t('no_library')})); return; }
    const c = h('div', {class: 'cards libs-list'});
    st.libraries.forEach(l => {
      const L = l.library, inv = l.live.inventory;
      const full = inv ? inv.slots.filter(s => s.full).length : '—';
      c.append(h('div', {class: 'card'}, h('h2', {}, h('a', {href: '#/library/' + L.id, text: L.name})), h('dl', {class: 'kv'},
        h('dt', {text: t('model')}), h('dd', {text: (L.profile === 'ibm' ? 'IBM 03584L32 (TS3500)' : t('generic_changer')) + ' · ' + L.generation}),
        h('dt', {text: t('drives')}), h('dd', {text: L.drives + ' × IBM ULT3580'}),
        h('dt', {text: t('slots')}), h('dd', {text: full + ' / ' + L.slots + ' · I/E ' + L.map_slots}),
        h('dt', {text: t('target')}), h('dd', {class: 'mono', text: l.target}),
        h('dt', {text: t('sessions')}), h('dd', {class: l.sessions.length ? 'ok' : 'muted', text: l.sessions.join(', ') || '0'}))));
    });
    main.append(c);
  }

  function initiatorRows(list) {
    const box = h('div', {});
    const add = (i) => {
      const row = h('div', {class: 'grid3 ini'},
        field(t('initiator_iqn'), inp('iqn', i ? i.iqn : '', {placeholder: 'iqn.1991-05.com.microsoft:veeam01'})),
        field(t('chap_user'), inp('chap_user', i && i.chap_user ? i.chap_user : '', {placeholder: t('automatic')})),
        h('div', {}, h('label', {text: ' '}), h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'chap', checked: !i || !!i.chap_user}), t('chap_required')),
          h('button', {class: 'link', type: 'button', style: null, onclick: () => row.remove()}, t('remove'))));
      box.append(row);
    };
    (list || []).forEach(add);
    const btn = h('button', {class: 'btn', type: 'button', onclick: () => add(null)}, t('add_initiator'));
    return [box, btn, () => Array.from(box.querySelectorAll('.ini')).map(r => {
      const d = form(r);
      return {iqn: d.iqn.trim(), chap: d.chap, chap_user: d.chap_user.trim() || null};
    }).filter(x => x.iqn)];
  }

  function newLibrary() {
    const [rows, addBtn, getInis] = initiatorRows([]);
    const f = h('form', {},
      h('h2', {text: t('new_library')}),
      h('div', {class: 'grid2'},
        field(t('name'), inp('name', 'lib' + Math.floor(Math.random() * 90 + 10), {pattern: '[a-z][a-z0-9-]{0,30}', required: true})),
        field(t('profile'), sel('profile', [['ibm', t('profile_ibm')], ['generic', t('profile_generic')]], 'ibm')),
        field(t('generation'), sel('generation', ['LTO5', 'LTO6', 'LTO7', 'LTO8', 'LTO9', 'LTO10'], 'LTO9')),
        field(t('drives'), inp('drives', 2, {type: 'number', min: 1, max: 8})),
        field(t('slots'), inp('slots', 24, {type: 'number', min: 4, max: 500})),
        field(t('map_slots'), inp('map_slots', 4, {type: 'number', min: 1, max: 16})),
        field(t('capacity_mb'), inp('capacity_mb', 51200, {type: 'number', min: 100})),
        field(t('compression'), sel('compression', ['zstd', 'lz4', 'lzo', 'zlib', ['off', t('off')]], 'zstd')),
        field(t('barcode_prefix'), inp('barcode_prefix', 'KAS', {pattern: '[A-Z]{1,5}'})),
        field(t('barcode_start'), inp('barcode_start', 1, {type: 'number', min: 0})),
        field(t('cartridges'), inp('cartridges', 10, {type: 'number', min: 0, max: 500})),
        field(t('cleaning'), inp('cleaning', 1, {type: 'number', min: 0, max: 10}))),
      h('h3', {text: t('initiators')}), h('p', {class: 'muted', text: t('initiators_help')}), rows, addBtn,
      h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: () => close()}, t('cancel')),
        h('button', {class: 'btn btn-primary', type: 'submit'}, t('create'))));
    const close = modal(f);
    f.onsubmit = async e => {
      e.preventDefault();
      const d = form(f);
      ['iqn', 'chap', 'chap_user'].forEach(k => delete d[k]);
      d.initiators = getInis();
      const b = f.querySelector('button[type=submit]');
      b.disabled = true;
      b.textContent = t('working');
      try {
        const r = await api('POST', '/api/v1/libraries', d);
        close();
        showChap(r.chap_created);
        aller('#/libraries');
        toast(t('library_created'));
      } catch (x) { b.disabled = false; b.textContent = t('create'); echec(x); }
    };
  }

  function showChap(list) {
    if (!list || !list.length) return;
    const tb = h('table', {}, h('tr', {}, h('th', {text: t('initiator_iqn')}), h('th', {text: t('chap_user')}), h('th', {text: t('chap_secret')})));
    list.forEach(c => tb.append(h('tr', {}, h('td', {class: 'mono', text: c.iqn}), h('td', {class: 'mono', text: c.chap_user}), h('td', {}, h('span', {class: 'secret', text: c.secret})))));
    const close = modal(h('div', {}, h('h2', {text: t('chap_created')}), h('p', {class: 'muted', text: t('chap_created_help')}), tb,
      h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', onclick: () => close()}, t('close')))));
  }

  async function library(id, soft) {
    const d = await api('GET', '/api/v1/libraries/' + id + '/live');
    const L = d.library;
    if (!soft || !$('#robot')) {
      main.innerHTML = '';
      robotPrev[id] = null;
      main.append(h('div', {class: 'bar'}, h('h1', {text: t('library') + ' ' + L.name}), h('span', {class: 'spacer'}),
        (can('operator') ? h('button', {class: 'btn', onclick: () => mapDialog(L, 'insert')}, t('map_insert')) : ''),
        (can('operator') ? h('button', {class: 'btn', onclick: () => mapDialog(L, 'remove')}, t('map_remove')) : ''),
        (can('operator') ? h('button', {class: 'btn', onclick: () => addCartridges(L)}, t('add_cartridges')) : ''),
        (can('operator') ? h('button', {class: 'btn', onclick: () => editLibrary(L)}, t('modify')) : ''),
        (can('operator') ? h('button', {class: 'btn btn-danger', onclick: () => deleteLibrary(L)}, t('delete')) : '')));
      const cards = h('div', {class: 'cards'});
      cards.append(h('div', {class: 'card wide'}, h('h2', {text: t('robot_view')}), h('div', {id: 'robot'})));
      cards.append(h('div', {class: 'card'}, h('h2', {text: t('identity')}), h('dl', {class: 'kv', id: 'lib-id'})));
      cards.append(h('div', {class: 'card'}, h('h2', {text: t('iscsi_export')}), h('div', {id: 'lib-iscsi'})));
      cards.append(h('div', {class: 'card wide'}, h('h2', {text: t('schema_library')}), h('div', {class: 'schema', id: 'lib-schema'})));
      cards.append(h('div', {class: 'card wide'}, h('h2', {text: t('cartridges')}), h('div', {id: 'lib-carts'})));
      main.append(cards);
    }
    robotPrev[id] = K.robot($('#robot'), d, robotPrev[id]);
    const inv = d.live.inventory;
    const idl = $('#lib-id');
    idl.innerHTML = '';
    [[t('changer'), (L.profile === 'ibm' ? 'IBM 03584L32' : 'KASSETTE VTL') + ' · ' + t('serial') + ' ' + L.serial + 'L0'],
     [t('drives'), L.drives + ' × IBM ' + ({LTO5: 'ULT3580-TD5', LTO6: 'ULT3580-TD6', LTO7: 'ULT3580-TD7', LTO8: 'ULT3580-TD8', LTO9: 'ULT3580-TD9', LTO10: 'ULT3580-TDA'})[L.generation]],
     [t('generation'), L.generation], [t('capacity_mb'), L.capacity_mb.toLocaleString(LOCALE) + ' MB'],
     [t('compression'), L.compression], [t('mhvtl_id'), String(L.id)]].forEach(([k, v]) => idl.append(h('dt', {text: k}), h('dd', {text: v})));
    const isc = $('#lib-iscsi');
    isc.innerHTML = '';
    const ex = d.export || {};
    isc.append(h('dl', {class: 'kv'}, h('dt', {text: t('target')}), h('dd', {class: 'mono', text: ex.wwn || '—'}),
      h('dt', {text: t('state')}), h('dd', {class: ex.enabled ? 'ok' : 'warn', text: ex.enabled ? t('exported') : t('not_exported')}),
      h('dt', {text: 'LUN'}), h('dd', {text: (ex.luns || []).map(l => l.lun + ' → ' + l.backstore).join(', ') || '—'})));
    const it = h('table', {}, h('tr', {}, h('th', {text: t('initiator_iqn')}), h('th', {text: 'CHAP'}), h('th', {text: t('session')})));
    L.initiators.forEach(i => {
      const e = (ex.initiators || []).find(x => x.name === i.iqn) || {};
      it.append(h('tr', {}, h('td', {class: 'mono', text: i.iqn}), h('td', {class: 'mono', text: i.chap_user || t('none')}),
        h('td', {class: e.logged_in ? 'ok' : 'muted', text: e.logged_in ? t('connected') : t('disconnected')})));
    });
    isc.append(it, !can('admin') ? '' : h('p', {}, h('button', {class: 'btn', onclick: () => demander(t('reveal_chap'), null, async () => {
      const r = await preuve('POST', '/api/v1/libraries/' + L.id + '/chap');
      showChap(r.initiators.filter(x => x.secret));
    })}, t('reveal_chap'))));
    const drivesFull = inv ? inv.drives.filter(x => x.full) : [];
    const vals = {
      sees1: t('sc_sees_changer'),
      sees2: t('sc_sees_drives', {n: L.drives}),
      target: ex.wwn ? '…:' + ex.wwn.split(':').pop() : '—', luns: t('sc_luns', {n: L.drives}),
      acl: t('sc_acl', {n: L.initiators.length}) + (L.initiators.some(i => i.chap_user) ? ', CHAP' : ''),
      sess: [t('sc_sessions', {n: d.sessions.length}), d.sessions.length ? 'ks-ok' : 'ks-warn'],
      libname: t('sc_libname', {n: L.name, m: L.profile === 'ibm' ? 'IBM 03584L32' : 'KASSETTE VTL'}),
      libshape: t('sc_libshape', {g: L.generation, s: L.slots, m: L.map_slots}),
      slots: inv ? t('sc_slots', {f: inv.slots.filter(s => s.full).length, s: inv.slots.length}) : '—',
      bcs: t('sc_barcodes', {b: L.cartridges.slice(0, 3).map(c => c.barcode).join(', ') + (L.cartridges.length > 3 ? ' …' : '')}),
    };
    for (let i = 0; i < 4; i++) {
      const dr = inv && inv.drives[i];
      vals['drive' + i] = i < L.drives ? true : null;
      vals['led' + i] = [true, dr && dr.full ? 'ks-led' : 'ks-off'];
      vals['dbc' + i] = dr && dr.full ? (dr.barcode || '') : '';
    }
    K.schemaLibrary($('#lib-schema'), vals);
    const ct = h('table', {}, h('tr', {}, ...['barcode', 'type', 'location', 'disk_used', ''].map(k => h('th', {text: k ? t(k) : ''}))));
    const loc = {};
    if (inv) {
      inv.slots.forEach(s => { if (s.barcode) loc[s.barcode] = t('slot') + ' ' + s.element; });
      inv.drives.forEach(x => { if (x.barcode) loc[x.barcode] = t('drive') + ' ' + (x.index + 1); });
      inv.map.forEach(m => { if (m.barcode) loc[m.barcode] = t('map') + ' ' + m.element; });
    }
    L.cartridges.slice().sort((a, b) => a.barcode.localeCompare(b.barcode)).forEach(c => {
      ct.append(h('tr', {}, h('td', {class: 'mono', text: c.barcode}), h('td', {text: t('type_' + c.type)}),
        h('td', {text: loc[c.barcode] || t('outside')}), h('td', {text: bytes(d.media[c.barcode])}),
        h('td', {}, can('operator') ? h('button', {class: 'link', onclick: () => deleteCartridge(L, c.barcode)}, t('delete')) : '')));
    });
    const cc = $('#lib-carts');
    cc.innerHTML = '';
    cc.append(ct);
    relire(3000);
  }

  function mapDialog(L, mode) {
    const f = h('form', {}, h('h2', {text: mode === 'insert' ? t('map_insert') : t('map_remove')}),
      h('p', {class: 'muted', text: mode === 'insert' ? t('map_insert_help') : t('map_remove_help')}),
      mode === 'insert' ? h('div', {class: 'grid2'}, field(t('barcode'), inp('barcode', '', {pattern: '[A-Z0-9]{1,12}', placeholder: 'KAS050' + ({LTO5: 'L5', LTO6: 'L6', LTO7: 'L7', LTO8: 'L8', LTO9: 'L9', LTO10: 'LA'})[L.generation], required: true})),
        field(t('type'), sel('kind', [['data', t('type_data')], ['worm', t('type_worm')], ['clean', t('type_clean')]], 'data'))) :
        field(t('barcode_optional'), inp('barcode', '', {pattern: '[A-Z0-9]{0,12}'})),
      h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: () => close()}, t('cancel')), h('button', {class: 'btn btn-primary', type: 'submit'}, t('confirm'))));
    const close = modal(f);
    f.onsubmit = async e => {
      e.preventDefault();
      const v = form(f);
      const url = '/api/v1/libraries/' + L.id + '/map';
      try {
        await api('POST', url, {action: 'open'});
        if (mode === 'insert') await api('POST', url, {action: 'load', barcode: v.barcode.trim(), kind: v.kind});
        else await api('POST', url, {action: 'empty', barcode: v.barcode.trim() || null});
        await api('POST', url, {action: 'close'});
        close();
        toast(mode === 'insert' ? t('map_inserted') : t('map_removed'));
        route(true);
      } catch (x) {
        try { await api('POST', url, {action: 'close'}); } catch (y) { /* porte déjà fermée */ }
        echec(x);
      }
    };
  }

  function addCartridges(L) {
    const f = h('form', {}, h('h2', {text: t('add_cartridges')}), h('p', {class: 'muted', text: t('add_cartridges_help')}),
      h('div', {class: 'grid2'}, field(t('barcode_prefix'), inp('prefix', 'KAS', {pattern: '[A-Z]{1,5}'})),
        field(t('barcode_start'), inp('start', 100, {type: 'number', min: 0})), field(t('count'), inp('count', 5, {type: 'number', min: 1, max: 500})),
        field(t('type'), sel('kind', [['data', t('type_data')], ['worm', t('type_worm')], ['clean', t('type_clean')]], 'data'))),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'force'}), t('force_restart')),
      h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: () => close()}, t('cancel')), h('button', {class: 'btn btn-primary', type: 'submit'}, t('create'))));
    const close = modal(f);
    f.onsubmit = async e => {
      e.preventDefault();
      try { await api('POST', '/api/v1/libraries/' + L.id + '/cartridges', form(f)); close(); toast(t('cartridges_created')); route(); } catch (x) { echec(x); }
    };
  }

  function editLibrary(L) {
    const [rows, addBtn, getInis] = initiatorRows(L.initiators);
    const f = h('form', {}, h('h2', {text: t('modify') + ' ' + L.name}),
      h('div', {class: 'grid2'}, field(t('drives'), inp('drives', L.drives, {type: 'number', min: 1, max: 8})),
        field(t('slots'), inp('slots', L.slots, {type: 'number', min: 4, max: 500})),
        field(t('map_slots'), inp('map_slots', L.map_slots, {type: 'number', min: 1, max: 16})),
        field(t('compression'), sel('compression', ['zstd', 'lz4', 'lzo', 'zlib', ['off', t('off')]], L.compression))),
      h('h3', {text: t('initiators')}), rows, addBtn,
      h('div', {class: 'warnbox', text: t('restart_warning')}),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'force'}), t('force_restart')),
      h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: () => close()}, t('cancel')), h('button', {class: 'btn btn-primary', type: 'submit'}, t('apply'))));
    const close = modal(f);
    f.onsubmit = async e => {
      e.preventDefault();
      const v = form(f);
      const body = {drives: v.drives, slots: v.slots, map_slots: v.map_slots, compression: v.compression, force: v.force, initiators: getInis()};
      try { const r = await preuve('PATCH', '/api/v1/libraries/' + L.id, body); close(); showChap(r.chap_created); toast(t('applied')); route(); } catch (x) { echec(x); }
    };
  }

  function deleteLibrary(L) {
    const extra = h('div', {}, h('p', {class: 'warnbox', text: t('delete_library_warning')}), field(t('type_name_confirm'), inp('name', '', {required: true})),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'force'}), t('force_restart')));
    demander(t('delete') + ' ' + L.name, extra, async v => {
      await preuve('DELETE', '/api/v1/libraries/' + L.id, {name: v.name, force: v.force, purge: true});
      toast(t('library_deleted'));
      aller('#/libraries');
    }, true);
  }

  function deleteCartridge(L, bc) {
    const extra = h('div', {}, h('p', {class: 'warnbox', text: t('delete_cartridge_warning')}), field(t('type_barcode_confirm') + ' ' + bc, inp('name', '', {required: true})),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'force'}), t('force_restart')));
    demander(t('delete') + ' ' + bc, extra, async v => {
      await preuve('DELETE', '/api/v1/libraries/' + L.id + '/cartridges/' + encodeURIComponent(bc), {name: v.name, force: v.force});
      toast(t('cartridge_deleted'));
      route();
    }, true);
  }

  // ------------------------------------------------------------------ journal
  let jfilter = '', jscsi = true, jself = true;
  async function journal(soft) {
    const rows = await api('GET', '/api/v1/journal?lines=600&hide_self=' + jself);
    if (!soft || !$('#jlog')) {
      main.innerHTML = '';
      const q = inp('q', jfilter, {placeholder: t('filter')});
      q.oninput = () => { jfilter = q.value; render(); };
      const cb = h('input', {type: 'checkbox', checked: jscsi});
      cb.onchange = () => { jscsi = cb.checked; render(); };
      const cs = h('input', {type: 'checkbox', checked: jself});
      cs.onchange = () => { jself = cs.checked; route(true); };
      main.append(h('h1', {text: t('journal')}), h('p', {class: 'muted', text: t('journal_help')}),
        h('div', {class: 'bar'}, h('div', {style: null}, q), h('label', {class: 'check'}, cb, t('scsi_only')), h('label', {class: 'check'}, cs, t('hide_self'))), h('pre', {class: 'log', id: 'jlog'}));
    }
    K._jrows = rows;
    render();
    relire(4000);
    function render() {
      const pre = $('#jlog');
      if (!pre) return;
      const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30;
      pre.innerHTML = '';
      const f = jfilter.toLowerCase();
      (K._jrows || []).filter(r => (!jscsi || /CDB|\(\):|MOVE|move_|load|Loaded|unload/.test(r.msg)) && (!f || (r.unit + ' ' + r.msg).toLowerCase().includes(f)))
        .forEach(r => {
          const d = new Date(r.ts / 1000);
          pre.append(h('span', {class: 'p' + r.prio}, d.toLocaleTimeString(LOCALE) + '.' + String(d.getMilliseconds()).padStart(3, '0') + '  ' +
            (r.unit || r.ident).replace('.service', '').padEnd(18) + ' ' + r.msg + '\n'));
        });
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
  }

  // ------------------------------------------------------------------ fichier de configuration
  async function configPage() {
    main.innerHTML = '';
    main.append(h('h1', {text: t('configuration')}), h('p', {class: 'muted', text: t('config_help')}));
    const ex = h('form', {class: 'card'}, h('h2', {text: t('export')}),
      field(t('passphrase_optional'), inp('passphrase', '', {type: 'password', minlength: 12, autocomplete: 'new-password'})),
      field(t('format'), sel('format', ['yaml', 'json'], 'yaml')), field(t('comment'), inp('comment', '')),
      h('div', {class: 'actions'}, h('a', {class: 'btn', href: '/api/v1/config/schema', download: 'kassette-config.schema.json'}, t('schema')), h('button', {class: 'btn btn-primary', type: 'submit'}, t('export'))));
    ex.onsubmit = async e => {
      e.preventDefault();
      const v = form(ex);
      if (!v.passphrase) delete v.passphrase;
      try {
        const txt = await (v.passphrase ? preuve : api)('POST', '/api/v1/config/file/export', v);
        const a = h('a', {href: URL.createObjectURL(new Blob([txt], {type: 'text/plain'})), download: (hote || 'kassette') + '-config.' + v.format});
        document.body.append(a); a.click(); a.remove();
        toast(t('exported_file'));
      } catch (x) { echec(x); }
    };
    const file = h('input', {type: 'file', accept: '.yaml,.yml,.json'});
    const ta = h('textarea', {name: 'content', placeholder: 'format: kassette-config\nversion: 1\n…'});
    file.onchange = async () => { if (file.files[0]) ta.value = await file.files[0].text(); };
    const res = h('div', {});
    const im = h('form', {class: 'card'}, h('h2', {text: t('import')}), file, ta,
      field(t('passphrase_if_secrets'), inp('passphrase', '', {type: 'password', autocomplete: 'off'})),
      h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', type: 'submit'}, t('preview'))), res);
    im.onsubmit = async e => {
      e.preventDefault();
      const v = {content: ta.value, passphrase: im.querySelector('[name=passphrase]').value || null};
      try {
        const p = await api('POST', '/api/v1/config/file/preview', v);
        res.innerHTML = '';
        const box = h('div', {});
        ['iscsi', 'libraries'].forEach(s => {
          const dd = p.diff[s];
          box.append(h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'sec_' + s, checked: dd.changed}),
            t('section_' + s) + ' — ' + (dd.changed ? t('changed') : t('unchanged'))));
        });
        const det = p.diff.libraries_detail.map(l => l.name + K.colon() + t('change_' + l.change) +
          (l.shape && l.shape.length ? ' (' + l.shape.join(', ') + ')' : '') +
          (l.cartridges_added && l.cartridges_added.length ? ' +' + l.cartridges_added.length + ' ' + t('cartridges') : '') +
          (l.cartridges_removed && l.cartridges_removed.length ? ' −' + l.cartridges_removed.length + ' ' + t('cartridges') : '')).join('\n');
        const ap = h('form', {}, h('h3', {text: t('differences')}), box, h('div', {class: 'diff', text: det || t('no_library_change')}),
          h('div', {class: 'warnbox', text: t('apply_file_warning')}),
          h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'force'}), t('force_restart')),
          h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', type: 'submit'}, t('apply'))));
        ap.onsubmit = async ev => {
          ev.preventDefault();
          const w = form(ap);
          const sections = Object.keys(w).filter(k => k.startsWith('sec_') && w[k]).map(k => k.slice(4));
          try {
            const r = await preuve('POST', '/api/v1/config/file/apply', Object.assign({}, v, {sections, force: w.force}));
            showChap(r.chap_created);
            toast(t('applied'));
            res.innerHTML = '';
          } catch (x) { echec(x); }
        };
        res.append(ap);
      } catch (x) { echec(x); }
    };
    main.append(h('div', {class: 'cards'}, ex, im));
  }

  // ------------------------------------------------------------------ Sauvegarde de l'application (.kbak)
  // (norme commune des applis : fichier de sauvegarde ≠ fichier de configuration ; destinations SMB, NFS, SFTP)
  const WEEKDAYS = ['day_0', 'day_1', 'day_2', 'day_3', 'day_4', 'day_5', 'day_6'];
  const upload = (url, f) => window.api(url, {method: 'POST', corpsBrut: f});
  // champs d'une destination : type, hôte, partage (SMB) / export (NFS) / port (SFTP), dossier, compte, mot de passe
  function destFields(d, passwordSet) {
    d = d || {};
    const typ = sel('type', [['smb', 'SMB 2/3'], ['nfs', 'NFS v3'], ['sftp', 'SFTP']], d.type || 'smb');
    const fs = {
      share: field(t('ab_share'), inp('partage', d.partage || '', {placeholder: 'backups'})),
      export: field(t('ab_export'), inp('export', d.export || '', {placeholder: '/srv/backups', class: 'mono'})),
      port: field(t('ab_port'), inp('port', d.port || 22, {type: 'number', min: 1, max: 65535})),
      user: field(t('username'), inp('utilisateur', d.utilisateur || '', {autocomplete: 'off'})),
      domain: field(t('ab_domain'), inp('domaine', d.domaine || '', {autocomplete: 'off'})),
      pw: field(t('password'), inp('dest_password', '', {type: 'password', autocomplete: 'new-password', placeholder: passwordSet ? t('ab_unchanged') : ''})),
    };
    const box = h('div', {class: 'dest'},
      h('div', {class: 'grid3'}, field(t('ab_dest_type'), typ), field(t('ab_host'), inp('hote', d.hote || '', {placeholder: 'nas.example.com', class: 'mono'})),
        field(t('ab_folder'), inp('chemin', d.chemin || '', {placeholder: 'kassette', class: 'mono'}))),
      h('div', {class: 'grid3'}, fs.share, fs.export, fs.port, fs.user, fs.domain, fs.pw),
      passwordSet ? h('p', {class: 'muted small', text: t('secret_set')}) : '');
    const sync = () => {
      const v = typ.value;
      fs.share.hidden = v !== 'smb'; fs.domain.hidden = v !== 'smb'; fs.export.hidden = v !== 'nfs'; fs.port.hidden = v !== 'sftp';
      fs.user.hidden = v === 'nfs'; fs.pw.hidden = v === 'nfs';
    };
    typ.onchange = sync;
    sync();
    box.value = () => {
      const v = form(box);
      return {destination: {type: v.type, hote: v.hote.trim(), partage: v.partage, export: v.export, chemin: v.chemin, port: v.port || 22,
        utilisateur: v.utilisateur, domaine: v.domaine}, password: v.dest_password};
    };
    return box;
  }
  function abState(s) {
    const dl = h('dl', {class: 'kv'});
    const add = (k, v, cls) => dl.append(h('dt', {text: t(k)}), h('dd', {class: cls || '', text: v}));
    add('ab_schedule', s.enabled ? t('ab_enabled') : t('ab_disabled'), s.enabled ? 'ok' : 'muted');
    if (s.next) add('ab_next', when(s.next));
    if (s.destination) add('ab_destination', s.destination, 'mono');
    add('ab_last_ok', s.last_ok ? when(s.last_ok.ts) + ' · ' + s.last_ok.file : t('never'), s.last_ok ? '' : 'muted');
    if (s.last_error) add('ab_last_error', when(s.last_error.ts) + ' · ' + (LANGUE === 'fr' ? s.last_error.error_fr || s.last_error.error : s.last_error.error),
      s.last && !s.last.ok ? 'danger' : 'muted');
    if (s.running) add('ab_running', t('yes'), 'warn');
    return dl;
  }
  // restauration : fichier envoyé, fichier local ou fichier de la destination, phrase de passe, aperçu, confirmation
  // opts.setup : assistant (session d'enrôlement), sinon session administrateur (preuve d'identité redemandée)
  function restorePanel(opts) {
    const base = opts.setup ? '/api/v1/setup/restore' : '/api/v1/appbackup';
    const extra = () => (opts.setup ? {session: opts.session()} : {});
    const src = sel('src', [['file', t('ab_src_file')], ['destination', t('ab_src_destination')]].concat(opts.local ? [['local', t('ab_src_local')]] : []), opts.name ? 'local' : 'file');
    const file = h('input', {type: 'file', accept: '.kbak'});
    const dest = destFields(opts.dest);
    const remote = sel('name', [], '');
    const listBtn = h('button', {class: 'btn', type: 'button'}, t('ab_list_files'));
    const destBox = h('div', {}, dest, h('div', {class: 'actions'}, listBtn), field(t('ab_file'), remote));
    const fileBox = field(t('ab_file'), file);
    const pass = field(t('ab_passphrase'), inp('passphrase', '', {type: 'password', autocomplete: 'off', required: true}));
    const out = h('div', {});
    const go = h('button', {class: 'btn btn-primary', type: 'button', disabled: true}, t('ab_restore'));
    const box = h('div', {class: 'restore'}, field(t('ab_source'), src), fileBox, destBox, pass,
      out,
      h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: () => doPreview()}, t('preview')), go));
    const syncSrc = () => { fileBox.hidden = src.value !== 'file'; destBox.hidden = src.value !== 'destination'; go.disabled = true; };
    src.onchange = syncSrc;
    syncSrc();
    listBtn.onclick = async () => {
      try {
        const dv = dest.value();
        const r = opts.setup ? await api('POST', base + '/destination', Object.assign(extra(), {destination: dv.destination, destination_password: dv.password}))
          : await api('POST', '/api/v1/appbackup/destination', {destination: dv.destination, password: dv.password});
        remote.innerHTML = '';
        r.files.slice().reverse().forEach(f => remote.append(h('option', {value: f.nom}, f.nom + ' · ' + bytes(f.taille))));
        toast(t('ab_files_found', {n: r.files.length}));
      } catch (x) { echec(x); }
    };
    let chosen = null;
    async function source() {
      if (src.value === 'local') return {source: 'local', name: opts.name};
      if (src.value === 'file') {
        if (!file.files[0]) throw new Error(t('ab_choose_file'));
        if (!chosen || chosen.f !== file.files[0]) {
          const url = base + '/upload?name=' + encodeURIComponent(file.files[0].name) + (opts.setup ? '&session=' + encodeURIComponent(opts.session()) : '');
          chosen = {f: file.files[0], name: (await upload(url, file.files[0])).name};
        }
        return {source: 'local', name: chosen.name};
      }
      const dv = dest.value();
      if (!remote.value) throw new Error(t('ab_choose_file'));
      return {source: 'destination', name: remote.value, destination: dv.destination, destination_password: dv.password};
    }
    async function doPreview() {
      try {
        const body = Object.assign(extra(), await source(), {passphrase: form(pass).passphrase});
        const p = await api('POST', base + '/preview', body);
        const e = p.entete, x = p.extra || {};
        out.innerHTML = '';
        out.append(h('div', {class: 'okbox'}, h('dl', {class: 'kv'},
          h('dt', {text: t('ab_file')}), h('dd', {class: 'mono', text: e.fichier}),
          h('dt', {text: t('hostname')}), h('dd', {text: e.host}), h('dt', {text: t('version')}), h('dd', {text: e.version}),
          h('dt', {text: t('date')}), h('dd', {text: new Date(e.created).toLocaleString(LOCALE)}),
          h('dt', {text: t('ab_elements')}), h('dd', {text: String(p.elements.length)}),
          h('dt', {text: t('libraries')}), h('dd', {text: (x.libraries || []).map(l => l.name + ' (' + l.serial + ', ' + l.cartridges + ')').join(', ') || '—'}),
          h('dt', {text: t('ab_cartridge_data')}), h('dd', {text: x.cartridges_data ? t('yes') : t('no')}))),
          h('p', {class: 'warnbox', text: t('ab_restore_warning')}));
        go.disabled = false;
        go.onclick = async () => {
          go.disabled = true;
          try {
            opts.done(await (opts.setup ? api('POST', base + '/apply', body) : preuve('POST', base + '/restore', body)));
          } catch (x) { go.disabled = false; echec(x); }
        };
      } catch (x) { go.disabled = true; echec(x); }
    }
    return box;
  }
  function restoredInfo(r) {
    return h('div', {}, h('div', {class: 'okbox', text: t('ab_restored', {file: r.restored.file, host: r.restored.host, version: r.restored.version})}),
      r.before ? h('p', {class: 'muted small', text: t('ab_before', {file: r.before.file})}) : '',
      h('p', {class: 'muted', text: r.tls_changed ? t('ab_restored_tls') : t('ab_restored_signin')}),
      h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', type: 'button', onclick: () => { location.hash = '#/'; location.reload(); }}, t('sign_in'))));
  }
  // réglages de la sauvegarde planifiée (page et étape de l'assistant)
  // wizard : {session, suite, erreur} de l'assistant de premier démarrage (routes /api/v1/setup/)
  function scheduleForm(st, wizard, after) {
    const s = st || {}, droit = wizard ? {session: wizard.session} : {}, base = wizard ? '/api/v1/setup/appbackup' : '/api/v1/appbackup';
    const dest = destFields(s.destination, s.password_set);
    const day = sel('jour', WEEKDAYS.map((k, i) => [i, t(k)]), s.jour || 0);
    const dayF = field(t('ab_day'), day);
    const freq = sel('frequence', [['quotidienne', t('ab_daily')], ['hebdomadaire', t('ab_weekly')]], s.frequence || 'quotidienne');
    freq.onchange = () => { dayF.hidden = freq.value !== 'hebdomadaire'; };
    dayF.hidden = freq.value !== 'hebdomadaire';
    const f = h('form', {},
      wizard ? '' : h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'actif', checked: !!s.actif}), t('ab_enable')),
      h('div', {class: 'grid3'}, field(t('ab_frequency'), freq), field(t('ab_time'), inp('heure', s.heure || '02:00', {type: 'time', required: true})), dayF,
        field(t('ab_retention'), inp('retention', s.retention || 14, {type: 'number', min: 1, max: 365}))),
      h('h3', {text: t('ab_destination')}), dest,
      h('h3', {text: t('ab_passphrase')}), h('p', {class: 'muted small', text: t('ab_passphrase_help')}),
      h('div', {class: 'grid3'}, field(t('ab_passphrase'), inp('passphrase', '', {type: 'password', minlength: 12, autocomplete: 'new-password', placeholder: s.passphrase_set ? t('ab_unchanged') : ''})),
        field(t('ab_passphrase_confirm'), inp('passphrase2', '', {type: 'password', minlength: 12, autocomplete: 'new-password'}))),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'cartouches', checked: !!(s.options && s.options.cartouches)}), t('ab_include_cartridges')),
      h('p', {class: 'muted small', text: t('ab_include_cartridges_help')}),
      h('div', {class: 'actions'},
        wizard ? h('button', {class: 'btn', type: 'button', onclick: () => after(false)}, t('ab_later')) : '',
        h('button', {class: 'btn', type: 'button', onclick: async () => {
          try { const dv = dest.value(); const r = await api('POST', base + '/test', Object.assign({destination: dv.destination, password: dv.password || null}, droit), {publique: !!wizard}); toast(t('ab_test_ok', {dest: r.destination})); } catch (x) { echec(x); }
        }}, t('ab_test')),
        h('button', {class: 'btn btn-primary', type: 'submit'}, t('save'))));
    f.onsubmit = async e => {
      e.preventDefault();
      const v = form(f), dv = dest.value();
      if (v.passphrase !== v.passphrase2) { toast(t('ab_passphrase_differ'), true); return; }
      const body = {actif: wizard ? true : v.actif, frequence: v.frequence, heure: v.heure, jour: Number(v.jour), retention: v.retention,
        destination: dv.destination, options: {cartouches: v.cartouches}, password: dv.password || null, passphrase: v.passphrase || null};
      try { await (wizard ? api('PUT', base, Object.assign(body, droit), {publique: true}) : preuve('PUT', base + '/settings', body)); toast(t('saved')); after(true); } catch (x) { echec(x); }
    };
    return f;
  }
  async function appbackupPage(soft) {
    const d = await api('GET', '/api/v1/appbackup');
    const s = d.state;
    const now = h('form', {},
      d.settings.passphrase_set ? '' : field(t('ab_passphrase'), inp('passphrase', '', {type: 'password', minlength: 12, required: true, autocomplete: 'new-password'})),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'send', checked: !!d.settings.destination.hote, disabled: !d.settings.destination.hote}), t('ab_send')),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'cartridges', checked: !!d.settings.options.cartouches}), t('ab_include_cartridges')),
      h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', type: 'submit', disabled: s.running}, t('ab_run_now'))));
    now.onsubmit = async e => {
      e.preventDefault();
      const v = form(now);
      try { await (v.passphrase ? preuve : api)('POST', '/api/v1/appbackup/run', {passphrase: v.passphrase || null, send: v.send, cartridges: v.cartridges}); toast(t('ab_started')); route(); } catch (x) { echec(x); }
    };
    const tb = h('table', {}, h('tr', {}, ...['ab_file', 'date', 'hostname', 'version', 'ab_size', 'ab_actions'].map(k => h('th', {text: t(k)}))));
    d.local.forEach(f => tb.append(h('tr', {},
      h('td', {class: 'mono', text: f.nom}), h('td', {text: f.created ? new Date(f.created).toLocaleString(LOCALE) : '—'}), h('td', {text: f.host || '—'}),
      h('td', {text: f.version || '—'}), h('td', {text: bytes(f.taille)}),
      h('td', {class: 'nowrap'}, h('a', {class: 'link', href: '/api/v1/appbackup/files/' + encodeURIComponent(f.nom), download: f.nom}, t('download')), ' · ',
        h('button', {class: 'link', onclick: () => restoreDialog({local: true, name: f.nom})}, t('ab_restore')), ' · ',
        h('button', {class: 'link danger', onclick: async () => { try { await api('DELETE', '/api/v1/appbackup/files/' + encodeURIComponent(f.nom)); toast(t('deleted')); route(); } catch (x) { echec(x); } }}, t('delete'))))));
    const remote = h('div', {});
    const showRemote = async () => {
      try {
        const r = await api('GET', '/api/v1/appbackup/destination');
        const rt = h('table', {}, h('tr', {}, h('th', {text: t('ab_file')}), h('th', {text: t('ab_size')}), h('th', {text: t('ab_actions')})));
        r.files.slice().reverse().forEach(f => rt.append(h('tr', {}, h('td', {class: 'mono', text: f.nom}), h('td', {text: bytes(f.taille)}),
          h('td', {}, h('button', {class: 'link', onclick: () => restoreRemote(f.nom)}, t('ab_restore'))))));
        remote.innerHTML = '';
        remote.append(h('p', {class: 'mono small', text: r.destination}), r.files.length ? rt : h('p', {class: 'muted', text: t('ab_no_file')}));
      } catch (x) { echec(x); }
    };
    function restoreRemote(name) {
      const pass = inp('passphrase', '', {type: 'password', required: true, autocomplete: 'off'});
      demander(t('ab_restore') + ' ' + name, h('div', {}, h('p', {class: 'warnbox', text: t('ab_restore_warning')}), field(t('ab_passphrase'), pass)), async v => {
        const r = await preuve('POST', '/api/v1/appbackup/restore', {source: 'destination', name, passphrase: v.passphrase});
        modal(restoredInfo(r), true);
      });
    }
    function restoreDialog(o) {
      const close = modal(h('div', {}, h('h2', {text: t('ab_restore')}),
        restorePanel(Object.assign({}, o, {done: r => { close(); modal(restoredInfo(r), true); }})),
        h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: () => close()}, t('cancel')))));
    }
    page(t('nav_appbackup'), null,
      h('div', {class: 'card wide'}, h('p', {text: t('ab_help')}), h('p', {class: 'muted small'}, t('ab_help_config') + ' ', h('a', {href: '#/config', text: t('configuration')}))),
      card(t('ab_status'), abState(s)),
      card(t('ab_run_now'), now),
      wide(t('ab_scheduled'), scheduleForm(d.settings, false, () => route())),
      h('div', {class: 'card wide'}, h('div', {class: 'bar'}, h('h2', {text: t('ab_local_files')}), h('span', {class: 'spacer'}),
        h('button', {class: 'btn', onclick: () => restoreDialog({})}, t('ab_restore_other'))),
        d.local.length ? tb : h('p', {class: 'muted', text: t('ab_no_file')})),
      d.settings.destination.hote ? h('div', {class: 'card wide'}, h('div', {class: 'bar'}, h('h2', {text: t('ab_remote_files')}), h('span', {class: 'spacer'}),
        h('button', {class: 'btn', onclick: showRemote}, t('ab_list_files'))), remote) : '');
    if (s.running) relire(3000);
  }

  // ------------------------------------------------------------------ Administration : écrans propres à kassette

  const split = x => (x || '').split(/[\s,]+/).filter(Boolean);
  const lines = x => (x || '').split('\n').map(l => l.trim()).filter(Boolean);
  function page(title, help, ...cards) {
    main.innerHTML = '';
    main.append(h('h1', {text: title}), help ? h('p', {class: 'muted', text: help}) : '', h('div', {class: 'cards'}, ...cards.filter(Boolean)));
  }
  function card(title, ...kids) { return h('div', {class: 'card'}, h('h2', {text: title}), ...kids); }
  function wide(title, ...kids) { return h('div', {class: 'card wide'}, h('h2', {text: title}), ...kids); }
  // Réglages : export iSCSI (propre à kassette)
  async function settingsPage() {
    const s = await api('GET', '/api/v1/settings');
    const f = h('form', {class: 'card wide'}, h('h2', {text: t('iscsi')}),
      h('div', {class: 'grid2'}, field(t('portals_help'), inp('portals', s.iscsi.portals.join(' '), {placeholder: '0.0.0.0:3260'})),
        field(t('allowed_networks'), inp('allowed_networks', s.iscsi.allowed_networks.join(' '), {placeholder: '192.0.2.0/24'})),
        field(t('base_name_opt'), inp('base_name', s.iscsi.base_name || ''))),
      h('div', {class: 'actions'}, h('button', {class: 'btn btn-primary', type: 'submit'}, t('apply'))));
    f.onsubmit = async e => {
      e.preventDefault();
      const v = form(f);
      try { await preuve('PUT', '/api/v1/settings', {iscsi: {base_name: v.base_name || null, portals: split(v.portals), allowed_networks: split(v.allowed_networks)}}); toast(t('applied')); } catch (x) { echec(x); }
    };
    page(t('nav_settings'), t('settings_help'), f);
  }

  // Système : machine, certificat HTTPS, extinction. Nom, réseau et heure : console de la machine ; redémarrage : page Système immuable
  async function systemPage() {
    const adm = can('admin');
    const [s, tls, a] = await Promise.all([api('GET', '/api/v1/system'), api('GET', '/api/v1/system/tls'), api('GET', '/api/v1/about')]);
    const i = s.info || {};
    const machine = card(t('machine'), kv([[t('hostname'), i.hostname], [t('addresses'), h('span', {class: 'mono', text: (i.addresses || []).map(x => x.address).join(', ') || '—'})],
      [t('os'), i.os], [t('version'), 'kassette ' + s.version],
      [t('uptime'), i.uptime ? Math.floor(i.uptime / 3600) + ' h ' + Math.floor(i.uptime % 3600 / 60) + ' min' : null],
      [t('load'), (i.load || []).map(x => x.toFixed(2)).join(' ')],
      [t('memory'), i.mem_total ? bytes(i.mem_total - i.mem_available) + ' / ' + bytes(i.mem_total) : null],
      [t('time'), h('span', {class: i.time_synced ? 'ok' : 'warn', text: new Date().toLocaleString(LOCALE) + ' · ' + (i.time_synced ? t('synced') : t('not_synced'))})]]),
    h('p', {class: 'muted small', text: t('identity_console')}));
    const cert = card(t('https_cert'), kv([[t('subject'), h('span', {class: 'mono', text: tls.subject || '—'})],
      [t('issuer_cert'), h('span', {class: 'mono', text: (tls.issuer || '—') + (tls.self_signed ? ' (' + t('self_signed') + ')' : '')})],
      [t('validity'), tls.not_before ? when(tls.not_before) + ' → ' + when(tls.not_after) : null],
      ['SHA-256', h('span', {class: 'mono small', text: tls.sha256 || '—'})], [t('names'), h('span', {class: 'mono', text: (tls.san || []).join(', ')})]]),
    adm && a.immutable ? h('div', {class: 'actions'},
      h('button', {class: 'btn', type: 'button', onclick: () => actionConfirmee(t('regen_selfsigned'), '/api/v1/immuable/propre/certificat_refaire')}, t('regen_selfsigned')),
      h('button', {class: 'btn btn-primary', type: 'button', onclick: () => demander(t('import_cert'), h('div', {}, field(t('cert_pem'), h('textarea', {name: 'cert', rows: 4, required: true})), field(t('key_pem'), h('textarea', {name: 'key', rows: 4, required: true})), h('p', {class: 'muted small', text: t('cert_restart')})),
        async v => { await preuve('PUT', '/api/v1/system/tls', {cert: v.cert, key: v.key}); toast(t('applied')); })}, t('import_cert'))) : '');
    const pw = card(t('power'), h('p', {class: 'muted', text: t('power_help')}), h('div', {class: 'bar'}, h('button', {class: 'btn btn-danger', type: 'button', onclick: eteindre}, t('poweroff'))));
    page(t('system'), null, machine, cert, adm && a.immutable && pw);
  }
  // nom de la machine et mot de passe de l'appliance, revérifiés par le moteur root ; travail ou bande en cours : refusé, sauf case cochée
  function eteindre() {
    demander(t('poweroff'), h('div', {}, field(t('machine_name'), inp('machine', '', {required: true, autocomplete: 'off', class: 'mono'})),
      field(t('appliance_password'), inp('secret', '', {type: 'password', required: true, autocomplete: 'current-password'})),
      h('label', {class: 'check'}, h('input', {type: 'checkbox', name: 'forcer'}), ' ' + t('power_force'))),
    async v => { await api('POST', '/api/v1/system/poweroff', {machine: v.machine.trim(), secret: v.secret, forcer: v.forcer}); toast(t('applied')); }, true);
  }
  function kv(rows) {
    const dl = h('dl', {class: 'kv'});
    rows.filter(Boolean).forEach(([k, v]) => dl.append(h('dt', {text: k}), h('dd', {}, v === null || v === undefined || v === '' ? '—' : v)));
    return dl;
  }
  function table(cols, rows, empty) {
    if (!rows.length) return h('p', {class: 'muted', text: empty});
    const tb = h('table', {}, h('tr', {}, ...cols.map(c => h('th', {text: c[0]}))));
    rows.forEach(r => tb.append(h('tr', {}, ...cols.map(c => h('td', {class: c[2] || null}, c[1](r))))));
    return tb;
  }

  // ------------------------------------------------------------------ À propos : page commune, puis moteur, sources, marques
  async function aproposKassette(page, ctx) {
    const commun = h('div', {}), suite = h('div', {class: 'ka'});
    page.replaceChildren(commun, suite);
    SOCLE_ECRANS.about.fn(commun, ctx);
    const a = await window.api('/api/v1/about', {signal: ctx.signal});
    if (!ctx.actif()) return;
    suite.append(h('div', {class: 'cards'}, wide(t('engine'), kv([
      [t('appliance_version'), a.appliance ? a.appliance.version + ' (' + t('sealed_on', {d: a.appliance.built || '—'}) + ')' : t('appliance_none')],
      [t('source'), h('span', {}, h('a', {href: a.source_url}, t('source_download')), ' ', h('span', {class: 'muted', text: t('source_note')}))],
      [t('license'), h('a', {href: a.license_url, target: '_blank', rel: 'noopener'}, a.license)],
      [t('engine'), t('engine_value')], [t('trademarks'), t('trademarks_value')]]),
      h('p', {class: 'warnbox', text: t('airgap_warning')}))));
  }

  // ------------------------------------------------------------------ étapes de kassette dans le premier démarrage
  function etapeSauvegarde(zone, {session, suite}) {
    zone.append(h('div', {class: 'ka'}, h('p', {class: 'muted', text: t('ab_wiz_backup_help')}), scheduleForm(null, {session}, suite)));
  }
  // « Restaurer une sauvegarde » au lieu de créer le compte ; au retour, la connexion se fait avec un compte de la sauvegarde
  function restaurerAssistant(zone, {session, retour}) {
    const boite = h('div', {class: 'ka'}, h('p', {class: 'muted', text: t('ab_wiz_restore_help')}));
    boite.append(restorePanel({setup: true, session: () => session, done: r => boite.replaceChildren(restoredInfo(r))}),
      h('div', {class: 'actions left'}, h('button', {class: 'btn', type: 'button', onclick: retour}, t('back'))));
    zone.append(boite);
  }

  // mot de passe reçu par les propriétés OVF (lisible dans les options de la VM) : changement proposé, jamais imposé
  function motDePasseRecu(moi) {
    if (!moi.doit_changer_mdp || localStorage.getItem('kassette.mdp-recu') === moi.utilisateur) return;
    const garder = () => { localStorage.setItem('kassette.mdp-recu', moi.utilisateur); close(); };
    const close = modal(h('div', {}, h('h2', {text: t('ovf_password_title')}), h('p', {text: t('ovf_password_help')}),
      h('div', {class: 'actions'}, h('button', {class: 'btn', type: 'button', onclick: garder}, t('later')),
        h('button', {class: 'btn btn-primary', type: 'button', onclick: () => { close(); ouvrirMonCompte(); }}, t('change_password')))));
  }

  // ------------------------------------------------------------------ menu et écrans (coquille de ksocle)
  const ico = nom => '<svg class="ico" aria-hidden="true"><use href="/static/icons.svg#i-' + nom + '"/></svg>';
  textes(['library_group', 'dashboard', 'libraries', 'library', 'journal', 'nav_settings', 'step_backup']
    .map(k => ['ka.' + k, K.i18nDict[k][1], K.i18nDict[k][0]])
    .concat([['cnx.tagline', K.i18nDict.slogan_1[1], K.i18nDict.slogan_1[0]], ['apropos.desc', K.i18nDict.about_text[1], K.i18nDict.about_text[0]]]));
  const image = (nom, cls) => '<img class="logo-marque ' + cls + '" src="/static/logo-complet-' + nom + '.svg" alt="kassette">';
  window.SOCLE = {
    appli: 'kassette', accueil: '#/',
    marque: grand => '<span class="marque' + (grand ? ' marque-lg' : '') + '">' + image('clair', 'vt-clair') + image('sombre', 'vt-sombre') + '</span>',
    fonctions: [t('feature_1'), t('feature_2'), t('feature_3')].map(esc),
    etapesInstallation: [{id: 'sauvegarde', titre: 'ka.step_backup', rendre: etapeSauvegarde}],
    restaurer: restaurerAssistant,
  };
  const socle = (route, cle, icone, role, avant) => ({route, cle, ico: ICA[icone], role, avant});
  coquille({
    nom: 'kassette', logo: '/static/logo.svg', sansReglages: false,
    menu: [{titre: 'ka.library_group', entrees: [{route: '', cle: 'ka.dashboard', ico: ico('layout-dashboard')},
      {route: 'libraries', cle: 'ka.libraries', ico: ico('boxes')}, {route: 'journal', cle: 'ka.journal', ico: ico('terminal')}]}],
    adminEnPlus: [socle('system', 'adm.systeme', 'm_systeme', 'reader', 'security'),
      socle('config', 'adm.config', 'm_config', 'admin', 'alerts'), socle('appbackup', 'adm.sauvegarde', 'm_sauvegarde', 'admin', 'alerts')],
    ecrans: {
      '': ecran(dashboard, 'ka.dashboard'), libraries: ecran(libraries, 'ka.libraries'), journal: ecran(journal, 'ka.journal'),
      library: ecran((soft, id) => library(Number(id), soft), 'ka.library', 'reader', 'libraries'),
      settings: ecran(settingsPage, 'ka.nav_settings', 'admin'), system: ecran(systemPage, 'adm.systeme'),
      config: ecran(configPage, 'adm.config', 'admin'), appbackup: ecran(appbackupPage, 'adm.sauvegarde', 'admin'),
      ports: {fn: ecranPortsSocle, titre: 'adm.ports', role: 'reader'}, about: Object.assign({}, SOCLE_ECRANS.about, {fn: aproposKassette}),
    },
    entree: moi => {
      window.api('/api/v1/auth/methods', {publique: true}).then(m => { hote = m.hote || ''; if (hote) $('#tb-app').replaceChildren(h('span', {class: 'host-chip', text: hote})); }).catch(echec);
      motDePasseRecu(moi);
    },
  });
  // À propos sans session (licence AGPL § 13 : le code source est proposé à tout utilisateur)
  if (location.hash === '#/about') window.api('/api/v1/auth/methods', {publique: true}).then(m => { if (!m.connecte) ouvrirAPropos(); }).catch(() => {});
})();
