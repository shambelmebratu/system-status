'use client';

import { FormEvent, Fragment, useEffect, useState } from 'react';
import { JoinCommands, expiryText, useActiveEnrollment, useControlPlaneUrl } from '../components/join';
import { RetentionCard } from '../components/retention';
import { CodeBox, Field } from '../components/ui';
import { api, post, put } from '../lib/api';
import { ROLE_INFO } from '../lib/types';
import { timeAgo } from '../lib/format';
import { MfaSetup } from '../components/mfa';
import { useApp, useLimits } from '../lib/app';

type SetTab = 'account' | 'signin' | 'alerting' | 'agents' | 'sharing' | 'data';

export function Settings() {
  const { toast, data, me, canOperate, canManage, isAdmin, reloadMe, route, go } = useApp();
  const tabs = ([['account', 'Your account', true], ['signin', 'Sign-in & access', isAdmin], ['alerting', 'Alerting', isAdmin], ['agents', 'Agents', canManage],
    ['sharing', 'Status page', true], ['data', 'Data', isAdmin]] as [SetTab, string, boolean][]).filter(t => t[2]);
  const tab: SetTab = tabs.some(t => t[0] === route[1]) ? route[1] as SetTab : 'account';
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [error, setError] = useState('');
  const [origin, setOrigin] = useState('');
  const [name, setName] = useState(me.name);
  const [email, setEmail] = useState(me.email);
  const [emailPassword, setEmailPassword] = useState('');
  const [profileError, setProfileError] = useState('');
  useEffect(() => setOrigin(window.location.origin), []);

  async function saveProfile(event: FormEvent) {
    event.preventDefault(); setProfileError('');
    try { await put('/auth/profile', { name, email: email !== me.email ? email : null, current_password: emailPassword }); setEmailPassword(''); toast('Profile saved'); await reloadMe(); }
    catch (caught) { setProfileError((caught as Error).message); }
  }
  async function submit(event: FormEvent) {
    event.preventDefault(); setError('');
    try { await post('/auth/password', { current_password: current, new_password: next }); setCurrent(''); setNext(''); toast('Password changed. Other sessions were signed out.'); }
    catch (caught) { setError((caught as Error).message); }
  }

  return (
    <>
      <div className="topbar"><div><h1>Settings</h1><p className="muted sm">Everything SM-Watch does can be changed here or on the page it belongs to; values from .env are only the starting point.</p></div></div>
      <div className="ktabs set-tabs" role="tablist">{tabs.map(([id, label]) => <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? 'on' : ''} onClick={() => go(id === 'account' ? 'settings' : `settings/${id}`)}>{label}</button>)}</div>
      {tab === 'account' && <div className="grid g2">
        <section className="card"><div className="card-head"><h2>Profile</h2><span className="grow" /><span className={`role-pill ${me.role}`}>{ROLE_INFO[me.role].label}</span></div>
          <form onSubmit={saveProfile} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <Field label="Name"><input value={name} onChange={e => setName(e.target.value)} maxLength={100} placeholder="Your name" /></Field>
            <Field label="Email" hint="This is what you sign in with."><input type="email" value={email} onChange={e => setEmail(e.target.value)} required /></Field>
            {email !== me.email && <Field label="Current password" hint="Needed to change your email."><input type="password" value={emailPassword} onChange={e => setEmailPassword(e.target.value)} autoComplete="current-password" required /></Field>}
            {profileError && <div className="err" role="alert">{profileError}</div>}
            <button className="btn primary" style={{ alignSelf: 'flex-start' }}>Save profile</button>
          </form>
          <p className="muted sm" style={{ marginTop: 14 }}>{ROLE_INFO[me.role].blurb}</p>
        </section>
        <TwoFactorCard />
        <section className="card"><div className="card-head"><h2>Password</h2></div>
          <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <Field label="Current password"><input type="password" value={current} onChange={e => setCurrent(e.target.value)} autoComplete="current-password" required /></Field>
            <Field label="New password" hint="At least 12 characters. Signs out your other sessions."><input type="password" value={next} onChange={e => setNext(e.target.value)} minLength={12} autoComplete="new-password" required /></Field>
            {error && <div className="err" role="alert">{error}</div>}
            <button className="btn primary" style={{ alignSelf: 'flex-start' }}>Change password</button>
          </form>
        </section>
      </div>}
      {tab === 'signin' && <SignInPolicy />}
      {tab === 'alerting' && <AlertingSettings />}
      {tab === 'agents' && <JoinTokens />}
      {tab === 'sharing' && <div className="grid g2">
        <section className="card"><div className="card-head"><h2>Public status page</h2></div>
          <p className="muted" style={{ marginBottom: 12 }}>The only page that can be opened without signing in. It shows just the servers and services you tick “Show on the public status page” for (name, status and uptime). Turn it off completely with <code>PUBLIC_STATUS_ENABLED=false</code>.</p>
          <CodeBox value={`${origin}/status`} />
          <p className="sm muted" style={{ marginTop: 14 }}>{(data?.services.filter(s => s.public).length ?? 0) + (data?.servers.filter(s => s.public).length ?? 0)} item(s) are public.</p>
        </section>
      </div>}
      {tab === 'data' && <RetentionCard />}
    </>
  );
}

type AlertField = { name: string; group: string; label: string; help: string; type: 'int' | 'float' | 'bool' | 'days'; min: number | null; max: number | null;
  default: number | string | boolean; value: number | string | boolean; overridden: boolean };

/** Settings → Alerting: every alerting value in one place (admins). Empty = the .env value. */
function AlertingSettings() {
  const { toast, go } = useApp();
  const [view, setView] = useState<{ fields: AlertField[]; updated_by: string | null; updated_at: string | null } | null>(null);
  const [draft, setDraft] = useState<Record<string, string | boolean>>({});
  const [busy, setBusy] = useState(false);
  const load = () => api<NonNullable<typeof view>>('/settings/alerting').then(v => { setView(v); setDraft({}); }).catch(e => toast((e as Error).message, true));
  useEffect(() => { void load(); }, []);
  if (!view) return <div className="card"><p className="muted">Loading…</p></div>;
  const groups = [...new Set(view.fields.map(f => f.group))];
  const shown = (f: AlertField) => (f.name in draft ? draft[f.name] : f.overridden ? f.value : '');
  async function save() {
    setBusy(true);
    try { const v = await put<NonNullable<typeof view>>('/settings/alerting', { values: draft }); setView(v); setDraft({}); toast('Alerting settings saved'); }
    catch (e) { toast((e as Error).message, true); } finally { setBusy(false); }
  }
  const dirty = Object.keys(draft).length > 0;
  return (
    <div className="grid">
      <div className="set-links">
        {([['Where alerts go', 'Channels (Telegram, Slack, webhooks, WhatsApp) and what each one receives.', 'alerts'], ['Security alerts', 'Which security events alert, their limits and their channels.', 'security/alerts'],
          ['Quiet times', 'Maintenance windows mute alerts while you work.', 'maintenance'], ['Scheduled reports', 'Regular status messages to your channels.', 'schedules']] as const).map(([t, d, path]) =>
          <button key={path} type="button" className="card set-link" onClick={() => go(path)}><b>{t}</b><span className="muted sm">{d}</span></button>)}
      </div>
      <section className="card">
        <div className="card-head"><h2>Alerting</h2><span className="grow" />{view.updated_by && <span className="muted sm">changed by {view.updated_by}{view.updated_at ? ` ${timeAgo(view.updated_at)}` : ''}</span>}</div>
        <p className="muted sm" style={{ marginTop: 0 }}>Leave a field empty to use the default from .env (shown in grey). Changes apply within seconds, are written to the audit log, and always send a “protection changed” alert.</p>
        {groups.map(g => <div key={g} className="set-alert-group"><h3 className="drawer-h">{g}</h3>
          <div className="form-grid">{view.fields.filter(f => f.group === g).map(f => f.type === 'bool'
            ? <label key={f.name} className="field"><span>{f.label}</span>
                <select value={f.name in draft ? String(draft[f.name]) : f.overridden ? String(f.value) : ''} onChange={e => setDraft({ ...draft, [f.name]: e.target.value === '' ? '' : e.target.value === 'true' })}>
                  <option value="">Default ({f.default ? 'on' : 'off'})</option><option value="true">On</option><option value="false">Off</option></select>{f.help && <small>{f.help}</small>}</label>
            : <Field key={f.name} label={f.label} hint={f.help || undefined}>
                <input inputMode={f.type === 'days' ? 'text' : 'decimal'} value={String(shown(f))} placeholder={String(f.default)} onChange={e => setDraft({ ...draft, [f.name]: e.target.value })} /></Field>)}</div></div>)}
        <div style={{ display: 'flex', gap: 8, marginTop: 14 }}><button className="btn primary" disabled={!dirty || busy} onClick={() => void save()}>{busy ? 'Saving…' : 'Save'}</button>
          {dirty && <button className="btn ghost" onClick={() => setDraft({})}>Discard changes</button>}</div>
      </section>
    </div>
  );
}

function JoinTokens() {
  const { toast } = useApp();
  const [base] = useControlPlaneUrl();
  const enrollment = useActiveEnrollment();
  const [label, setLabel] = useState('');
  const lim = useLimits();
  const [minutes, setMinutes] = useState('');
  const choices = [...new Set([10, lim.enrollDefault, 60, lim.enrollMax])].filter(m => m <= lim.enrollMax).sort((a, b) => a - b);
  const label_ = (m: number) => (m < 60 ? `in ${m} minutes` : m % 60 === 0 && m < 1440 ? `in ${m / 60} hour${m === 60 ? '' : 's'}` : m === 1440 ? 'in 24 hours' : `in ${m} minutes`) + (m === lim.enrollMax ? ' (maximum)' : '');
  const [maxUses, setMaxUses] = useState('');
  const [openId, setOpenId] = useState<number | null>(null);

  async function create(event: FormEvent) {
    event.preventDefault();
    try {
      await post('/enrollments', { label, expires_minutes: Number(minutes || lim.enrollDefault), max_uses: maxUses ? Number(maxUses) : null });
      setLabel(''); setMaxUses(''); toast('Join token created'); await enrollment.reload();
    } catch (caught) { toast((caught as Error).message, true); }
  }

  return (
    <section className="card">
      <div className="card-head"><h2>Agent join tokens</h2></div>
      <p className="muted sm" style={{ marginBottom: 14 }}>A join token lets a server register itself as a new monitor with a single command. Anyone holding an active token can add servers to this dashboard, so links are short-lived ({lim.enrollDefault} minutes by default, {Math.round(lim.enrollMax / 60)} hours at most). Add a server limit for extra safety and revoke links you no longer need. Revoking never disconnects servers that already joined.</p>
      <form onSubmit={create} className="form-grid" style={{ marginBottom: 16, alignItems: 'end' }}>
        <Field label="Label"><input value={label} onChange={e => setLabel(e.target.value)} placeholder="e.g. new web servers" /></Field>
        <Field label="Expires"><select value={minutes || String(lim.enrollDefault)} onChange={e => setMinutes(e.target.value)}>{choices.map(m => <option key={m} value={m}>{label_(m)}</option>)}</select></Field>
        <Field label="Max servers (optional)"><input type="number" min={1} value={maxUses} onChange={e => setMaxUses(e.target.value)} placeholder="unlimited" /></Field>
        <button className="btn primary">Create token</button>
      </form>
      {!enrollment.items?.length ? <p className="muted sm">No tokens yet.</p> : (
        <table className="tbl rowstack"><thead><tr><th>Token</th><th>Status</th><th>Used</th><th className="hide-sm">Last used</th><th /></tr></thead><tbody>
          {enrollment.items.map(t => (
            <Fragment key={t.id}>
              <tr>
                <td><div className="name">{t.label || 'Untitled'}<small>{t.created_by ? `by ${t.created_by} · ` : ''}<span className="mono">{t.token.slice(0, 8)}…</span></small></div></td>
                <td><span className={`pill ${t.active ? 'up' : 'unknown'}`}><i />{expiryText(t)}</span></td>
                <td>{t.uses}{t.max_uses ? ` / ${t.max_uses}` : ''}</td><td className="hide-sm muted">{t.last_used_at ? timeAgo(t.last_used_at) : 'never'}</td>
                <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>{t.active && <><button className="btn sm" onClick={() => setOpenId(openId === t.id ? null : t.id)}>{openId === t.id ? 'Hide command' : 'Show command'}</button> <button className="btn sm danger" onClick={() => enrollment.revoke(t.id)}>Revoke</button></>}</td>
              </tr>
              {openId === t.id && <tr><td colSpan={5}><JoinCommands token={t.token} base={base} /></td></tr>}
            </Fragment>
          ))}
        </tbody></table>
      )}
    </section>
  );
}


type Policy = { require_2fa: 'none' | 'admins' | 'everyone'; adoption?: { enabled: number; total: number; without: { id: number; email: string; role: string }[] } };

/** Who must use two-factor sign-in (all accounts), and who has not turned it on yet. Admins only. */
function SignInPolicy() {
  const { toast, me, go } = useApp();
  const [p, setP] = useState<Policy | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () => api<Policy>('/security/policy').then(setP).catch(e => toast((e as Error).message, true));
  useEffect(() => { void load(); }, []);
  async function set(policy: Policy['require_2fa']) {
    setBusy(true);
    try { await put('/security/policy', { require_2fa: policy }); toast('Sign-in policy saved'); await load(); } catch (e) { toast((e as Error).message, true); } finally { setBusy(false); }
  }
  const a = p?.adoption;
  return (
    <div className="grid g-side">
      <section className="card"><div className="card-head"><h2>Require two-factor sign-in</h2></div>
        <p className="muted sm" style={{ marginBottom: 12 }}>Applies to every account. People who must use it are asked to set it up at their next sign-in, before they can open anything else.</p>
        {!p ? <p className="muted">Loading…</p> : <div className="method">{([['none', 'Optional', 'Everyone can turn it on for their own account.'], ['admins', 'Admins', 'Admins must set it up before they can continue.'], ['everyone', 'Everyone', 'Every user must set it up at their next sign-in.']] as const).map(([v, l, d]) =>
          <button key={v} type="button" className={p.require_2fa === v ? 'on' : ''} disabled={busy} aria-pressed={p.require_2fa === v} onClick={() => void set(v)}><b>{l}</b><span>{d}</span></button>)}</div>}
        {!me.totp_enabled && <p className="sm warn" style={{ marginTop: 10 }}>Turn on two-factor sign-in for your own account (above) before requiring it, so you are not locked out.</p>}
      </section>
      <section className="card"><div className="card-head"><h2>Adoption</h2><span className="grow" />{a && <b>{a.enabled} of {a.total}</b>}</div>
        {a && <div className="slo-bar"><i className={a.enabled === a.total ? 'good' : 'warn'} style={{ width: `${(a.enabled / Math.max(1, a.total)) * 100}%` }} /></div>}
        {a && a.without.length > 0 ? <><h3 className="drawer-h">Without two-factor sign-in</h3>
          <table className="tbl"><tbody>{a.without.map(u => <tr key={u.id}><td>{u.email}</td><td className="num"><span className={`role-pill ${u.role}`}>{u.role}</span></td></tr>)}</tbody></table></>
          : a && <p className="muted sm" style={{ marginTop: 10 }}>Every active account signs in with a second factor.</p>}
        <button className="btn sm ghost" style={{ marginTop: 10 }} onClick={() => go('users')}>Manage users</button>
      </section>
    </div>
  );
}

function TwoFactorCard() {
  const { me, reloadMe, toast } = useApp();
  const [mode, setMode] = useState<'idle' | 'setup' | 'disable'>('idle');
  const [password, setPassword] = useState(''); const [code, setCode] = useState(''); const [error, setError] = useState('');
  async function disable(e: FormEvent) {
    e.preventDefault(); setError('');
    try { await post('/auth/2fa/disable', { password, code }); toast('Two-factor sign-in turned off'); setMode('idle'); setPassword(''); setCode(''); await reloadMe(); } catch (e2) { setError((e2 as Error).message); }
  }
  return (
    <section className="card"><div className="card-head"><h2>Two-factor sign-in</h2><span className="grow" /><span className={`tag ${me.totp_enabled ? 'good' : ''}`}>{me.totp_enabled ? 'On' : 'Off'}</span></div>
      {mode === 'setup' ? <MfaSetup onDone={async () => { setMode('idle'); await reloadMe(); toast('Two-factor sign-in is on'); }} onCancel={() => setMode('idle')} />
        : mode === 'disable' ? <form onSubmit={disable} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Field label="Password"><input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></Field>
            <Field label="Code from your authenticator app"><input value={code} onChange={e => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} inputMode="numeric" required /></Field>
            {error && <div className="err">{error}</div>}
            <div style={{ display: 'flex', gap: 8 }}><button className="btn danger">Turn off</button><button type="button" className="btn ghost" onClick={() => setMode('idle')}>Cancel</button></div></form>
        : <><p className="muted sm">{me.totp_enabled ? 'Every sign-in asks for a code from your authenticator app after your password. Lost your phone? Use a recovery code, or ask an admin to reset it.' : 'Protect your account with a code from your phone in addition to your password. Strongly recommended for admins and operators: this account can reach your servers.'}</p>
          <button className={`btn ${me.totp_enabled ? '' : 'primary'}`} style={{ alignSelf: 'flex-start' }} onClick={() => setMode(me.totp_enabled ? 'disable' : 'setup')}>{me.totp_enabled ? 'Turn off…' : 'Set up'}</button></>}
    </section>
  );
}
