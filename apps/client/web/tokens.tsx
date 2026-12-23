import { useEffect, useState } from 'react';
import { post } from './api.ts';

type Key = { kid: string; alg: string; current: boolean };
type Verdict = { ok: boolean; reason: string; claims?: unknown };

const decode = (part: string) => new TextDecoder().decode(Uint8Array.from(atob(part.replaceAll('-', '+').replaceAll('_', '/')), (ch) => ch.charCodeAt(0)));
const encode = (value: unknown) => btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(value)))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const readable = (part: string | undefined) => {
  try {
    return JSON.stringify(JSON.parse(decode(part ?? '')), null, 2);
  } catch {
    return 'Not readable';
  }
};

export function TokensPage() {
  const [claims, setClaims] = useState({ subject: 'user-42', role: 'reader', audience: 'notes-app', expiresInSeconds: 300 });
  const [algorithm, setAlgorithm] = useState('RS256');
  const [token, setToken] = useState('');
  const [verdict, setVerdict] = useState<Verdict>();
  const [keys, setKeys] = useState<Key[]>([]);
  useEffect(() => { void fetch('/api/tokens/keys').then((r) => r.json()).then(setKeys); }, []);

  const parts = token.trim().split('.');
  const signed = parts.length === 3;
  const encrypted = parts.length === 5;
  const change = (next: string) => { setToken(next); setVerdict(undefined); };
  const create = async (kind: 'sign' | 'encrypt') => change((await post<{ token: string }>(`/api/tokens/${kind}`, { ...claims, algorithm })).token);
  const input = (name: 'subject' | 'role' | 'audience', label: string) => (
    <div><label htmlFor={name}>{label}</label><input id={name} value={claims[name]} onChange={(e) => setClaims({ ...claims, [name]: e.target.value })} /></div>
  );

  return (
    <>
      <h1>Token lab</h1>
      <p className="lead">Make a token, read it, change it, then see whether a careful app would accept it.</p>
      <section className="card"><h2>1. Make a token</h2>
        <div className="row">{input('subject', 'User (sub)')}{input('role', 'Role')}{input('audience', 'Meant for (aud)')}</div>
        <div className="row">
          <div><label htmlFor="expiry">Expires</label><select id="expiry" value={claims.expiresInSeconds} onChange={(e) => setClaims({ ...claims, expiresInSeconds: Number(e.target.value) })}><option value={300}>In 5 minutes</option><option value={10}>In 10 seconds</option><option value={-60}>A minute ago</option></select></div>
          <div><label htmlFor="algorithm">Signing algorithm</label><select id="algorithm" value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}><option value="RS256">RS256 (RSA)</option><option value="ES256">ES256 (ECDSA P-256)</option><option value="EdDSA">EdDSA (Ed25519)</option></select></div>
        </div>
        <button onClick={() => create('sign')}>Sign (JWS)</button><button className="plain" onClick={() => create('encrypt')}>Encrypt (JWE)</button>
      </section>
      <section className="card"><h2>2. Read it and change it</h2>
        <label htmlFor="token">Token</label><textarea id="token" value={token} onChange={(e) => change(e.target.value)} spellCheck={false} placeholder="Make a token above, or paste one from this lab" />
        {(signed || encrypted) && <pre>{parts.map((part, i) => <span key={i}><span className={`part${i + 1}`}>{part}</span>{i < parts.length - 1 && '.'}</span>)}</pre>}
        {signed && <><div className="row"><div><h3 className="part1">Header</h3><pre>{readable(parts[0])}</pre></div><div><h3 className="part2">Claims</h3><pre>{readable(parts[1])}</pre></div></div><p>No key was needed to read this. Signing protects a token from changes, not from readers.</p>
          <button className="plain" onClick={() => change([parts[0], encode({ ...JSON.parse(decode(parts[1]!)), role: 'admin' }), parts[2]].join('.'))}>Change the role to admin</button>
          <button className="plain" onClick={() => change([encode({ alg: 'none', typ: 'JWT' }), parts[1], ''].join('.'))}>Remove the signature (alg: none)</button></>}
        {encrypted && <><h3 className="part1">Header</h3><pre>{readable(parts[0])}</pre><p>Only the header is readable. The other four parts are the wrapped key, nonce, encrypted claims and tag.</p></>}
      </section>
      <section className="card"><h2>3. Check it</h2>
        <p className="quiet">This app accepts only its own tokens, made for <code>notes-app</code>, signed with a key it publishes.</p>
        <button disabled={!token} onClick={async () => setVerdict(await post<Verdict>('/api/tokens/check', { token }))}>Check token</button>
        <div aria-live="polite">{verdict && <><p className={verdict.ok ? 'good' : 'bad'}>{verdict.ok ? 'Accepted. ' : 'Refused. '}{verdict.reason}</p>{verdict.claims !== undefined && <pre>{JSON.stringify(verdict.claims, null, 2)}</pre>}</>}</div>
      </section>
      <section className="card"><h2>4. Rotate the keys</h2>
        <p>Apps replace signing keys regularly. The old key stays published until its tokens expire. <a href="/.well-known/jwks.json">See the published keys (JWKS)</a></p>
        <table><thead><tr><th>Key ID</th><th>Algorithm</th><th>Used for</th></tr></thead><tbody>{keys.map((key) => <tr key={key.kid}><td className="mono">{key.kid}</td><td>{key.alg}</td><td>{key.current ? 'Signing and checking' : 'Checking old tokens only'}</td></tr>)}</tbody></table>
        <button className="plain" onClick={async () => setKeys(await post('/api/tokens/rotate', { algorithm }))}>New {algorithm} key</button>
        <button className="plain" onClick={async () => setKeys(await post('/api/tokens/retire'))}>Retire old keys</button>
      </section>
    </>
  );
}
