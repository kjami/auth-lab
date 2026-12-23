import { useState, type ReactNode } from 'react';
import { post } from './api.ts';

type Props<T> = { title: string; why: string; path: string; text?: string; algorithms?: Record<string, string>; tamper?: string; show: (result: T, algorithm: string) => ReactNode };

/** One experiment: inputs, a button and its result. */
function Experiment<T>({ title, why, path, text, algorithms, tamper, show }: Props<T>) {
  const id = path.split('/').at(-1);
  const [value, setValue] = useState(text ?? '');
  const [algorithm, setAlgorithm] = useState(Object.keys(algorithms ?? {})[0] ?? '');
  const [tampered, setTampered] = useState(false);
  const [result, setResult] = useState<ReactNode>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      setResult(show(await post<T>(path, { text: value, algorithm, tamper: tampered }), algorithm));
    } catch (error) {
      setResult(<p className="bad">{(error as Error).message}. Is the server still running?</p>);
    }
    setBusy(false);
  };
  return (
    <section className="card">
      <h2>{title}</h2><p className="quiet">{why}</p>
      {text !== undefined && <><label htmlFor={`${id}-text`}>Text</label><input id={`${id}-text`} value={value} onChange={(e) => setValue(e.target.value)} /></>}
      {algorithms && <><label htmlFor={`${id}-alg`}>Algorithm</label><select id={`${id}-alg`} value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>{Object.entries(algorithms).map(([key, name]) => <option key={key} value={key}>{name}</option>)}</select></>}
      {tamper && <label className="check"><input type="checkbox" checked={tampered} onChange={(e) => setTampered(e.target.checked)} />{tamper}</label>}
      <button onClick={run} disabled={busy}>Run</button>
      <div aria-live="polite">{result}</div>
    </section>
  );
}

const Value = ({ name, children }: { name: string; children: ReactNode }) => <><h3>{name}</h3><pre>{children}</pre></>;

/** Splits hex into 16-byte blocks and marks any block that appears more than once. */
function Blocks({ hex }: { hex: string }) {
  const blocks: string[] = hex.match(/.{1,32}/g) ?? [];
  return blocks.map((block, i) => <span key={i}><span className={blocks.indexOf(block) !== blocks.lastIndexOf(block) ? 'repeat' : ''}>{block}</span>{'\n'}</span>);
}

export const CryptoPage = () => (
  <>
    <h1>Crypto playground</h1>
    <p className="lead">Four different jobs that often all get called "encryption". Keys are made fresh for each run.</p>
    <Experiment<{ original: string; changed: string; differingBits: number }> title="Hash" why="A fingerprint of some data. It can't be turned back into the original." path="/api/crypto/hash" text="Hello, Auth Lab"
      show={(r) => <><Value name="SHA-256">{r.original}</Value><Value name="After flipping one bit of the text">{r.changed}</Value><p>{r.differingBits} of 256 bits changed. Around half is what you want to see.</p></>} />
    <Experiment<Array<{ name: string; first: string; second: string; milliseconds: number }>> title="Store a password" why="Use a made-up password. Each method hashes it twice." path="/api/crypto/password" text="correct horse battery staple"
      show={(rows) => <><div className="scroll"><table><thead><tr><th>Method</th><th>Two hashes of the same password</th><th>Time each</th><th>Guesses a second</th></tr></thead><tbody>{rows.map((row) => <tr key={row.name}><td>{row.name}</td><td className="mono">{row.first.slice(0, 16)}…<br />{row.second.slice(0, 16)}…</td><td>{row.milliseconds < 0.1 ? `${(row.milliseconds * 1000).toFixed(1)} µs` : `${row.milliseconds.toFixed(0)} ms`}</td><td>{Math.round(1000 / row.milliseconds).toLocaleString()}</td></tr>)}</tbody></table></div><p>SHA-256 gives the same hash twice and is built for speed. The other two add a random salt and are slow on purpose.</p></>} />
    <Experiment<{ nonce: string | null; tag: string | null; ciphertext: string; decrypted: string | null }> title="Encrypt" why="Keeps data secret. Good methods also detect changes." path="/api/crypto/encrypt" text="same 16 letters.same 16 letters.same 16 letters." tamper="Flip one bit before decrypting" algorithms={{ 'aes-256-gcm': 'AES-256-GCM (good)', 'chacha20-poly1305': 'ChaCha20-Poly1305 (good)', 'aes-256-ecb': 'AES-256-ECB (avoid)' }}
      show={(r, alg) => <><Value name="Ciphertext, 16 bytes a line"><Blocks hex={r.ciphertext} /></Value>{alg === 'aes-256-ecb' && <p>Highlighted lines are identical, so ECB reveals which parts of your text repeat.</p>}<h3>Decrypted</h3>{r.decrypted === null ? <p className="bad">Refused: the data was changed.</p> : <pre>{r.decrypted}</pre>}</>} />
    <Experiment<{ publicKey: string; signature: string; signatureBytes: number; received: string; valid: boolean }> title="Sign" why="Proves who wrote something and that it hasn't changed. It doesn't hide it. Passkeys work this way." path="/api/crypto/sign" text="Pay Sam 10 coins" tamper="Add a character after signing" algorithms={{ ed25519: 'Ed25519', 'ecdsa-p256': 'ECDSA P-256', 'rsa-pss': 'RSA-PSS, 2048-bit' }}
      show={(r) => <><Value name="Public key (safe to share)">{r.publicKey}</Value><Value name={`Signature, ${r.signatureBytes} bytes`}>{r.signature}</Value><Value name="Message received">{r.received}</Value><p className={r.valid ? 'good' : 'bad'}>{r.valid ? 'Valid signature.' : 'Refused: the message was changed.'}</p></>} />
    <Experiment<{ alicePublic: string; bobPublic: string; aliceKey: string; bobKey: string; match: boolean }> title="Agree on a key (X25519)" why="Two people swap public keys in the open and end up with the same secret. HTTPS does this." path="/api/crypto/agree" tamper="Swap Bob's public key on the way"
      show={(r) => <><Value name="Sent in the open">{`Alice: ${r.alicePublic}\nBob:   ${r.bobPublic}`}</Value><Value name="Worked out privately">{`Alice: ${r.aliceKey}\nBob:   ${r.bobKey}`}</Value><p className={r.match ? 'good' : 'bad'}>{r.match ? 'Both have the same key.' : 'The keys differ. This is why public keys also need a signature or certificate.'}</p></>} />
    <Experiment<{ key: string; wrapped: string; unwrapped: string | null }> title="Wrap a key (RSA-OAEP)" why="One side picks a key and sends it encrypted. Encrypted tokens use this." path="/api/crypto/wrap" tamper="Flip one bit of the wrapped key"
      show={(r) => <><Value name="Key to send">{r.key}</Value><Value name="Wrapped with the public key">{r.wrapped}</Value><p className={r.unwrapped === r.key ? 'good' : 'bad'}>{r.unwrapped === r.key ? 'The private key recovered it.' : 'Refused: the wrapped key was changed.'}</p></>} />
  </>
);
