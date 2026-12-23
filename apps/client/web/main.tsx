import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import '@auth-lab/shared/lab.css';
import { CryptoPage } from './crypto.tsx';
import { HandbookPage } from './handbook.tsx';
import { TokensPage } from './tokens.tsx';

const milestones = [
  { name: '1. Crypto playground', about: 'Hash, encrypt, sign and agree on keys, then change one bit.', href: '#/crypto' },
  { name: '2. Passwords, cookies and sessions', about: 'Create an account on the identity provider and look inside its cookie.', href: 'http://localhost:4000/signup' },
  { name: '3. TOTP and recovery codes', about: 'Add an authenticator app from your account page.', href: 'http://localhost:4000/account' },
  { name: '4. Token lab', about: 'Make, read, change and check signed and encrypted tokens.', href: '#/tokens' },
];

const Home = () => (
  <>
    <h1>Auth Lab</h1>
    <p className="lead">Run each flow, look inside it, then test its protections yourself.</p>
    {milestones.map((item) => (
      <section className="card" key={item.name}><h2><a href={item.href}>{item.name}</a></h2><p>{item.about}</p></section>
    ))}
    <p><a className="button" href="#/handbook/testing-phase-1">Open the testing guide</a></p>
  </>
);

function App() {
  const [route, setRoute] = useState(location.hash);
  useEffect(() => {
    const update = () => { setRoute(location.hash); scrollTo(0, 0); };
    addEventListener('hashchange', update);
    return () => removeEventListener('hashchange', update);
  }, []);
  return (
    <>
      <header className="bar">
        <strong>Auth Lab</strong><a href="#/">Home</a><a href="#/crypto">Crypto</a><a href="#/tokens">Tokens</a><a href="#/handbook">Handbook</a>
        <a href="http://localhost:4000/account">Identity provider</a><span className="where">localhost:4001</span>
      </header>
      <main>
        {route.startsWith('#/crypto') ? <CryptoPage /> : route.startsWith('#/tokens') ? <TokensPage /> : route.startsWith('#/handbook') ? <HandbookPage slug={route.split('/')[2]} /> : <Home />}
      </main>
    </>
  );
}

createRoot(document.getElementById('root')!).render(<App />);
