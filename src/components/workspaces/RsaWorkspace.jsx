import React, { useState } from 'react';
import {
  decryptRsaInteger,
  decryptRsaText,
  encryptRsaInteger,
  encryptRsaText,
  generateRandomPrime,
  generateRsaKeys,
} from '../../crypto/rsa.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, LockIcon, ResetIcon, UnlockIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

export function RsaWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('rsa');
  const [pInput, setPInput] = useState('3');
  const [qInput, setQInput] = useState('11');
  const [eInput, setEInput] = useState('3');
  const [keys, setKeys] = useState(() => generateRsaKeys('3', '11', '3'));
  const [mode, setMode] = useState('integer');
  const [messageInput, setMessageInput] = useState('4');
  const [outputText, setOutputText] = useState('');
  const [opTrace, setOpTrace] = useState(null);
  const [error, setError] = useState('');

  const handleGenerateKeys = () => {
    setError('');
    try {
      const generated = generateRsaKeys(pInput, qInput, eInput);
      setKeys(generated);
      setEInput(generated.e);
      setOpTrace(null);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleRandomPrimes = () => {
    setError('');
    try {
      let p = generateRandomPrime(16);
      let q = generateRandomPrime(16);
      while (q === p) {
        q = generateRandomPrime(16);
      }
      const generated = generateRsaKeys(p, q, null);
      setPInput(generated.p);
      setQInput(generated.q);
      setEInput(generated.e);
      setKeys(generated);
      setOutputText('');
      setOpTrace(null);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleEncrypt = () => {
    setError('');
    if (!keys) {
      setError('Generate valid RSA keys first.');
      return;
    }
    try {
      if (mode === 'integer') {
        const res = encryptRsaInteger(messageInput, keys.e, keys.n);
        setOutputText(res.c);
        setOpTrace({ type: 'integer-encrypt', ...res });
      } else {
        const res = encryptRsaText(messageInput, keys.e, keys.n);
        setOutputText(res.result);
        setOpTrace({ type: 'text-encrypt', ...res });
      }
    } catch (err) {
      setError(err.message);
      setOpTrace(null);
    }
  };

  const handleDecrypt = () => {
    setError('');
    if (!keys) {
      setError('Generate valid RSA keys first.');
      return;
    }
    try {
      if (mode === 'integer') {
        const res = decryptRsaInteger(messageInput, keys.d, keys.n);
        setOutputText(res.m);
        setOpTrace({ type: 'integer-decrypt', ...res });
      } else {
        const res = decryptRsaText(messageInput, keys.d, keys.n);
        setOutputText(res.result);
        setOpTrace({ type: 'text-decrypt', ...res });
      }
    } catch (err) {
      setError(err.message);
      setOpTrace(null);
    }
  };

  const loadSlideExample = (which) => {
    setError('');
    setMode('integer');
    setOutputText('');
    setOpTrace(null);
    if (which === 1) {
      setPInput('3');
      setQInput('11');
      setEInput('3');
      setMessageInput('4');
      setKeys(generateRsaKeys('3', '11', '3'));
    } else {
      setPInput('5');
      setQInput('13');
      setEInput('5');
      setMessageInput('7');
      setKeys(generateRsaKeys('5', '13', '5'));
    }
  };

  const handleReset = () => {
    setMessageInput('');
    setOutputText('');
    setOpTrace(null);
    setError('');
  };

  const keysOutOfSync =
    !keys ||
    pInput.trim() !== keys.p ||
    qInput.trim() !== keys.q ||
    (eInput.trim() !== '' && eInput.trim() !== keys.e);

  return (
    <WorkspaceShell
      algorithm={algorithm}
      onBack={onBack}
      warningText={
        <>
          <strong>Educational Textbook RSA Notice:</strong> This implementation demonstrates raw
          textbook RSA mathematics (<code>C = Mᵉ mod n</code>, <code>M = Cᵈ mod n</code>) using{' '}
          <code>BigInt</code>. Production RSA requires ≥ 2048-bit cryptographically random primes and
          secure padding schemes (<strong>RSA-OAEP</strong> / <strong>RSA-PSS</strong>).
        </>
      }
    >
      {/* Step 1: Key Generation */}
      <section className="panel">
        <div className="panel-title-row">
          <h2>1. RSA Key Generation (Six Steps)</h2>
          <div className="actions-row" style={{ marginTop: 0 }}>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => loadSlideExample(1)}>
              Example 1 (p=3, q=11)
            </button>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => loadSlideExample(2)}>
              Example 2 (p=5, q=13)
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleRandomPrimes}>
              Generate 16-Bit Primes
            </button>
          </div>
        </div>

        <div className="input-row">
          <div className="field-group">
            <label className="field-label" htmlFor="rsa-p">
              Prime p
            </label>
            <input
              id="rsa-p"
              type="text"
              className="input mono"
              value={pInput}
              onChange={(e) => setPInput(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label className="field-label" htmlFor="rsa-q">
              Prime q (q ≠ p)
            </label>
            <input
              id="rsa-q"
              type="text"
              className="input mono"
              value={qInput}
              onChange={(e) => setQInput(e.target.value)}
            />
          </div>
          <div className="field-group">
            <label className="field-label" htmlFor="rsa-e">
              Public Exponent e (optional auto)
            </label>
            <input
              id="rsa-e"
              type="text"
              className="input mono"
              value={eInput}
              onChange={(e) => setEInput(e.target.value)}
              placeholder="Auto-pick if blank"
            />
          </div>
        </div>

        <div className="actions-row" style={{ marginTop: 0, marginBottom: '1rem' }}>
          <button type="button" className="btn btn-primary" onClick={handleGenerateKeys}>
            Compute Keys (n, φ(n), e, d)
          </button>
          {keysOutOfSync && (
            <span className="tag tag-gold">Parameters changed — click Compute Keys to update</span>
          )}
        </div>

        {keys && (
          <div className="intro-grid" style={{ marginTop: 0 }}>
            <div className="intro-pillar">
              <h3>Modulus &amp; Totient</h3>
              <p className="mono">
                n = {keys.p} × {keys.q} = <strong>{keys.n}</strong>
              </p>
              <p className="mono" style={{ marginTop: '0.25rem' }}>
                φ(n) = ({keys.p}−1)({keys.q}−1) = <strong>{keys.phi}</strong>
              </p>
            </div>
            <div className="intro-pillar">
              <h3>Public Key (e, n)</h3>
              <p className="mono" style={{ color: 'var(--accent-cyan)' }}>
                ({keys.publicKey.e}, {keys.publicKey.n})
              </p>
              <p style={{ marginTop: '0.25rem' }}>gcd({keys.e}, {keys.phi}) = 1</p>
            </div>
            <div className="intro-pillar">
              <h3>Private Key (d, n)</h3>
              <p className="mono" style={{ color: 'var(--accent-pink)' }}>
                ({keys.privateKey.d}, {keys.privateKey.n})
              </p>
              <p style={{ marginTop: '0.25rem' }}>
                {keys.d} × {keys.e} ≡ 1 (mod {keys.phi})
              </p>
            </div>
          </div>
        )}
      </section>

      {/* Step 2: Encryption / Decryption */}
      <section className="panel">
        <div className="panel-title-row">
          <h2>2. Modular Exponentiation (Encrypt &amp; Decrypt)</h2>
          <div className="segmented" role="group" aria-label="RSA input mode">
            <button
              type="button"
              className={mode === 'integer' ? 'active' : ''}
              onClick={() => {
                setMode('integer');
                setOpTrace(null);
                setError('');
              }}
            >
              Numeric Mode (0 ≤ M &lt; n)
            </button>
            <button
              type="button"
              className={mode === 'text' ? 'active' : ''}
              onClick={() => {
                setMode('text');
                setOpTrace(null);
                setError('');
              }}
            >
              Text Mode (n &gt; 255)
            </button>
          </div>
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <label className="field-label" htmlFor="rsa-msg">
                <span>
                  {mode === 'integer'
                    ? `Integer M (encrypt) or C (decrypt) — must satisfy 0 ≤ value < ${keys?.n ?? 'n'}`
                    : 'Plaintext (UTF-8) to Encrypt / Space-separated Ciphertext Integers to Decrypt'}
                </span>
              </label>
              <textarea
                id="rsa-msg"
                className="textarea mono"
                value={messageInput}
                onChange={(e) => setMessageInput(e.target.value)}
                placeholder={mode === 'integer' ? 'e.g. 4' : 'Enter text (requires n > 255)...'}
              />
            </div>

            <div className="actions-row">
              <button type="button" className="btn btn-primary" onClick={handleEncrypt}>
                <LockIcon size={15} />
                <span>Encrypt (Public Key)</span>
              </button>
              <button type="button" className="btn btn-accent" onClick={handleDecrypt}>
                <UnlockIcon size={15} />
                <span>Decrypt (Private Key)</span>
              </button>
              <button type="button" className="btn btn-ghost" onClick={handleReset}>
                <ResetIcon size={15} />
                <span>Clear / Reset</span>
              </button>
            </div>
          </div>

          <div>
            <OutputBox label="Output" value={outputText} />
            {opTrace && (opTrace.type === 'integer-encrypt' || opTrace.type === 'integer-decrypt') && (
              <div className="trace-item">
                <div className="trace-item-header">
                  <span>Modular Exponentiation Step</span>
                </div>
                <div className="mono" style={{ color: 'var(--accent-cyan)', fontSize: '0.92rem' }}>
                  {opTrace.formula}
                </div>
              </div>
            )}
          </div>
        </div>

        {error && (
          <div className="banner banner-error" style={{ marginTop: '1rem' }} role="alert">
            <AlertIcon size={18} />
            <div className="banner-body">{error}</div>
          </div>
        )}
      </section>

      {keys && keys.extendedEuclidSteps.length > 0 && (
        <section className="panel" aria-label="Extended Euclidean Algorithm trace">
          <div className="panel-title-row">
            <h2>Extended Euclidean Steps for Private Exponent d</h2>
            <span className="tag tag-gold">d × e ≡ 1 (mod φ(n))</span>
          </div>
          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Step</th>
                  <th>Division Equation</th>
                  <th>Quotient</th>
                  <th>Remainder</th>
                </tr>
              </thead>
              <tbody>
                {keys.extendedEuclidSteps.map((s, idx) => (
                  <tr key={idx}>
                    <td>{idx + 1}</td>
                    <td className="mono">
                      {s.dividend} = {s.divisor} × {s.quotient} + {s.remainder}
                    </td>
                    <td className="mono">{s.quotient}</td>
                    <td className="mono">{s.remainder}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </WorkspaceShell>
  );
}
