import React, { useState } from 'react';
import {
  compareHashesAvalanche,
  computeHashDigest,
  SUPPORTED_HASH_ALGORITHMS,
} from '../../crypto/hashing.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, ResetIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

export function HashingWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('hashing');
  const [selectedAlg, setSelectedAlg] = useState('SHA-256');
  const [messageA, setMessageA] = useState('Hello Bob');
  const [messageB, setMessageB] = useState('Hello Bob!');
  const [avalancheMode, setAvalancheMode] = useState(false);
  const [digestResult, setDigestResult] = useState(null);
  const [avalancheResult, setAvalancheResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleGenerate = async () => {
    setError('');
    setLoading(true);
    try {
      if (avalancheMode) {
        const res = await compareHashesAvalanche(messageA, messageB, selectedAlg);
        setAvalancheResult(res);
        setDigestResult(null);
      } else {
        const res = await computeHashDigest(messageA, selectedAlg);
        setDigestResult(res);
        setAvalancheResult(null);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleLoadExample = () => {
    setSelectedAlg('SHA-256');
    setMessageA('Hello Bob');
    setMessageB('Hello Bob!');
    setAvalancheMode(true);
    setDigestResult(null);
    setAvalancheResult(null);
    setError('');
  };

  const handleReset = () => {
    setMessageA('');
    setMessageB('');
    setDigestResult(null);
    setAvalancheResult(null);
    setError('');
  };

  const activeAlgMeta = SUPPORTED_HASH_ALGORITHMS.find((a) => a.id === selectedAlg);

  return (
    <WorkspaceShell
      algorithm={algorithm}
      onBack={onBack}
      warningText={
        <>
          <strong>One-Way Operation (Not Encryption):</strong> Cryptographic hashing compresses an
          arbitrary message into a fixed-length digest using the browser’s{' '}
          <code>Web Crypto API (crypto.subtle.digest)</code>. Hashing uses <strong>no key</strong> and{' '}
          <strong>cannot be decrypted</strong>.
        </>
      }
    >
      <section className="panel">
        <div className="panel-title-row">
          <h2>Interactive Hashing Workspace</h2>
          <div className="actions-row" style={{ marginTop: 0 }}>
            <div className="segmented" role="group" aria-label="Hashing mode">
              <button
                type="button"
                className={!avalancheMode ? 'active' : ''}
                onClick={() => {
                  setAvalancheMode(false);
                  setAvalancheResult(null);
                }}
              >
                Single Digest
              </button>
              <button
                type="button"
                className={avalancheMode ? 'active' : ''}
                onClick={() => {
                  setAvalancheMode(true);
                  setDigestResult(null);
                }}
              >
                Avalanche Comparison
              </button>
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleLoadExample}>
              Load Lecture Example (&quot;Hello Bob&quot;)
            </button>
          </div>
        </div>

        <div className="field-group">
          <div className="field-label">
            <span>Hash Algorithm (Web Crypto API)</span>
            <span className="field-hint">{activeAlgMeta?.status}</span>
          </div>
          <div className="segmented" role="group" aria-label="Hash algorithm selector">
            {SUPPORTED_HASH_ALGORITHMS.map((alg) => (
              <button
                key={alg.id}
                type="button"
                className={selectedAlg === alg.id ? 'active' : ''}
                onClick={() => setSelectedAlg(alg.id)}
              >
                {alg.name} ({alg.bits}-bit)
              </button>
            ))}
          </div>
          {activeAlgMeta?.deprecated && (
            <div className="banner banner-warning" style={{ marginTop: '0.6rem' }}>
              <AlertIcon size={16} />
              <div className="banner-body">
                <strong>SHA-1 is deprecated:</strong> Practical collision attacks exist. Use{' '}
                <strong>SHA-256</strong> or stronger for security applications.
              </div>
            </div>
          )}
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <label className="field-label" htmlFor="hash-msg-a">
                <span>{avalancheMode ? 'Message A' : 'Input Message'}</span>
                <span className="field-hint">Any UTF-8 text (empty string is also valid)</span>
              </label>
              <textarea
                id="hash-msg-a"
                className="textarea"
                value={messageA}
                onChange={(e) => setMessageA(e.target.value)}
                placeholder="Enter message to hash..."
              />
            </div>

            {avalancheMode && (
              <div className="field-group">
                <label className="field-label" htmlFor="hash-msg-b">
                  <span>Message B (Compare slight change)</span>
                </label>
                <textarea
                  id="hash-msg-b"
                  className="textarea"
                  value={messageB}
                  onChange={(e) => setMessageB(e.target.value)}
                  placeholder="Enter modified message..."
                />
              </div>
            )}

            <div className="actions-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleGenerate}
                disabled={loading}
              >
                <span>{loading ? 'Computing...' : avalancheMode ? 'Compare Digests' : 'Generate Hash Digest'}</span>
              </button>
              <button type="button" className="btn btn-ghost" onClick={handleReset}>
                <ResetIcon size={15} />
                <span>Clear / Reset</span>
              </button>
            </div>
          </div>

          <div>
            {!avalancheMode ? (
              <OutputBox
                label={`${selectedAlg} Message Digest (Hex)`}
                value={digestResult?.digestHex ?? ''}
                placeholder="Click 'Generate Hash Digest' to compute..."
                extraMeta={
                  digestResult
                    ? `Input size: ${digestResult.inputByteLength} byte(s) → Fixed output: ${digestResult.outputBits} bits (${digestResult.outputHexLength} hex chars)`
                    : 'No decryption button exists because hashing is strictly one-way.'
                }
              />
            ) : (
              <div>
                <OutputBox
                  label={`Digest A (${selectedAlg})`}
                  value={avalancheResult?.hashA.digestHex ?? ''}
                />
                <OutputBox
                  label={`Digest B (${selectedAlg})`}
                  value={avalancheResult?.hashB.digestHex ?? ''}
                />
                {avalancheResult && (
                  <div className="banner banner-info">
                    <div className="banner-body">
                      <strong>Avalanche Effect:</strong>{' '}
                      <span className="mono">{avalancheResult.differingBits}</span> of{' '}
                      <span className="mono">{avalancheResult.totalBits}</span> bits changed (
                      <strong>{avalancheResult.percentChanged}%</strong>).
                    </div>
                  </div>
                )}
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

      <section className="panel" aria-label="Hashing versus Encryption comparison">
        <div className="panel-title-row">
          <h2>Hashing vs. Encryption (Course Comparison)</h2>
          <span className="tag tag-cyan">Slide Deck 5 Reference</span>
        </div>
        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Feature</th>
                <th>Hashing</th>
                <th>Encryption</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>Main purpose</td>
                <td>Fixed-length digest generation &amp; integrity checking</td>
                <td>Confidentiality</td>
              </tr>
              <tr>
                <td>Input recovery</td>
                <td>One-way — NOT designed to be reversible</td>
                <td>Reversible with the correct key</td>
              </tr>
              <tr>
                <td>Key</td>
                <td>Ordinary hash functions need no key</td>
                <td>Requires a secret or public/private key</td>
              </tr>
              <tr>
                <td>Output</td>
                <td>Fixed-length digest (e.g. 256 bits for SHA-256)</td>
                <td>Ciphertext</td>
              </tr>
              <tr>
                <td>Active-attacker note</td>
                <td>Use HMAC or AES-GCM so an attacker cannot swap both message and hash</td>
                <td>Authenticated encryption (AES-GCM) protects both confidentiality &amp; integrity</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </WorkspaceShell>
  );
}
