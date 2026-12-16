import React, { useState } from 'react';
import { bruteForceCaesar, decryptCaesar, encryptCaesar } from '../../crypto/caesar.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, LockIcon, ResetIcon, UnlockIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

export function CaesarWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('caesar');
  const [inputText, setInputText] = useState('meet me after the toga party');
  const [shiftKey, setShiftKey] = useState('3');
  const [outputText, setOutputText] = useState('');
  const [trace, setTrace] = useState(null);
  const [bruteForceList, setBruteForceList] = useState(null);
  const [error, setError] = useState('');

  const handleEncrypt = () => {
    setError('');
    setBruteForceList(null);
    try {
      const res = encryptCaesar(inputText, shiftKey);
      setOutputText(res.result);
      setTrace(res);
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleDecrypt = () => {
    setError('');
    setBruteForceList(null);
    try {
      const res = decryptCaesar(inputText, shiftKey);
      setOutputText(res.result);
      setTrace(res);
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleBruteForce = () => {
    setError('');
    try {
      const candidates = bruteForceCaesar(inputText);
      setBruteForceList(candidates);
    } catch (err) {
      setError(err.message);
      setBruteForceList(null);
    }
  };

  const handleLoadExample = () => {
    setInputText('meet me after the toga party');
    setShiftKey('3');
    setOutputText('');
    setTrace(null);
    setBruteForceList(null);
    setError('');
  };

  const handleReset = () => {
    setInputText('');
    setShiftKey('3');
    setOutputText('');
    setTrace(null);
    setBruteForceList(null);
    setError('');
  };

  return (
    <WorkspaceShell algorithm={algorithm} onBack={onBack}>
      <section className="panel">
        <div className="panel-title-row">
          <h2>Interactive Caesar Workspace</h2>
          <button type="button" className="btn btn-ghost btn-sm" onClick={handleLoadExample}>
            Load Lecture Example (K = 3)
          </button>
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <label className="field-label" htmlFor="caesar-input">
                <span>Plaintext / Ciphertext</span>
                <span className="field-hint">Case, spaces &amp; punctuation preserved</span>
              </label>
              <textarea
                id="caesar-input"
                className="textarea"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="Enter English text to encrypt or decrypt..."
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="caesar-key">
                <span>Shift Key K</span>
                <span className="field-hint">Integer 1 to 25</span>
              </label>
              <input
                id="caesar-key"
                type="number"
                min="1"
                max="25"
                className="input mono"
                value={shiftKey}
                onChange={(e) => setShiftKey(e.target.value)}
              />
            </div>

            <div className="actions-row">
              <button type="button" className="btn btn-primary" onClick={handleEncrypt}>
                <LockIcon size={15} />
                <span>Encrypt</span>
              </button>
              <button type="button" className="btn btn-accent" onClick={handleDecrypt}>
                <UnlockIcon size={15} />
                <span>Decrypt</span>
              </button>
              <button type="button" className="btn btn-secondary" onClick={handleBruteForce}>
                Brute-Force All 25 Shifts
              </button>
              <button type="button" className="btn btn-ghost" onClick={handleReset}>
                <ResetIcon size={15} />
                <span>Clear / Reset</span>
              </button>
            </div>
          </div>

          <div>
            <OutputBox
              label="Ciphertext / Plaintext Output"
              value={outputText}
              mono={false}
              extraMeta={
                trace
                  ? `Formula applied: ${
                      trace.mode === 'encrypt'
                        ? `C = (p + ${trace.key}) mod 26`
                        : `p = (C - ${trace.key}) mod 26`
                    }`
                  : null
              }
            />
          </div>
        </div>

        {error && (
          <div className="banner banner-error" style={{ marginTop: '1rem' }} role="alert">
            <AlertIcon size={18} />
            <div className="banner-body">{error}</div>
          </div>
        )}
      </section>

      {trace && (
        <section className="panel" aria-label="Step-by-step character shift trace">
          <div className="panel-title-row">
            <h2>Step-by-Step Shift Visualization</h2>
            <span className="tag tag-cyan">
              {trace.mode === 'encrypt' ? 'Encryption' : 'Decryption'} • Key K = {trace.key}
            </span>
          </div>
          <div className="char-flow-grid">
            {trace.steps.slice(0, 60).map((step) => (
              <div key={step.index} className="char-chip">
                <div className="chip-top">
                  {step.inputChar === ' ' ? '␣' : step.inputChar}
                  {step.isLetter ? ` (${step.inputVal})` : ''}
                </div>
                <div className="chip-mid">{step.isLetter ? step.formula : 'unchanged'}</div>
                <div className="chip-bot">
                  {step.outputChar === ' ' ? '␣' : step.outputChar}
                  {step.isLetter ? ` (${step.outputVal})` : ''}
                </div>
              </div>
            ))}
          </div>
          {trace.steps.length > 60 && (
            <p className="field-hint" style={{ marginTop: '0.75rem' }}>
              Showing first 60 characters of {trace.steps.length} total characters.
            </p>
          )}
        </section>
      )}

      {bruteForceList && (
        <section className="panel" aria-label="Brute-force cryptanalysis table">
          <div className="panel-title-row">
            <h2>Brute-Force Cryptanalysis (All 25 Keys)</h2>
            <span className="tag tag-gold">Figure 3.3 Demonstration</span>
          </div>
          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Key K</th>
                  <th>Candidate Plaintext</th>
                </tr>
              </thead>
              <tbody>
                {bruteForceList.map((item) => (
                  <tr key={item.key}>
                    <td className="mono">{item.key}</td>
                    <td className="mono">{item.plaintext}</td>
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
