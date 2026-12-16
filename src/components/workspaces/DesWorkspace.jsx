import React, { useState } from 'react';
import { decryptDes, encryptDes } from '../../crypto/des.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, LockIcon, ResetIcon, UnlockIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

export function DesWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('des');
  const [inputMode, setInputMode] = useState('hex');
  const [keyFormat, setKeyFormat] = useState('hex');
  const [inputText, setInputText] = useState('02468aceeca86420');
  const [keyInput, setKeyInput] = useState('0f1571c947d9e859');
  const [outputText, setOutputText] = useState('');
  const [trace, setTrace] = useState(null);
  const [selectedBlock, setSelectedBlock] = useState(0);
  const [error, setError] = useState('');

  const handleEncrypt = () => {
    setError('');
    try {
      const res = encryptDes(inputText, keyInput, {
        inputFormat: inputMode,
        keyFormat,
      });
      setOutputText(res.resultHex);
      setTrace({ mode: 'encrypt', ...res });
      setSelectedBlock(0);
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleDecrypt = () => {
    setError('');
    try {
      const res = decryptDes(inputText, keyInput, {
        outputFormat: inputMode,
        keyFormat,
      });
      setOutputText(inputMode === 'text' ? res.resultText : res.resultHex);
      setTrace({ mode: 'decrypt', ...res });
      setSelectedBlock(0);
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleLoadExample = () => {
    setInputMode('hex');
    setKeyFormat('hex');
    setInputText('02468aceeca86420');
    setKeyInput('0f1571c947d9e859');
    setOutputText('');
    setTrace(null);
    setError('');
  };

  const handleReset = () => {
    setInputText('');
    setKeyInput('');
    setOutputText('');
    setTrace(null);
    setError('');
  };

  const activeBlockTrace = trace?.blockTraces?.[selectedBlock] || null;

  return (
    <WorkspaceShell
      algorithm={algorithm}
      onBack={onBack}
      warningText={
        <>
          <strong>Security Notice (Obsolete Algorithm):</strong> DES uses a 56-bit effective key and
          64-bit block size, making it vulnerable to brute-force key search. It is implemented here
          strictly for academic demonstration and must <strong>never</strong> be used for real-world
          sensitive data.
        </>
      }
    >
      <section className="panel">
        <div className="panel-title-row">
          <h2>Interactive DES Workspace</h2>
          <div className="actions-row" style={{ marginTop: 0 }}>
            <div className="segmented" role="group" aria-label="DES data encoding">
              <button
                type="button"
                className={inputMode === 'hex' ? 'active' : ''}
                onClick={() => {
                  setInputMode('hex');
                  setTrace(null);
                  setError('');
                }}
              >
                Hex (64-bit Blocks)
              </button>
              <button
                type="button"
                className={inputMode === 'text' ? 'active' : ''}
                onClick={() => {
                  setInputMode('text');
                  setTrace(null);
                  setError('');
                }}
              >
                UTF-8 Text (PKCS#7)
              </button>
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleLoadExample}>
              Load Lecture Example (Table 4.2)
            </button>
          </div>
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <div className="field-label">
                <span>64-Bit Key ({keyFormat === 'hex' ? '16 hex chars' : '8 ASCII/UTF-8 bytes'})</span>
                <div className="segmented">
                  <button
                    type="button"
                    className={keyFormat === 'hex' ? 'active' : ''}
                    onClick={() => setKeyFormat('hex')}
                  >
                    Hex
                  </button>
                  <button
                    type="button"
                    className={keyFormat === 'text' ? 'active' : ''}
                    onClick={() => setKeyFormat('text')}
                  >
                    8-Byte Text
                  </button>
                </div>
              </div>
              <input
                type="text"
                className="input mono"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder={
                  keyFormat === 'hex' ? '16 hex chars (e.g. 0f1571c947d9e859)' : 'Exact 8-byte key'
                }
              />
              <span className="field-hint">
                Every 8th bit is ignored by PC-1, yielding 56 effective key bits. Keys are never silently
                truncated.
              </span>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="des-input">
                <span>
                  {inputMode === 'hex'
                    ? 'Plaintext or Ciphertext (Hex, multiples of 16 chars)'
                    : 'Plaintext (UTF-8) to Encrypt / Hex Ciphertext to Decrypt'}
                </span>
              </label>
              <textarea
                id="des-input"
                className="textarea mono"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder={
                  inputMode === 'hex'
                    ? 'e.g. 02468aceeca86420'
                    : 'Enter UTF-8 text to encrypt, or Hex ciphertext to decrypt...'
                }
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
              <button type="button" className="btn btn-ghost" onClick={handleReset}>
                <ResetIcon size={15} />
                <span>Clear / Reset</span>
              </button>
            </div>
          </div>

          <div>
            <OutputBox
              label={trace?.mode === 'decrypt' && inputMode === 'text' ? 'Decrypted Text' : 'Output (Hex)'}
              value={outputText}
              mono={!(trace?.mode === 'decrypt' && inputMode === 'text')}
              extraMeta={
                trace
                  ? `Processed ${trace.blockCount} block(s) of 64 bits${
                      trace.paddingApplied ? ' with explicit PKCS#7 padding' : ''
                    }.`
                  : null
              }
            />

            <div className="banner banner-info">
              <div className="banner-body">
                <strong>Encoding &amp; Padding Rule:</strong> In <strong>Hex mode</strong>, input must
                be an exact multiple of 64 bits (16 hex chars) with zero silent padding. In{' '}
                <strong>UTF-8 Text mode</strong>, encryption pads data with PKCS#7 (1–8 bytes) and
                outputs Hex ciphertext; decryption expects Hex ciphertext and unpads back to UTF-8.
              </div>
            </div>
          </div>
        </div>

        {error && (
          <div className="banner banner-error" style={{ marginTop: '1rem' }} role="alert">
            <AlertIcon size={18} />
            <div className="banner-body">{error}</div>
          </div>
        )}
      </section>

      {activeBlockTrace && (
        <section className="panel" aria-label="DES 16-round Feistel visualization">
          <div className="panel-title-row">
            <h2>16-Round Feistel Stage Progression</h2>
            {trace.blockCount > 1 && (
              <div className="segmented">
                {trace.blockTraces.map((blk, idx) => (
                  <button
                    key={blk.blockIndex}
                    type="button"
                    className={selectedBlock === idx ? 'active' : ''}
                    onClick={() => setSelectedBlock(idx)}
                  >
                    Block {blk.blockIndex}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="intro-grid" style={{ marginBottom: '1rem', marginTop: 0 }}>
            <div className="intro-pillar">
              <h3>Key Schedule (PC-1)</h3>
              <p className="mono">{trace.pc1Hex}</p>
            </div>
            <div className="intro-pillar">
              <h3>After Initial Permutation (IP)</h3>
              <p className="mono">
                L₀ = {activeBlockTrace.ipLeftHex} | R₀ = {activeBlockTrace.ipRightHex}
              </p>
            </div>
            <div className="intro-pillar">
              <h3>After 32-Bit Swap &amp; IP⁻¹</h3>
              <p className="mono">{activeBlockTrace.outputHex}</p>
            </div>
          </div>

          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Round</th>
                  <th>Subkey (6-bit hex groups)</th>
                  <th>E(R)</th>
                  <th>S-Box Out</th>
                  <th>P(S)</th>
                  <th>Lᵢ</th>
                  <th>Rᵢ</th>
                </tr>
              </thead>
              <tbody>
                {activeBlockTrace.rounds.map((r) => (
                  <tr key={r.round}>
                    <td>
                      {r.round} (K{r.keyIndex})
                    </td>
                    <td className="mono">{r.roundKeySixBit}</td>
                    <td className="mono">{r.expandedHex}</td>
                    <td className="mono">{r.sboxHex}</td>
                    <td className="mono">{r.pHex}</td>
                    <td className="mono">{r.leftHex}</td>
                    <td className="mono" style={{ color: 'var(--accent-cyan)' }}>
                      {r.rightHex}
                    </td>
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
