import React, { useState } from 'react';
import { AES_PARAMETERS, decryptAes, encryptAes } from '../../crypto/aes.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, LockIcon, ResetIcon, UnlockIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

const DEFAULT_KEYS_HEX = {
  128: '0f1571c947d9e8590cb7add6af7f6798',
  192: '000102030405060708090a0b0c0d0e0f1011121314151617',
  256: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
};

function StateGrid({ title, matrix }) {
  if (!matrix) return null;
  return (
    <div className="trace-item">
      <div className="trace-item-header">
        <span>{title}</span>
      </div>
      <div className="matrix-4x4">
        {matrix.flat().map((byteHex, idx) => (
          <div key={idx} className="matrix-cell">
            {byteHex}
          </div>
        ))}
      </div>
    </div>
  );
}

export function AesWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('aes');
  const [keyBits, setKeyBits] = useState(128);
  const [inputMode, setInputMode] = useState('hex');
  const [keyFormat, setKeyFormat] = useState('hex');
  const [inputText, setInputText] = useState('0123456789abcdeffedcba9876543210');
  const [keyInput, setKeyInput] = useState(DEFAULT_KEYS_HEX[128]);
  const [outputText, setOutputText] = useState('');
  const [trace, setTrace] = useState(null);
  const [selectedRound, setSelectedRound] = useState(1);
  const [error, setError] = useState('');

  const handleKeyBitsChange = (bits) => {
    setKeyBits(bits);
    if (keyFormat === 'hex') {
      setKeyInput(DEFAULT_KEYS_HEX[bits]);
    }
    setTrace(null);
    setError('');
  };

  const handleEncrypt = () => {
    setError('');
    try {
      const res = encryptAes(inputText, keyInput, {
        keyBits,
        inputFormat: inputMode,
        keyFormat,
      });
      setOutputText(res.resultHex);
      setTrace({ mode: 'encrypt', ...res });
      setSelectedRound(1);
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleDecrypt = () => {
    setError('');
    try {
      const res = decryptAes(inputText, keyInput, {
        keyBits,
        outputFormat: inputMode,
        keyFormat,
      });
      setOutputText(inputMode === 'text' ? res.resultText : res.resultHex);
      setTrace({ mode: 'decrypt', ...res });
      setSelectedRound(1);
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleLoadExample = () => {
    setKeyBits(128);
    setInputMode('hex');
    setKeyFormat('hex');
    setInputText('0123456789abcdeffedcba9876543210');
    setKeyInput(DEFAULT_KEYS_HEX[128]);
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

  const params = AES_PARAMETERS[keyBits];
  const block0 = trace?.blockTraces?.[0] || null;
  const activeRoundObj = block0?.rounds?.[selectedRound] || block0?.rounds?.[0] || null;

  return (
    <WorkspaceShell algorithm={algorithm} onBack={onBack}>
      <section className="panel">
        <div className="panel-title-row">
          <h2>Interactive AES Workspace</h2>
          <div className="actions-row" style={{ marginTop: 0 }}>
            <div className="segmented" role="group" aria-label="AES key size">
              {[128, 192, 256].map((bits) => (
                <button
                  key={bits}
                  type="button"
                  className={keyBits === bits ? 'active' : ''}
                  onClick={() => handleKeyBitsChange(bits)}
                >
                  AES-{bits} ({AES_PARAMETERS[bits].nr} Rounds)
                </button>
              ))}
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleLoadExample}>
              Load Lecture Example (Table 6.4)
            </button>
          </div>
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <div className="field-label">
                <span>
                  AES-{keyBits} Key (
                  {keyFormat === 'hex' ? `${params.keyBytes * 2} hex chars` : `${params.keyBytes} bytes`})
                </span>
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
                    Text
                  </button>
                </div>
              </div>
              <input
                type="text"
                className="input mono"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
              />
              <span className="field-hint">
                Expanded Key: {params.expandedWords} words ({params.expandedWords * 4} bytes) across{' '}
                {params.nr} rounds.
              </span>
            </div>

            <div className="field-group">
              <div className="field-label">
                <span>
                  {inputMode === 'hex'
                    ? 'Plaintext / Ciphertext (Hex, multiples of 32 chars)'
                    : 'Plaintext (UTF-8) to Encrypt / Hex Ciphertext to Decrypt'}
                </span>
                <div className="segmented">
                  <button
                    type="button"
                    className={inputMode === 'hex' ? 'active' : ''}
                    onClick={() => {
                      setInputMode('hex');
                      setTrace(null);
                    }}
                  >
                    Hex Blocks
                  </button>
                  <button
                    type="button"
                    className={inputMode === 'text' ? 'active' : ''}
                    onClick={() => {
                      setInputMode('text');
                      setTrace(null);
                    }}
                  >
                    UTF-8 Text
                  </button>
                </div>
              </div>
              <textarea
                className="textarea mono"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="e.g. 0123456789abcdeffedcba9876543210"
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
                  ? `AES-${trace.keyBits} • ${trace.roundsCount} rounds • ${trace.blockCount} block(s)${
                      trace.paddingApplied ? ' (PKCS#7 padded)' : ''
                    }`
                  : null
              }
            />

            <div className="banner banner-info">
              <div className="banner-body">
                <strong>AES Final Round Rule:</strong> Rounds 1 to {params.nr - 1} run all four
                transformations (<code>SubBytes → ShiftRows → MixColumns → AddRoundKey</code>), while
                Round {params.nr} intentionally omits <code>MixColumns</code>.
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

      {block0 && activeRoundObj && (
        <section className="panel" aria-label="AES State matrix round inspector">
          <div className="panel-title-row">
            <h2>Block 1 — 4×4 State Matrix Transformations</h2>
            <span className="tag tag-blue">{activeRoundObj.label}</span>
          </div>

          <div className="segmented" style={{ marginBottom: '1rem' }} role="tablist">
            {block0.rounds.map((r, idx) => (
              <button
                key={idx}
                type="button"
                className={selectedRound === idx ? 'active' : ''}
                onClick={() => setSelectedRound(idx)}
              >
                R{r.round}
              </button>
            ))}
          </div>

          <div className="field-hint" style={{ marginBottom: '1rem' }}>
            Round Key: <span className="mono">{activeRoundObj.roundKeyHex}</span> | State at Round End:{' '}
            <span className="mono" style={{ color: 'var(--accent-cyan)' }}>
              {activeRoundObj.hexAfterRound}
            </span>
          </div>

          <div className="edu-grid">
            <StateGrid title="Start of Round" matrix={activeRoundObj.startMatrix} />
            {trace.mode === 'encrypt' ? (
              <>
                <StateGrid title="After SubBytes" matrix={activeRoundObj.afterSubBytes} />
                <StateGrid title="After ShiftRows" matrix={activeRoundObj.afterShiftRows} />
                <StateGrid title="After MixColumns" matrix={activeRoundObj.afterMixColumns} />
              </>
            ) : (
              <>
                <StateGrid title="After InvShiftRows" matrix={activeRoundObj.afterInvShiftRows} />
                <StateGrid title="After InvSubBytes" matrix={activeRoundObj.afterInvSubBytes} />
              </>
            )}
            <StateGrid title="After AddRoundKey" matrix={activeRoundObj.afterAddRoundKey} />
            {trace.mode === 'decrypt' && (
              <StateGrid title="After InvMixColumns" matrix={activeRoundObj.afterInvMixColumns} />
            )}
          </div>
        </section>
      )}
    </WorkspaceShell>
  );
}
