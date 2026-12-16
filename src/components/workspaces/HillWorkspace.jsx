import React, { useMemo, useState } from 'react';
import {
  analyzeHillKey,
  decryptHill,
  encryptHill,
  keywordToHillMatrix,
  VALID_DETERMINANTS_MOD_26,
} from '../../crypto/hill.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, LockIcon, ResetIcon, UnlockIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

const DEFAULT_2X2 = [
  ['9', '4'],
  ['5', '7'],
];

const DEFAULT_3X3 = [
  ['6', '24', '1'],
  ['13', '16', '10'],
  ['20', '17', '15'],
];

export function HillWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('hill');
  const [size, setSize] = useState(2);
  const [matrixInputs, setMatrixInputs] = useState(DEFAULT_2X2);
  const [keywordHelper, setKeywordHelper] = useState('');
  const [inputText, setInputText] = useState('ACT');
  const [outputText, setOutputText] = useState('');
  const [trace, setTrace] = useState(null);
  const [error, setError] = useState('');

  const keyAnalysis = useMemo(() => {
    try {
      const numeric = matrixInputs.map((row, r) =>
        row.map((v, c) => {
          const trimmed = String(v).trim();
          if (trimmed === '' || !/^-?\d+$/.test(trimmed)) {
            throw new Error(`Matrix entry [${r + 1}, ${c + 1}] must be an integer.`);
          }
          return Number(trimmed);
        })
      );
      return analyzeHillKey(numeric);
    } catch (err) {
      return { isInvertible: false, error: err.message };
    }
  }, [matrixInputs]);

  const handleSizeChange = (newSize) => {
    setSize(newSize);
    setMatrixInputs(newSize === 2 ? DEFAULT_2X2 : DEFAULT_3X3);
    setKeywordHelper('');
    setOutputText('');
    setTrace(null);
    setError('');
  };

  const handleCellChange = (r, c, value) => {
    setMatrixInputs((prev) =>
      prev.map((row, ri) => (ri === r ? row.map((cell, ci) => (ci === c ? value : cell)) : row))
    );
  };

  const handleApplyKeyword = () => {
    setError('');
    try {
      const m = keywordToHillMatrix(keywordHelper, size);
      setMatrixInputs(m.map((row) => row.map((n) => String(n))));
    } catch (err) {
      setError(err.message);
    }
  };

  const parseNumericMatrix = () => {
    return matrixInputs.map((row, r) =>
      row.map((val, c) => {
        if (String(val).trim() === '' || !/^-?\d+$/.test(String(val).trim())) {
          throw new Error(`Matrix entry [${r + 1}, ${c + 1}] must be an integer.`);
        }
        return Number(val);
      })
    );
  };

  const handleEncrypt = () => {
    setError('');
    try {
      const numeric = parseNumericMatrix();
      const res = encryptHill(inputText, numeric);
      setOutputText(res.result);
      setTrace({ mode: 'encrypt', ...res });
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleDecrypt = () => {
    setError('');
    try {
      const numeric = parseNumericMatrix();
      const res = decryptHill(inputText, numeric);
      setOutputText(res.result);
      setTrace({ mode: 'decrypt', ...res });
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleLoadExample = () => {
    setSize(2);
    setMatrixInputs(DEFAULT_2X2);
    setInputText('ACT');
    setOutputText('');
    setTrace(null);
    setError('');
  };

  const handleReset = () => {
    setInputText('');
    setOutputText('');
    setTrace(null);
    setError('');
  };

  return (
    <WorkspaceShell algorithm={algorithm} onBack={onBack}>
      <section className="panel">
        <div className="panel-title-row">
          <h2>Interactive Hill Cipher Workspace</h2>
          <div className="actions-row" style={{ marginTop: 0 }}>
            <div className="segmented" role="group" aria-label="Matrix size selector">
              <button
                type="button"
                className={size === 2 ? 'active' : ''}
                onClick={() => handleSizeChange(2)}
              >
                2×2 Matrix
              </button>
              <button
                type="button"
                className={size === 3 ? 'active' : ''}
                onClick={() => handleSizeChange(3)}
              >
                3×3 Matrix
              </button>
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleLoadExample}>
              Load Lecture Example (2×2 ACT)
            </button>
          </div>
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <div className="field-label">
                <span>Key Matrix K ({size}×{size})</span>
                <span className="field-hint">
                  Valid det(K) mod 26 ∈ {'{' + VALID_DETERMINANTS_MOD_26.join(', ') + '}'}
                </span>
              </div>
              <div className={size === 2 ? 'hill-grid-2' : 'hill-grid-3'}>
                {matrixInputs.map((row, r) =>
                  row.map((val, c) => (
                    <input
                      key={`${r}-${c}`}
                      type="number"
                      className="input"
                      value={val}
                      onChange={(e) => handleCellChange(r, c, e.target.value)}
                      aria-label={`Key matrix row ${r + 1} column ${c + 1}`}
                    />
                  ))
                )}
              </div>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="hill-keyword">
                <span>Optional Keyword Fill ({size * size} letters, A=0…Z=25)</span>
              </label>
              <div className="actions-row" style={{ marginTop: 0 }}>
                <input
                  id="hill-keyword"
                  type="text"
                  className="input mono"
                  style={{ flex: 1, minWidth: '160px' }}
                  value={keywordHelper}
                  onChange={(e) => setKeywordHelper(e.target.value)}
                  placeholder={size === 2 ? 'e.g. HILL' : 'e.g. GYBNQKURP'}
                />
                <button type="button" className="btn btn-secondary btn-sm" onClick={handleApplyKeyword}>
                  Fill Matrix
                </button>
              </div>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="hill-input">
                <span>Plaintext / Ciphertext</span>
                <span className="field-hint">Non-letters stripped; padded with X when encrypting</span>
              </label>
              <textarea
                id="hill-input"
                className="textarea mono"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="Enter English letters (e.g. ACT or IODW)..."
              />
            </div>

            <div className="actions-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleEncrypt}
                disabled={!keyAnalysis.isInvertible}
              >
                <LockIcon size={15} />
                <span>Encrypt</span>
              </button>
              <button
                type="button"
                className="btn btn-accent"
                onClick={handleDecrypt}
                disabled={!keyAnalysis.isInvertible}
              >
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
            <OutputBox label="Output Text" value={outputText} />

            <div className="trace-item">
              <div className="trace-item-header">
                <span>Live Matrix Invertibility Check (mod 26)</span>
                <span className={`tag ${keyAnalysis.isInvertible ? 'tag-cyan' : 'tag-pink'}`}>
                  {keyAnalysis.isInvertible ? 'Invertible (Valid Key)' : 'Not Invertible'}
                </span>
              </div>

              {keyAnalysis.isInvertible ? (
                <div style={{ fontSize: '0.86rem', color: 'var(--text-secondary)' }}>
                  <div>
                    det(K) = <span className="mono">{keyAnalysis.rawDeterminant}</span> ≡{' '}
                    <strong className="mono">{keyAnalysis.determinantMod26}</strong> (mod 26) | gcd(
                    {keyAnalysis.determinantMod26}, 26) = 1
                  </div>
                  <div style={{ marginTop: '0.35rem' }}>
                    Modular inverse det(K)⁻¹ ≡ <strong className="mono">{keyAnalysis.detInverse}</strong>{' '}
                    (mod 26)
                  </div>
                  <div style={{ marginTop: '0.6rem' }}>
                    <strong>Inverse Key Matrix K⁻¹ (mod 26):</strong>
                    <div
                      className="mono"
                      style={{ marginTop: '0.25rem', color: 'var(--accent-cyan)' }}
                    >
                      {keyAnalysis.inverseMatrix.map((row, idx) => (
                        <div key={idx}>[ {row.join('  ')} ]</div>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <div style={{ fontSize: '0.85rem', color: 'var(--status-error)' }}>
                  {keyAnalysis.error}
                </div>
              )}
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

      {trace && (
        <section className="panel" aria-label="Hill Cipher block calculations">
          <div className="panel-title-row">
            <h2>Step-by-Step Matrix Multiplication (mod 26)</h2>
            <span className="tag tag-cyan">
              {trace.mode === 'encrypt'
                ? `Input: ${trace.paddedInput}${trace.paddingAdded ? ` (padded +${trace.paddingAdded} X)` : ''}`
                : `Input: ${trace.cleanedInput}`}
            </span>
          </div>

          <div className="trace-list">
            {trace.steps.map((step) => (
              <div key={step.blockIndex} className="trace-item">
                <div className="trace-item-header">
                  <span>
                    Block {step.blockIndex}: <span className="mono">{step.inputText}</span> = [
                    {step.inputVector.join(', ')}]ᵀ
                  </span>
                  <span className="mono" style={{ color: 'var(--accent-cyan)' }}>
                    → {step.outputText} = [{step.outputVector.join(', ')}]ᵀ
                  </span>
                </div>
                <div className="mono" style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                  {step.rawProducts.map((rowCalc, rIdx) => (
                    <div key={rIdx}>
                      Row {rIdx + 1}: ({rowCalc.terms}) = {rowCalc.sum} ≡ {rowCalc.mod} (mod 26) →{' '}
                      {String.fromCharCode(65 + rowCalc.mod)}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </WorkspaceShell>
  );
}
