import React, { useMemo, useState } from 'react';
import {
  buildPlayfairMatrix,
  decryptPlayfair,
  encryptPlayfair,
} from '../../crypto/playfair.js';
import { getAlgorithmById } from '../../data/educationalContent.js';
import { AlertIcon, LockIcon, ResetIcon, UnlockIcon } from '../common/Icons.jsx';
import { OutputBox } from '../common/OutputBox.jsx';
import { WorkspaceShell } from '../common/WorkspaceShell.jsx';

export function PlayfairWorkspace({ onBack }) {
  const algorithm = getAlgorithmById('playfair');
  const [inputText, setInputText] = useState('BALLOON');
  const [keyword, setKeyword] = useState('MONARCHY');
  const [outputText, setOutputText] = useState('');
  const [groupedOutput, setGroupedOutput] = useState('');
  const [trace, setTrace] = useState(null);
  const [error, setError] = useState('');

  const liveMatrix = useMemo(() => {
    try {
      return buildPlayfairMatrix(keyword);
    } catch {
      return null;
    }
  }, [keyword]);

  const handleEncrypt = () => {
    setError('');
    try {
      const res = encryptPlayfair(inputText, keyword);
      setOutputText(res.result);
      setGroupedOutput(res.groupedResult);
      setTrace({ mode: 'encrypt', ...res });
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleDecrypt = () => {
    setError('');
    try {
      const res = decryptPlayfair(inputText, keyword);
      setOutputText(res.result);
      setGroupedOutput(res.groupedResult);
      setTrace({ mode: 'decrypt', ...res });
    } catch (err) {
      setError(err.message);
      setTrace(null);
    }
  };

  const handleLoadExample = () => {
    setKeyword('MONARCHY');
    setInputText('BALLOON');
    setOutputText('');
    setGroupedOutput('');
    setTrace(null);
    setError('');
  };

  const handleReset = () => {
    setInputText('');
    setKeyword('MONARCHY');
    setOutputText('');
    setGroupedOutput('');
    setTrace(null);
    setError('');
  };

  return (
    <WorkspaceShell algorithm={algorithm} onBack={onBack}>
      <section className="panel">
        <div className="panel-title-row">
          <h2>Interactive Playfair Workspace</h2>
          <button type="button" className="btn btn-ghost btn-sm" onClick={handleLoadExample}>
            Load Lecture Example (MONARCHY / BALLOON)
          </button>
        </div>

        <div className="workspace-grid">
          <div>
            <div className="field-group">
              <label className="field-label" htmlFor="playfair-key">
                <span>Keyword</span>
                <span className="field-hint">Letters A–Z (I and J share one cell)</span>
              </label>
              <input
                id="playfair-key"
                type="text"
                className="input mono"
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
                placeholder="e.g. MONARCHY"
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="playfair-input">
                <span>Plaintext / Ciphertext</span>
                <span className="field-hint">Non-letters stripped; J mapped to I</span>
              </label>
              <textarea
                id="playfair-input"
                className="textarea"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="Enter text (e.g. BALLOON or IBSUPMNA)..."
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
              label="Output (Raw & Digraph Grouped)"
              value={groupedOutput ? `${outputText}\n(Digraphs: ${groupedOutput})` : outputText}
              extraMeta={
                trace?.mode === 'decrypt'
                  ? 'Note: Filler "X"/"Z" characters remain visible in decrypted digraphs and are interpreted contextually.'
                  : null
              }
            />

            <div className="field-group">
              <div className="field-label">
                <span>Generated 5×5 Key Matrix</span>
                <span className="field-hint">I/J merged</span>
              </div>
              {liveMatrix ? (
                <div className="matrix-5x5" role="grid" aria-label="Playfair 5 by 5 key matrix">
                  {liveMatrix.grid.flat().map((cell, idx) => (
                    <div key={idx} className="matrix-cell">
                      {cell === 'I' ? 'I/J' : cell}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="field-hint">Enter a valid keyword to preview the 5×5 matrix.</div>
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
        <section className="panel" aria-label="Playfair step-by-step digraph trace">
          <div className="panel-title-row">
            <h2>Step-by-Step Digraph Transformation</h2>
            <span className="tag tag-cyan">
              Prepared Pairs: {trace.pairs.join(' ')}
            </span>
          </div>

          {trace.mode === 'encrypt' && (trace.hadDuplicateSplits || trace.hadOddPadding) && (
            <div className="banner banner-info" style={{ marginBottom: '1rem' }}>
              <div className="banner-body">
                <strong>Preprocessing Applied:</strong>{' '}
                {trace.hadDuplicateSplits && 'Duplicate letters in a pair were split using "X" (or "Z" for XX). '}
                {trace.hadOddPadding && 'Odd-length input was padded at the end with "X" (or "Z" if ending in X).'}
              </div>
            </div>
          )}

          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Step</th>
                  <th>Digraph</th>
                  <th>Coordinates</th>
                  <th>Rule Applied</th>
                  <th>Output Pair</th>
                </tr>
              </thead>
              <tbody>
                {trace.steps.map((step, idx) => (
                  <tr key={idx}>
                    <td>{idx + 1}</td>
                    <td className="mono">{step.inputPair}</td>
                    <td className="mono">
                      ({step.coordA.row},{step.coordA.col}) &amp; ({step.coordB.row},{step.coordB.col})
                    </td>
                    <td>{step.rule}</td>
                    <td className="mono" style={{ color: 'var(--accent-cyan)', fontWeight: 700 }}>
                      {step.outputPair}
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
