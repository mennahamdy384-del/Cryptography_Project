import React, { useState } from 'react';
import { CheckIcon, CopyIcon } from './Icons.jsx';

export function OutputBox({
  label = 'Output',
  value,
  placeholder = 'Result will appear here...',
  mono = true,
  extraMeta = null,
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback for non-secure contexts if clipboard API is restricted
      const el = document.createElement('textarea');
      el.value = value;
      document.body.appendChild(el);
      el.select();
      document.execCommand('copy');
      document.body.removeChild(el);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <div className="field-group">
      <div className="field-label">
        <span>{label}</span>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={handleCopy}
          disabled={!value}
        >
          {copied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
          <span>{copied ? 'Copied' : 'Copy Output'}</span>
        </button>
      </div>
      <textarea
        className={`textarea ${mono ? 'mono' : ''}`}
        value={value}
        readOnly
        placeholder={placeholder}
        aria-label={label}
      />
      {extraMeta && <div className="field-hint">{extraMeta}</div>}
    </div>
  );
}
