import React from 'react';
import { AlertIcon, ArrowLeftIcon } from './Icons.jsx';
import { EducationalPanel } from './EducationalPanel.jsx';

export function WorkspaceShell({
  algorithm,
  onBack,
  warningText = null,
  children,
}) {
  return (
    <div className="workspace-container">
      <div className="workspace-topbar">
        <button type="button" className="btn btn-secondary btn-sm" onClick={onBack}>
          <ArrowLeftIcon size={15} />
          <span>Back to Dashboard</span>
        </button>
        <div className="actions-row" style={{ marginTop: 0 }}>
          <span className={`tag tag-${algorithm.badgeTone}`}>{algorithm.badge}</span>
          <span className="tag">{algorithm.paradigm}</span>
        </div>
      </div>

      <section className="workspace-header-card">
        <h1>{algorithm.name}</h1>
        <p>{algorithm.shortDesc}</p>
      </section>

      {warningText && (
        <div className="banner banner-warning" role="note">
          <AlertIcon size={18} />
          <div className="banner-body">{warningText}</div>
        </div>
      )}

      {children}

      <EducationalPanel education={algorithm.education} />
    </div>
  );
}
