import React from 'react';

export function EducationalPanel({ education }) {
  return (
    <section className="panel" aria-label="Educational Reference">
      <div className="panel-title-row">
        <h2>Academic Reference &amp; Theory</h2>
        <span className="tag">Lecture-Grounded Notes</span>
      </div>

      <div className="edu-grid">
        <div className="edu-block">
          <h3>What Is This Algorithm?</h3>
          <p>{education.whatIs}</p>
        </div>

        <div className="edu-block">
          <h3>How Does It Work?</h3>
          <p>{education.howItWorks}</p>
        </div>

        <div className="edu-block">
          <h3>Key Type &amp; Classification</h3>
          <p>
            <strong>Key:</strong> {education.keyType}
          </p>
          <p style={{ marginTop: '0.5rem' }}>
            <strong>Model:</strong> {education.symmetry}
          </p>
        </div>

        <div className="edu-block">
          <h3>Main Steps</h3>
          <ul>
            {education.steps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ul>
        </div>

        <div className="edu-block">
          <h3>Limitations &amp; Security Notes</h3>
          <ul>
            {education.limitations.map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
        </div>

        <div className="edu-block">
          <h3>Practical Lecture Example</h3>
          <p>{education.example}</p>
        </div>
      </div>
    </section>
  );
}
