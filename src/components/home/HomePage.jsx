import React from 'react';
import { ALGORITHMS, CATEGORIES } from '../../data/educationalContent.js';

export function HomePage({ onSelectAlgorithm }) {
  return (
    <div>
      <section className="hero-card">
        <div className="hero-badge">Interactive Cryptography &amp; Security Lab</div>
        <h1 className="hero-title">
          Explore Classical Ciphers, Modern Block Ciphers, RSA &amp; Hashing in Real Time
        </h1>
        <p className="hero-lead">
          <strong>CipherCore</strong> is a client-side educational platform built for Computer
          Security and Cryptography. Select any of the seven core topics below to encrypt, decrypt,
          compute digests, validate keys, and inspect step-by-step mathematical transformations
          grounded in your course material—with zero accounts and zero external data transmission.
        </p>

        <div className="intro-grid">
          <div className="intro-pillar">
            <h3>Confidentiality (Symmetric &amp; Asymmetric)</h3>
            <p>
              Protects information from unauthorized interception using shared secret keys
              (Classical, DES, AES) or mathematically linked public/private key pairs (RSA).
            </p>
          </div>
          <div className="intro-pillar">
            <h3>Substitution, Diffusion &amp; Confusion</h3>
            <p>
              Trace how classical letter shifts evolved into polygraphic grids, modular matrices,
              Feistel rounds, and GF(2⁸) byte transformations.
            </p>
          </div>
          <div className="intro-pillar">
            <h3>Integrity via One-Way Hashing</h3>
            <p>
              Hash functions map arbitrary messages to fixed-length digests without a key or
              decryption—demonstrating preimage resistance and the avalanche effect.
            </p>
          </div>
        </div>
      </section>

      {CATEGORIES.map((category) => {
        const items = ALGORITHMS.filter((algo) => algo.category === category.id);
        return (
          <section key={category.id} className="category-section" aria-label={category.title}>
            <div className="category-header">
              <h2>{category.title}</h2>
              <span>{category.subtitle}</span>
            </div>

            <div className="cards-grid">
              {items.map((algo) => (
                <article key={algo.id} className="algo-card">
                  <div>
                    <div className="algo-card-top">
                      <span className={`tag tag-${algo.badgeTone}`}>{algo.badge}</span>
                      <span className="tag">{algo.paradigm}</span>
                    </div>
                    <h3>{algo.name}</h3>
                    <p>{algo.shortDesc}</p>
                    <div className="algo-meta">
                      <strong>Key / Parameter:</strong> {algo.keySummary}
                    </div>
                  </div>

                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => onSelectAlgorithm(algo.id)}
                  >
                    Open {algo.id === 'hashing' ? 'Hashing Lab' : 'Workspace'}
                  </button>
                </article>
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}
