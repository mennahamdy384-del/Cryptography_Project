import React from 'react';
import { ALGORITHMS } from '../../data/educationalContent.js';
import { MoonIcon, ShieldIcon, SunIcon } from '../common/Icons.jsx';

export function Header({ activePage, onNavigate, theme, onToggleTheme }) {
  return (
    <header className="site-header">
      <div className="header-inner">
        <button
          type="button"
          className="brand-button"
          onClick={() => onNavigate('home')}
          aria-label="CipherCore Home"
        >
          <span className="brand-logo">
            <ShieldIcon size={20} />
          </span>
          <span>
            <span className="brand-title">CipherCore</span>
            <span className="brand-subtitle">Computer Security & Cryptography Lab</span>
          </span>
        </button>

        <nav className="header-nav" aria-label="Primary algorithm navigation">
          <button
            type="button"
            className={`nav-pill ${activePage === 'home' ? 'active' : ''}`}
            onClick={() => onNavigate('home')}
          >
            Dashboard
          </button>
          {ALGORITHMS.map((algo) => (
            <button
              key={algo.id}
              type="button"
              className={`nav-pill ${activePage === algo.id ? 'active' : ''}`}
              onClick={() => onNavigate(algo.id)}
            >
              {algo.id === 'hashing' ? 'Hashing' : algo.id.toUpperCase()}
            </button>
          ))}
        </nav>

        <button
          type="button"
          className="theme-toggle"
          onClick={onToggleTheme}
          aria-label={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
        >
          {theme === 'dark' ? <SunIcon size={16} /> : <MoonIcon size={16} />}
          <span>{theme === 'dark' ? 'Light Mode' : 'Dark Mode'}</span>
        </button>
      </div>
    </header>
  );
}
