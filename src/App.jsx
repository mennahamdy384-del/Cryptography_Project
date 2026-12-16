import React, { useEffect, useState } from 'react';
import { HomePage } from './components/home/HomePage.jsx';
import { Footer } from './components/layout/Footer.jsx';
import { Header } from './components/layout/Header.jsx';
import { AesWorkspace } from './components/workspaces/AesWorkspace.jsx';
import { CaesarWorkspace } from './components/workspaces/CaesarWorkspace.jsx';
import { DesWorkspace } from './components/workspaces/DesWorkspace.jsx';
import { HashingWorkspace } from './components/workspaces/HashingWorkspace.jsx';
import { HillWorkspace } from './components/workspaces/HillWorkspace.jsx';
import { PlayfairWorkspace } from './components/workspaces/PlayfairWorkspace.jsx';
import { RsaWorkspace } from './components/workspaces/RsaWorkspace.jsx';
import { ALGORITHMS } from './data/educationalContent.js';

const VALID_PAGES = new Set(['home', ...ALGORITHMS.map((a) => a.id)]);

function getInitialPage() {
  const hash = window.location.hash.replace(/^#\/?/, '').trim();
  return VALID_PAGES.has(hash) ? hash : 'home';
}

function getInitialTheme() {
  try {
    const saved = localStorage.getItem('ciphercore-theme');
    return saved === 'light' || saved === 'dark' ? saved : 'dark';
  } catch {
    return 'dark';
  }
}

export default function App() {
  const [activePage, setActivePage] = useState(getInitialPage);
  const [theme, setTheme] = useState(getInitialTheme);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem('ciphercore-theme', theme);
    } catch {
      // Ignore storage errors in restricted environments
    }
  }, [theme]);

  useEffect(() => {
    const onHashChange = () => {
      setActivePage(getInitialPage());
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const handleNavigate = (page) => {
    const next = VALID_PAGES.has(page) ? page : 'home';
    setActivePage(next);
    window.location.hash = next === 'home' ? '' : `#/${next}`;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  const renderPage = () => {
    switch (activePage) {
      case 'caesar':
        return <CaesarWorkspace onBack={() => handleNavigate('home')} />;
      case 'playfair':
        return <PlayfairWorkspace onBack={() => handleNavigate('home')} />;
      case 'hill':
        return <HillWorkspace onBack={() => handleNavigate('home')} />;
      case 'des':
        return <DesWorkspace onBack={() => handleNavigate('home')} />;
      case 'aes':
        return <AesWorkspace onBack={() => handleNavigate('home')} />;
      case 'rsa':
        return <RsaWorkspace onBack={() => handleNavigate('home')} />;
      case 'hashing':
        return <HashingWorkspace onBack={() => handleNavigate('home')} />;
      case 'home':
      default:
        return <HomePage onSelectAlgorithm={handleNavigate} />;
    }
  };

  return (
    <div className="app-shell">
      <Header
        activePage={activePage}
        onNavigate={handleNavigate}
        theme={theme}
        onToggleTheme={handleToggleTheme}
      />
      <main className="main-content">{renderPage()}</main>
      <Footer />
    </div>
  );
}
