import { useEffect, useState } from 'react';
import type { SecurityLevel } from '../shared/types';
import VulnerabilityPractice from './components/VulnerabilityPractice';
import TargetLauncher from './components/TargetLauncher';
import { DVWA_MODULES, DVWA_SIDEBAR_GROUPS, type DvwaModuleId } from './data/dvwaModules';

type TopPage = 'home' | 'targets' | 'instructions' | 'setup' | 'security' | 'about' | 'vulnerability';

function readCookieLevel(): SecurityLevel {
  const match = document.cookie.match(/(?:^|;\s*)vulnlab_level=([^;]+)/);
  const val = match ? decodeURIComponent(match[1]) : 'low';
  if (val === 'medium' || val === 'high' || val === 'impossible') return val;
  return 'low';
}

export default function App() {
  const [topPage, setTopPage] = useState<TopPage>('home');
  const [activeModule, setActiveModule] = useState<DvwaModuleId>('sqli');
  const [securityLevel, setSecurityLevel] = useState<SecurityLevel>(() => readCookieLevel());
  const [setupMessage, setSetupMessage] = useState<string | null>(null);
  const [verifyReport, setVerifyReport] = useState<any>(null);
  const [healthInfo, setHealthInfo] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const loadHealthAndLevel = async () => {
    const [ovRes, healthRes] = await Promise.all([
      fetch('/api/control-panel/overview', { credentials: 'include' }),
      fetch('/api/health'),
    ]);
    if (ovRes.ok) {
      const ov = await ovRes.json();
      if (ov.securityLevel) setSecurityLevel(ov.securityLevel);
    }
    if (healthRes.ok) {
      setHealthInfo(await healthRes.json());
    }
  };

  useEffect(() => {
    loadHealthAndLevel();
  }, []);

  const changeSecurityLevel = async (next: SecurityLevel) => {
    setBusy(true);
    setSetupMessage(null);
    try {
      const res = await fetch('/api/control-panel/security-level', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ level: next }),
      });
      if (res.ok) {
        const data = await res.json();
        setSecurityLevel(data.securityLevel);
        setSetupMessage(`Security level set to ${data.securityLevel}`);
      }
    } finally {
      setBusy(false);
    }
  };

  const resetDatabase = async () => {
    setBusy(true);
    setSetupMessage(null);
    try {
      const res = await fetch('/api/control-panel/reset', {
        method: 'POST',
        credentials: 'include',
      });
      if (res.ok) {
        setSetupMessage('All lab databases and files have been reset to clean initial state.');
        await loadHealthAndLevel();
      }
    } finally {
      setBusy(false);
    }
  };

  const runVerification = async () => {
    setBusy(true);
    setVerifyReport(null);
    try {
      const res = await fetch('/api/control-panel/verify', {
        method: 'POST',
        credentials: 'include',
      });
      if (res.ok) {
        setVerifyReport(await res.json());
      }
    } finally {
      setBusy(false);
    }
  };

  const selectVulnerability = (id: DvwaModuleId) => {
    setActiveModule(id);
    setTopPage('vulnerability');
  };

  const topNavItems: Array<{ id: TopPage; label: string }> = [
    { id: 'home', label: 'Home' },
    { id: 'targets', label: 'Targets' },
    { id: 'instructions', label: 'Instructions' },
    { id: 'setup', label: 'Setup / Reset DB' },
    { id: 'security', label: 'Security' },
    { id: 'about', label: 'About' },
  ];

  return (
    <div className="min-h-screen bg-white text-gray-900 flex flex-col font-sans">
      {/* Classic Horizontal Top Bar */}
      <header className="bg-[#2f2f2f] text-white border-b border-gray-700">
        <div className="max-w-6xl mx-auto px-4 h-10 flex items-center justify-between text-xs">
          <div className="flex items-center gap-6">
            <span className="font-bold tracking-wide text-sm">VulnLab</span>
            <nav className="flex items-center gap-4">
              {topNavItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTopPage(item.id)}
                  className={`cursor-pointer hover:underline ${
                    topPage === item.id ? 'font-bold text-white underline' : 'text-gray-300'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </nav>
          </div>
          <div className="font-mono text-gray-300">
            Security Level: <strong className="text-white uppercase">{securityLevel}</strong>
          </div>
        </div>
      </header>

      {/* Classic 2-Column Layout: Narrow Left Sidebar + Main Content Area */}
      <div className="flex-1 max-w-6xl w-full mx-auto flex flex-col md:flex-row border-x border-gray-300 bg-white">
        {/* Narrow Left Sidebar */}
        <aside className="w-full md:w-56 shrink-0 bg-[#f4f4f4] border-b md:border-b-0 md:border-r border-gray-300 py-2">
          {DVWA_SIDEBAR_GROUPS.map((group) => (
            <div key={group.label} className="mb-2">
              <div className="px-3 py-1 text-[11px] font-bold uppercase text-gray-600 border-b border-gray-300 bg-[#eaeaea]">
                {group.label}
              </div>
              <ul className="text-xs">
                {group.items.map((modId) => {
                  const isSelected = topPage === 'vulnerability' && activeModule === modId;
                  return (
                    <li key={modId}>
                      <button
                        type="button"
                        onClick={() => selectVulnerability(modId)}
                        className={`w-full text-left px-3 py-1.5 cursor-pointer border-l-4 ${
                          isSelected
                            ? 'border-[#2f2f2f] bg-white font-bold text-black'
                            : 'border-transparent text-gray-800 hover:bg-gray-200'
                        }`}
                      >
                        {DVWA_MODULES[modId].title}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </aside>

        {/* Right Main Content Area */}
        <main className="flex-1 p-5 bg-white">
          {topPage === 'home' && (
            <div className="space-y-3 text-xs text-gray-800 max-w-3xl">
              <h1 className="text-xl font-bold text-gray-900">Welcome to VulnLab</h1>
              <p>
                VulnLab teaches web security inside a classic DVWA layout using realistic, interactive
                application scenarios—social media logins, feeds, shopping carts, bank account settings,
                profile picture uploaders, URL previewers, and system diagnostics—instead of abstract forms.
              </p>
              <p>
                Select any vulnerability module from the left sidebar to open its embedded practice
                application. Switch between <strong>Low</strong>, <strong>Medium</strong>,{' '}
                <strong>High</strong>, and <strong>Impossible</strong> security levels at any time to
                observe how defenses change live application behavior.
              </p>
              <div className="border border-gray-300 bg-[#f8f8f8] p-3 space-y-1.5">
                <div>
                  <strong>Active Security Level:</strong>{' '}
                  <span className="uppercase font-mono">{securityLevel}</span>
                </div>
                <div>
                  <strong>Included Labs:</strong> 25 modules covering OWASP Top 10 (2025) &amp; OWASP API
                  Security Top 10 (2023)
                </div>
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => selectVulnerability('sqli')}
                    className="border border-gray-500 bg-gray-100 hover:bg-gray-200 px-3 py-1 text-xs font-medium cursor-pointer"
                  >
                    Start with SQL Injection (VibeSphere Login)
                  </button>
                </div>
              </div>
            </div>
          )}

          {topPage === 'targets' && <TargetLauncher />}

          {topPage === 'instructions' && (
            <div className="space-y-3 text-xs text-gray-800 max-w-3xl">
              <h1 className="text-xl font-bold text-gray-900">Instructions</h1>
              <ol className="list-decimal pl-5 space-y-1.5">
                <li>Select a vulnerability from the left sidebar to launch its realistic fictional app scenario.</li>
                <li>Work through Beginner, Intermediate, and Advanced challenges inside the app.</li>
                <li>Observe server responses in the Live Execution Output panel, DevTools, or Burp Suite.</li>
                <li>Review Root Cause, Impact, Hints, Source Comparison, and Solution directly below each lab.</li>
                <li>Use Security Level <strong>Impossible</strong> to verify how secure code prevents the attack.</li>
              </ol>
            </div>
          )}

          {topPage === 'setup' && (
            <div className="space-y-4 text-xs text-gray-800 max-w-3xl">
              <h1 className="text-xl font-bold text-gray-900">Database Setup &amp; Reset</h1>
              <p>
                The isolated SQLite database ({healthInfo?.dbTables ?? '-'} tables) initializes automatically
                on startup. Click below to restore all accounts, balances, posts, orders, and logs.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={resetDatabase}
                  className="border border-gray-500 bg-gray-100 hover:bg-gray-200 px-3 py-1 text-xs font-medium cursor-pointer"
                >
                  Create / Reset Database
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={runVerification}
                  className="border border-gray-500 bg-gray-100 hover:bg-gray-200 px-3 py-1 text-xs font-medium cursor-pointer"
                >
                  Verify All Modules
                </button>
              </div>
              {setupMessage && (
                <div className="border border-gray-300 bg-[#f8f8f8] p-2 font-mono">{setupMessage}</div>
              )}
              {verifyReport && (
                <pre className="border border-gray-300 bg-[#f8f8f8] p-3 font-mono overflow-x-auto">
                  {JSON.stringify(verifyReport, null, 2)}
                </pre>
              )}
            </div>
          )}

          {topPage === 'security' && (
            <div className="space-y-4 text-xs text-gray-800 max-w-2xl">
              <h1 className="text-xl font-bold text-gray-900">VulnLab Security Level</h1>
              <p>
                Security level is currently: <strong className="uppercase">{securityLevel}</strong>.
              </p>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  changeSecurityLevel(securityLevel);
                }}
                className="border border-gray-300 bg-[#f8f8f8] p-4 space-y-2"
              >
                <label className="block font-semibold">Select Security Level:</label>
                <div className="flex items-center gap-2">
                  <select
                    value={securityLevel}
                    onChange={(e) => changeSecurityLevel(e.target.value as SecurityLevel)}
                    disabled={busy}
                    className="border border-gray-400 bg-white px-2 py-1 text-xs"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="impossible">Impossible</option>
                  </select>
                  <button
                    type="submit"
                    disabled={busy}
                    className="border border-gray-500 bg-gray-100 hover:bg-gray-200 px-3 py-1 text-xs font-medium cursor-pointer"
                  >
                    Submit
                  </button>
                </div>
                <ul className="list-disc pl-5 text-gray-700 space-y-1 pt-2">
                  <li><strong>Low:</strong> Unprotected implementation suitable for beginner exploitation.</li>
                  <li><strong>Medium:</strong> Flawed blocklists or checks suitable for intermediate bypasses.</li>
                  <li><strong>High:</strong> Stronger defenses with subtle edge-case flaws for advanced challenges.</li>
                  <li><strong>Impossible:</strong> Properly engineered secure implementation.</li>
                </ul>
              </form>
              {setupMessage && (
                <div className="border border-gray-300 bg-[#f8f8f8] p-2 font-mono">{setupMessage}</div>
              )}
            </div>
          )}

          {topPage === 'about' && (
            <div className="space-y-3 text-xs text-gray-800 max-w-3xl">
              <h1 className="text-xl font-bold text-gray-900">About VulnLab</h1>
              <p>
                VulnLab combines a classic DVWA training structure with realistic embedded application labs so
                beginners immediately recognize where vulnerabilities occur in everyday web software.
              </p>
              <p>
                All data, filesystems, internal networks, and accounts are 100% synthetic and strictly isolated
                from the host machine.
              </p>
            </div>
          )}

          {topPage === 'vulnerability' && (
            <VulnerabilityPractice
              moduleId={activeModule}
              securityLevel={securityLevel}
              onChangeSecurityLevel={changeSecurityLevel}
              onResetDatabase={resetDatabase}
              busy={busy}
            />
          )}
        </main>
      </div>

      {/* Classic Small Footer */}
      <footer className="border-t border-gray-300 bg-[#f4f4f4] py-2 px-4 text-[11px] text-gray-600">
        <div className="max-w-6xl mx-auto flex items-center justify-between">
          <span>VulnLab · Realistic Application-Based WAPT Labs</span>
          <span>25 Modules · Localhost Isolated Environment</span>
        </div>
      </footer>
    </div>
  );
}
