import { useState } from 'react';

type TargetCardProps = {
  name: string;
  category: string;
  description: string;
  topics: string[];
  port?: number;
  note?: string;
  hostName?: string;
  urlOverride?: string;
};

function TargetCard({ name, category, description, topics, port, note, hostName, urlOverride }: TargetCardProps) {
  const host = window.location.hostname || '127.0.0.1';
  const url = urlOverride || (port ? `http://${hostName || host}:${port}` : undefined);

  return (
    <article className="rounded-lg border border-slate-700 bg-slate-900 p-5 flex flex-col gap-3 shadow-lg">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">{category}</p>
          <h2 className="mt-1 text-xl font-bold text-white">{name}</h2>
        </div>
        <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[10px] font-semibold uppercase tracking-wide text-amber-200">
          Intentionally vulnerable
        </span>
      </div>
      <p className="text-sm leading-6 text-slate-300">{description}</p>
      <div className="flex flex-wrap gap-2">
        {topics.map((topic) => (
          <span key={topic} className="rounded-full bg-slate-800 px-2.5 py-1 text-xs text-slate-300">{topic}</span>
        ))}
      </div>
      <div className="mt-auto border-t border-slate-700 pt-3">
        {url ? (
          <a
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 rounded-md bg-cyan-400 px-4 py-2 text-sm font-bold text-slate-950 hover:bg-cyan-300"
          >
            Launch target <span aria-hidden="true">↗</span>
          </a>
        ) : (
          <div className="text-sm text-amber-200">{note}</div>
        )}
        {url && <p className="mt-2 break-all font-mono text-xs text-slate-500">{url}</p>}
      </div>
    </article>
  );
}

export default function TargetLauncher() {
  const [metasploitableIp, setMetasploitableIp] = useState('');
  const octets = metasploitableIp.trim().split('.');
  const validMetasploitableIp = octets.length === 4 && octets.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
  const metasploitableUrl = validMetasploitableIp ? `http://${metasploitableIp.trim()}` : undefined;

  return (
    <section className="space-y-6">
      <div className="rounded-lg border border-cyan-900 bg-slate-950 p-5">
        <p className="text-xs font-bold uppercase tracking-[0.2em] text-cyan-300">VulnLab target range</p>
        <h1 className="mt-2 text-2xl font-bold text-white">Independent training environments</h1>
        <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-300">
          Launch the original applications in separate services. VulnLab is the launcher and learning hub;
          it does not imitate or replace the target applications.
        </p>
        <p className="mt-3 text-xs leading-5 text-amber-200">
          Private lab only. These targets are deliberately vulnerable. Do not expose their ports to the public
          internet or connect Metasploitable 2 to an untrusted network.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <TargetCard
          name="DVWA"
          category="Classic PHP web application"
          description="Practise the classic web vulnerability modules in a purpose-built PHP application."
          topics={['SQL injection', 'XSS', 'File upload', 'Command injection']}
          port={4280}
        />
        <TargetCard
          name="OWASP Juice Shop"
          category="Modern web application"
          description="A realistic single-page shopping application with a large collection of security challenges."
          topics={['OWASP Top 10', 'Authentication', 'Access control', 'Business logic']}
          port={3001}
        />
        <TargetCard
          name="OWASP WebGoat"
          category="Guided lessons"
          description="Follow structured lessons that explain a vulnerability, let you practise it, and discuss mitigations."
          topics={['Guided practice', 'Injection', 'Sessions', 'Access control']}
          port={8084}
        />
        <TargetCard
          name="OWASP Mutillidae II"
          category="Web security practice"
          description="Explore a deliberately vulnerable PHP application with a broad set of web security exercises. This AMD64-only target runs on the ThinkPad, not the Raspberry Pi."
          topics={['OWASP vulnerabilities', 'PHP', 'Authentication', 'Input handling']}
          port={8083}
          hostName="mutillidae.localhost"
        />
        <TargetCard
          name="Metasploitable 2"
          category="Vulnerable Linux virtual machine"
          description="A separate vulnerable Linux VM for practising network enumeration and service security in an isolated lab."
          topics={['Linux services', 'Network security', 'Service enumeration', 'VM lab']}
          urlOverride={metasploitableUrl}
          note="Enter the VM's isolated host-only IP below to enable its web interface link."
        />
      </div>
      <div className="rounded-lg border border-slate-700 bg-slate-900 p-4">
        <label htmlFor="metasploitable-ip" className="block text-sm font-semibold text-white">Metasploitable 2 host-only IP</label>
        <div className="mt-2 flex flex-col gap-2 sm:flex-row">
          <input
            id="metasploitable-ip"
            inputMode="decimal"
            autoComplete="off"
            value={metasploitableIp}
            onChange={(event) => setMetasploitableIp(event.target.value)}
            placeholder="Example: 192.168.56.101"
            className="min-w-0 flex-1 rounded-md border border-slate-600 bg-slate-950 px-3 py-2 font-mono text-sm text-white placeholder:text-slate-500"
          />
          {metasploitableUrl ? (
            <a href={metasploitableUrl} target="_blank" rel="noopener noreferrer" className="rounded-md bg-cyan-400 px-4 py-2 text-center text-sm font-bold text-slate-950 hover:bg-cyan-300">Open VM web page</a>
          ) : (
            <span className="rounded-md bg-slate-800 px-4 py-2 text-center text-sm text-slate-400">Enter a valid IPv4 address</span>
          )}
        </div>
        <p className="mt-2 text-xs leading-5 text-slate-400">This address is only for the isolated VM network. Do not use a bridged/public-facing adapter.</p>
      </div>
      <p className="text-xs leading-5 text-slate-400">
        Web target links use the same hostname as this VulnLab page. If you access VulnLab through an SSH tunnel,
        forward the target ports as well. Metasploitable 2 is not part of Docker Compose and must be started as a VM.
      </p>
    </section>
  );
}
