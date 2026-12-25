"use client";

import { useState, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { Button } from "@/components/ui/button";
import { getApiBase, getAuthHeaders, getStoredToken } from "@/lib/api";
import { Globe, Terminal, Send, Check, Copy, X, Radio, ShieldAlert } from "lucide-react";

interface HostInfo {
  hostname: string;
  lan_ips: Array<{ name: string; ip: string; type: string }>;
  primary_ip: string;
  backend_port: number;
  honeypot_port: number;
  honeypot_host: string;
  research_mode: boolean;
}

const ATTACK_TYPES = [
  { key: "port_scan", label: "Port Scan (Reconnaissance / T1046)", port: 80, proto: "tcp", service: "private" },
  { key: "syn_flood", label: "SYN Flood DoS (T1498)", port: 80, proto: "tcp", service: "http" },
  { key: "brute_force", label: "SSH Brute Force (14 Failed Logins / T1110)", port: 22, proto: "tcp", service: "ssh" },
  { key: "exfiltration", label: "Data Exfiltration (185 KB Upload / T1041)", port: 20, proto: "tcp", service: "ftp_data" },
  { key: "privilege_escalation", label: "Root Shell Privilege Escalation (T1068)", port: 23, proto: "tcp", service: "telnet" },
  { key: "c2_beacon", label: "Malware C2 Beaconing (T1071)", port: 443, proto: "tcp", service: "http" },
];

export function ExternalAttackModal({
  open,
  onClose,
  onIngested,
  honeypotRunning,
  liveCaptureRunning,
}: {
  open: boolean;
  onClose: () => void;
  onIngested?: () => void;
  honeypotRunning?: boolean;
  liveCaptureRunning?: boolean;
}) {
  const [hostInfo, setHostInfo] = useState<HostInfo | null>(null);
  const [srcIp, setSrcIp] = useState("185.220.101.5");
  const [attackType, setAttackType] = useState("port_scan");
  const [description, setDescription] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [tab, setTab] = useState<"simulate" | "other-devices">("simulate");

  useEffect(() => {
    if (!open) return;
    fetch(`${getApiBase()}/network/host-info`, { headers: getAuthHeaders() })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setHostInfo(d);
      })
      .catch(() => {});
  }, [open]);

  if (!open) return null;

  const targetIp = hostInfo?.primary_ip || "YOUR_LAN_IP";
  const tokenSnippet = getStoredToken() || "YOUR_JWT_TOKEN";

  const selectedPreset = ATTACK_TYPES.find((a) => a.key === attackType) || ATTACK_TYPES[0];

  const copyCmd = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setFeedback(null);
    try {
      const res = await fetch(`${getApiBase()}/alerts/ingest`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...getAuthHeaders(),
        },
        body: JSON.stringify({
          src_ip: srcIp.trim() || "185.220.101.5",
          dst_ip: targetIp,
          dst_port: selectedPreset.port,
          proto: selectedPreset.proto,
          service: selectedPreset.service,
          attack_type: attackType,
          description: description.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFeedback({ ok: false, msg: data.detail || "Ingestion failed." });
      } else {
        setFeedback({
          ok: true,
          msg: `Alert triaged [${data.event_id}] — Severity: ${data.severity}, Risk: ${data.risk_score}/100 (${data.risk_classification}). Added to Live Feed!`,
        });
        onIngested?.();
      }
    } catch (err: unknown) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "Network error" });
    } finally {
      setSubmitting(false);
    }
  };

  const curlWebhookCmd = `curl -X POST http://${targetIp}:8000/alerts/ingest \\
  -H "Authorization: Bearer ${tokenSnippet}" \\
  -H "Content-Type: application/json" \\
  -d '{"src_ip":"192.168.1.99","dst_port":${selectedPreset.port},"attack_type":"${attackType}","description":"External probe from remote device"}'`;

  const honeypotCmd = `# Run from another Windows/Linux/Mac device on the same Wi-Fi/LAN:\nnc ${targetIp} ${hostInfo?.honeypot_port ?? 8899}\n# Or curl:\ncurl http://${targetIp}:${hostInfo?.honeypot_port ?? 8899}/admin-login`;

  const nmapCmd = `# Run after clicking "Start Live Sniffer" on your Wi-Fi/Ethernet adapter:\nnmap -sS -Pn -p 21,22,23,80,443,3389,8080 ${targetIp}\n# Or fast PowerShell TCP port probe loop from another Windows PC:\n21,22,23,80,443,8000 | % { Test-NetConnection ${targetIp} -Port $_ -WarningAction SilentlyContinue }`;

  return (
    <AnimatePresence>
      <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/60 backdrop-blur-sm">
        <motion.div
          initial={{ opacity: 0, scale: 0.96, y: 12 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.96, y: 12 }}
          className="relative w-full max-w-3xl max-h-[88vh] flex flex-col rounded-2xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] shadow-2xl overflow-hidden"
        >
          {/* Header */}
          <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-700 bg-gradient-to-r from-indigo-50 dark:from-indigo-950/40 to-cyan-50/40 dark:to-[#111827]">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-indigo-100 dark:bg-indigo-900/60 border border-indigo-200 dark:border-indigo-700 flex items-center justify-center text-indigo-600 dark:text-indigo-300">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-slate-900 dark:text-white">
                  External Threat Ingestion &amp; Attack Simulation
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Test alerts from other devices, remote IP addresses, or simulate attacks into the live AI pipeline
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Host LAN IP Pill Bar */}
          <div className="px-6 py-2.5 bg-slate-50 dark:bg-slate-900/60 border-b border-slate-200 dark:border-slate-800 flex items-center flex-wrap gap-2 text-xs">
            <span className="font-semibold text-slate-600 dark:text-slate-300 flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 text-emerald-500" />
              This Sensor&apos;s LAN IP:
            </span>
            {hostInfo?.lan_ips?.length ? (
              hostInfo.lan_ips.map((item) => (
                <code
                  key={item.ip}
                  className="px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 font-mono font-bold"
                >
                  {item.ip} ({item.name})
                </code>
              ))
            ) : (
              <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-slate-600 dark:text-slate-300">
                {targetIp}
              </code>
            )}
            <span className="ml-auto flex items-center gap-2 text-[0.7rem]">
              <span className={`px-2 py-0.5 rounded-full font-semibold ${honeypotRunning ? "bg-fuchsia-100 text-fuchsia-700 dark:bg-fuchsia-950/50 dark:text-fuchsia-300" : "bg-slate-200/70 text-slate-500 dark:bg-slate-800"}`}>
                Honeypot :{hostInfo?.honeypot_port ?? 8899} {honeypotRunning ? "ON" : "OFF"}
              </span>
              <span className={`px-2 py-0.5 rounded-full font-semibold ${liveCaptureRunning ? "bg-teal-100 text-teal-700 dark:bg-teal-950/50 dark:text-teal-300" : "bg-slate-200/70 text-slate-500 dark:bg-slate-800"}`}>
                Sniffer {liveCaptureRunning ? "ON" : "OFF"}
              </span>
            </span>
          </div>

          {/* Mode Tabs */}
          <div className="px-6 pt-3 flex gap-2 border-b border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setTab("simulate")}
              className={`pb-2.5 px-3 text-xs font-bold border-b-2 transition-colors cursor-pointer flex items-center gap-1.5 ${
                tab === "simulate"
                  ? "border-indigo-600 text-indigo-600 dark:text-indigo-400"
                  : "border-transparent text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
              }`}
            >
              <Send className="w-3.5 h-3.5" />
              Instant Threat Simulator (Custom IP)
            </button>
            <button
              type="button"
              onClick={() => setTab("other-devices")}
              className={`pb-2.5 px-3 text-xs font-bold border-b-2 transition-colors cursor-pointer flex items-center gap-1.5 ${
                tab === "other-devices"
                  ? "border-indigo-600 text-indigo-600 dark:text-indigo-400"
                  : "border-transparent text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              Attack Commands From Other Devices / IPs
            </button>
          </div>

          {/* Body */}
          <div className="p-6 overflow-y-auto space-y-4 text-xs">
            {tab === "simulate" ? (
              <form onSubmit={handleSimulate} className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block font-semibold text-slate-700 dark:text-slate-200 mb-1.5">
                      Attacker Source IP Address
                    </label>
                    <input
                      type="text"
                      value={srcIp}
                      onChange={(e) => setSrcIp(e.target.value)}
                      placeholder="e.g. 185.220.101.5 or 192.168.1.50"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white font-mono"
                    />
                    <div className="flex flex-wrap gap-1.5 mt-1.5">
                      {[
                        { label: "Tor Exit IP", ip: "185.220.101.5" },
                        { label: "Scanme Test IP", ip: "45.33.32.156" },
                        { label: "LAN Attacker", ip: "192.168.1.105" },
                      ].map((chip) => (
                        <button
                          key={chip.ip}
                          type="button"
                          onClick={() => setSrcIp(chip.ip)}
                          className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 hover:bg-indigo-50 dark:hover:bg-indigo-950/60 text-[0.65rem] text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 cursor-pointer"
                        >
                          {chip.label} ({chip.ip})
                        </button>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label className="block font-semibold text-slate-700 dark:text-slate-200 mb-1.5">
                      Attack Scenario Preset
                    </label>
                    <select
                      value={attackType}
                      onChange={(e) => setAttackType(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white"
                    >
                      {ATTACK_TYPES.map((a) => (
                        <option key={a.key} value={a.key}>
                          {a.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div>
                  <label className="block font-semibold text-slate-700 dark:text-slate-200 mb-1.5">
                    Optional Custom Alert Note / Signature
                  </label>
                  <input
                    type="text"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="e.g. Nmap stealth SYN scan detected from external workstation"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-white"
                  />
                </div>

                {feedback && (
                  <div
                    className={`p-3 rounded-xl border font-medium ${
                      feedback.ok
                        ? "bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800"
                        : "bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 border-red-200 dark:border-red-800"
                    }`}
                  >
                    {feedback.msg}
                  </div>
                )}

                <div className="flex items-center justify-between pt-2">
                  <span className="text-[0.7rem] text-slate-400">
                    Runs XGBoost + YARA + AI Triage + Real GeoIP/AbuseIPDB + Risk Score → WebSocket
                  </span>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={submitting}
                    className="bg-indigo-600 hover:bg-indigo-700 text-white gap-1.5"
                  >
                    <Send className="w-3.5 h-3.5" />
                    {submitting ? "Triaging Threat…" : "Send Threat to Pipeline"}
                  </Button>
                </div>
              </form>
            ) : (
              <div className="space-y-4">
                <div className="p-3.5 rounded-xl border border-fuchsia-200 dark:border-fuchsia-900/60 bg-fuchsia-50/40 dark:bg-fuchsia-950/20">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-bold text-fuchsia-800 dark:text-fuchsia-300 flex items-center gap-1.5">
                      <span>🍯 Method 1: Honeypot Probe from Another Device (Port {hostInfo?.honeypot_port ?? 8899})</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => copyCmd("hp", honeypotCmd)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-[0.65rem] cursor-pointer"
                    >
                      {copiedId === "hp" ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                      {copiedId === "hp" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <p className="text-slate-600 dark:text-slate-300 mb-2">
                    Start the Honeypot first (Research Mode). It binds to <code className="px-1 rounded bg-white dark:bg-slate-800">0.0.0.0:8899</code>, capturing real peer IP connections from any phone/PC on your Wi-Fi.
                  </p>
                  <pre className="p-2.5 rounded-lg bg-slate-900 text-slate-100 font-mono text-[0.7rem] overflow-x-auto">{honeypotCmd}</pre>
                </div>

                <div className="p-3.5 rounded-xl border border-teal-200 dark:border-teal-900/60 bg-teal-50/40 dark:bg-teal-950/20">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-bold text-teal-800 dark:text-teal-300 flex items-center gap-1.5">
                      <span>📡 Method 2: Real Network Scan Captured by Live Sniffer</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => copyCmd("nmap", nmapCmd)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-[0.65rem] cursor-pointer"
                    >
                      {copiedId === "nmap" ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                      {copiedId === "nmap" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <p className="text-slate-600 dark:text-slate-300 mb-2">
                    Click <strong>Start Live Sniffer</strong> on your active Wi-Fi/Ethernet adapter, then scan this machine&apos;s IP from another computer or Kali/Termux device:
                  </p>
                  <pre className="p-2.5 rounded-lg bg-slate-900 text-slate-100 font-mono text-[0.7rem] overflow-x-auto">{nmapCmd}</pre>
                </div>

                <div className="p-3.5 rounded-xl border border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/40 dark:bg-indigo-950/20">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-bold text-indigo-800 dark:text-indigo-300 flex items-center gap-1.5">
                      <Globe className="w-3.5 h-3.5" />
                      Method 3: Push Alert via REST API From Any Remote Host
                    </span>
                    <button
                      type="button"
                      onClick={() => copyCmd("curl", curlWebhookCmd)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-[0.65rem] cursor-pointer"
                    >
                      {copiedId === "curl" ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                      {copiedId === "curl" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <p className="text-slate-600 dark:text-slate-300 mb-2">
                    Ensure backend runs on <code className="px-1 rounded bg-white dark:bg-slate-800">--host 0.0.0.0</code> and port 8000/8899 is allowed in Windows Firewall, then send JSON telemetry from any external script or SIEM:
                  </p>
                  <pre className="p-2.5 rounded-lg bg-slate-900 text-slate-100 font-mono text-[0.68rem] overflow-x-auto whitespace-pre-wrap">{curlWebhookCmd}</pre>
                </div>
              </div>
            )}
          </div>
        </motion.div>
      </div>
    </AnimatePresence>
  );
}

