"use client";

import { useState } from "react";
import { motion } from "framer-motion";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  PieChart,
  Pie,
} from "recharts";
import {
  ShieldAlert,
  Brain,
  Check,
  Search,
  Radio,
  FileCode2,
  Cpu,
  Radar,
} from "lucide-react";

interface DemoScenario {
  id: string;
  label: string;
  badge: string;
  source: string;
  srcIp: string;
  proto: string;
  mlConfidence: number;
  yaraRule: string | null;
  attck: { id: string; name: string };
  severity: "Critical" | "High" | "Medium";
  riskScore: number;
  riskClass: "CRITICAL" | "HIGH" | "MEDIUM";
  signals: { name: string; weight: string; val: number }[];
  triage: string;
  why: string;
  action: string;
}

const DEMO_SCENARIOS: DemoScenario[] = [
  {
    id: "syn",
    label: "SYN Flood DoS",
    badge: "ML + ATT&CK",
    source: "Live Capture",
    srcIp: "185.220.101.5",
    proto: "TCP / http / S0",
    mlConfidence: 99,
    yaraRule: "syn_flood_attempt",
    attck: { id: "T1498", name: "Network Denial of Service" },
    severity: "High",
    riskScore: 76,
    riskClass: "CRITICAL",
    signals: [
      { name: "ML Confidence (30%)", weight: "0.99", val: 30 },
      { name: "IP Reputation (25%)", weight: "82% abuse", val: 21 },
      { name: "YARA Signature (20%)", weight: "high", val: 15 },
      { name: "ATT&CK Danger (15%)", weight: "T1498", val: 5 },
      { name: "Source Provenance (10%)", weight: "Live", val: 6 },
    ],
    triage:
      "A denial-of-service SYN flood attack was detected targeting the web server on port 80. The remote device sent 480 rapid half-open connection attempts without completing handshakes.",
    why:
      "Uncompleted SYN handshakes exhaust server connection tables so legitimate users cannot reach the application.",
    action: "block_ip — Block source IP 185.220.101.5 at edge firewall.",
  },
  {
    id: "brute",
    label: "SSH Brute Force",
    badge: "YARA + AI",
    source: "Suricata IDS",
    srcIp: "45.155.205.92",
    proto: "TCP / ssh / SF",
    mlConfidence: 97,
    yaraRule: "ssh_brute_force",
    attck: { id: "T1110", name: "Brute Force" },
    severity: "Critical",
    riskScore: 88,
    riskClass: "CRITICAL",
    signals: [
      { name: "ML Confidence (30%)", weight: "0.97", val: 29 },
      { name: "IP Reputation (25%)", weight: "92% abuse", val: 23 },
      { name: "YARA Signature (20%)", weight: "critical", val: 20 },
      { name: "ATT&CK Danger (15%)", weight: "T1110", val: 15 },
      { name: "Source Provenance (10%)", weight: "Suricata", val: 8 },
    ],
    triage:
      "An automated password-cracking attack struck the administrative SSH service with 14 failed login attempts in rapid succession.",
    why:
      "Automated credential stuffing can lead to full shell takeover if weak credentials succeed.",
    action: "block_ip — Rate-limit and block offending external IP.",
  },
  {
    id: "exfil",
    label: "Data Exfiltration",
    badge: "ML Anomaly",
    source: "Benchmark Replay",
    srcIp: "91.214.124.70",
    proto: "TCP / ftp_data / SF",
    mlConfidence: 96,
    yaraRule: null,
    attck: { id: "T1041", name: "Exfiltration Over C2 Channel" },
    severity: "High",
    riskScore: 69,
    riskClass: "HIGH",
    signals: [
      { name: "ML Confidence (30%)", weight: "0.96", val: 29 },
      { name: "IP Reputation (25%)", weight: "68% abuse", val: 17 },
      { name: "YARA Signature (20%)", weight: "none", val: 0 },
      { name: "ATT&CK Danger (15%)", weight: "T1041", val: 15 },
      { name: "Source Provenance (10%)", weight: "Replay", val: 5 },
    ],
    triage:
      "A heavily skewed outbound upload transferred 185 KB outside the network with virtually zero return traffic, breaking normal client-server ratios.",
    why:
      "Large one-way data transfers on non-standard sessions strongly suggest staged file theft or data exfiltration.",
    action: "isolate_host — Quarantine internal endpoint for forensic inspection.",
  },
  {
    id: "honeypot",
    label: "Honeypot Probe",
    badge: "Decoy Port :8899",
    source: "Honeypot",
    srcIp: "192.168.1.105",
    proto: "TCP / port 8899 / S0",
    mlConfidence: 100,
    yaraRule: "decoy_probe",
    attck: { id: "T1046", name: "Network Service Discovery" },
    severity: "High",
    riskScore: 72,
    riskClass: "HIGH",
    signals: [
      { name: "Detection Certainty (30%)", weight: "1.00", val: 30 },
      { name: "IP Reputation (25%)", weight: "LAN probe", val: 0 },
      { name: "YARA Signature (20%)", weight: "high", val: 15 },
      { name: "ATT&CK Danger (15%)", weight: "T1046", val: 6 },
      { name: "Source Provenance (10%)", weight: "Honeypot", val: 10 },
    ],
    triage:
      "An external host probed SentinelAI's unadvertised TCP honeypot listener on port 8899 sending an HTTP admin enumeration payload.",
    why:
      "Legitimate users never touch decoy services — any connection proves active internal or external scanning.",
    action: "flag_for_review — Alert SOC analyst to verify device 192.168.1.105.",
  },
];

const MODEL_BENCHMARK_DATA = [
  { name: "XGBoost (Prod)", accuracy: 99.1, fill: "#10b981" },
  { name: "Random Forest", accuracy: 98.4, fill: "#6366f1" },
  { name: "Quantum VQC (R&D)", accuracy: 68.0, fill: "#8b5cf6" },
];

const RISK_WEIGHTS_DATA = [
  { name: "ML Confidence", value: 30, fill: "#6366f1" },
  { name: "IP Reputation", value: 25, fill: "#ef4444" },
  { name: "YARA Signatures", value: 20, fill: "#f59e0b" },
  { name: "ATT&CK Danger", value: 15, fill: "#06b6d4" },
  { name: "Detection Source", value: 10, fill: "#10b981" },
];

export function LivePipelineShowcase() {
  const [selectedId, setSelectedId] = useState<string>("syn");
  const [simStatus, setSimStatus] = useState<"pending" | "approved" | "investigating">("pending");
  const sc = DEMO_SCENARIOS.find((d) => d.id === selectedId) || DEMO_SCENARIOS[0];

  const handleSelectScenario = (id: string) => {
    setSelectedId(id);
    setSimStatus("pending");
  };

  return (
    <section id="showcase" className="py-24 px-6">
      <div className="max-w-6xl mx-auto space-y-16">
        {/* Section Heading */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true }}
          transition={{ duration: 0.6 }}
          className="text-center"
        >
          <div className="inline-flex items-center gap-1.5 px-4 py-1.5 mb-4 rounded-full border border-indigo-200 dark:border-indigo-800 bg-indigo-50 dark:bg-indigo-950/50 text-indigo-600 dark:text-indigo-300 text-xs font-semibold uppercase tracking-widest">
            <Radar className="w-3.5 h-3.5" />
            Interactive Platform Preview
          </div>
          <h2 className="text-4xl md:text-5xl font-black tracking-tight mb-4 text-foreground">
            See how SentinelAI{" "}
            <span className="gradient-text">triages threats</span>
          </h2>
          <p className="text-muted-foreground text-lg max-w-2xl mx-auto">
            Click any attack scenario below to preview how Machine Learning, YARA signatures,
            MITRE ATT&amp;CK mapping, and AI reasoning collaborate inside the dashboard.
          </p>
        </motion.div>

        {/* Interactive Triage Inspector */}
        <div className="rounded-3xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] shadow-xl overflow-hidden">
          {/* Top Bar */}
          <div className="px-6 py-4 bg-slate-50 dark:bg-slate-900/70 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-bold uppercase tracking-wider text-slate-400 mr-1">
                Select Threat Scenario:
              </span>
              {DEMO_SCENARIOS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelectScenario(item.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                    selectedId === item.id
                      ? "bg-indigo-600 text-white shadow-md shadow-indigo-500/20"
                      : "bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:border-indigo-300"
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
            <span className="text-[0.7rem] font-mono px-2.5 py-1 rounded-full bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
              {sc.source} · {sc.srcIp}
            </span>
          </div>

          {/* 3-Column Visual Inspector */}
          <div className="p-6 md:p-8 grid lg:grid-cols-12 gap-6 items-start">
            {/* Column 1: AI Explanation Card (7 cols) */}
            <div className="lg:col-span-7 space-y-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                    {sc.proto}
                  </span>
                  <span className="px-2 py-0.5 rounded-full text-[0.65rem] font-bold uppercase bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800">
                    {sc.severity}
                  </span>
                  <span className="px-2 py-0.5 rounded-full text-[0.65rem] font-bold bg-indigo-50 dark:bg-indigo-950/50 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                    {sc.attck.id}
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-500">
                  ML Confidence: <strong className="text-slate-800 dark:text-white">{sc.mlConfidence}%</strong>
                </span>
              </div>

              {/* AI Triage Box */}
              <div className="p-4 rounded-2xl bg-indigo-50/70 dark:bg-indigo-950/30 border border-indigo-200/70 dark:border-indigo-900/60 space-y-3 text-sm">
                <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-indigo-700 dark:text-indigo-300">
                  <Brain className="w-4 h-4" />
                  Multi-Agent AI Triage Explanation
                </div>
                <p className="text-slate-800 dark:text-slate-200 text-xs sm:text-sm leading-relaxed">
                  <strong>What happened: </strong>{sc.triage}
                </p>
                <p className="text-slate-600 dark:text-slate-300 text-xs sm:text-sm leading-relaxed">
                  <strong>Why it matters: </strong>{sc.why}
                </p>
                <p className="text-slate-700 dark:text-slate-200 text-xs sm:text-sm leading-relaxed">
                  <strong>Recommended action: </strong>
                  <code className="px-1.5 py-0.5 rounded bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 font-mono text-xs">
                    {sc.action}
                  </code>
                </p>
              </div>

              {/* Human Approval Bar Preview */}
              <div className="flex items-center justify-between flex-wrap gap-3 pt-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Human-in-the-loop gate:{" "}
                  {simStatus === "approved" ? (
                    <span className="text-emerald-600 dark:text-emerald-400 font-bold">
                      ✓ Action Executed (Simulated)
                    </span>
                  ) : simStatus === "investigating" ? (
                    <span className="text-indigo-600 dark:text-indigo-400 font-bold">
                      🔍 Marked Under Investigation
                    </span>
                  ) : (
                    <span className="text-amber-600 dark:text-amber-400 font-semibold">
                      ⏳ Pending Analyst Approval
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setSimStatus("investigating")}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 hover:bg-indigo-100 cursor-pointer"
                  >
                    <Search className="w-3 h-3" /> Investigate
                  </button>
                  <button
                    type="button"
                    onClick={() => setSimStatus("approved")}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer"
                  >
                    <Check className="w-3 h-3" /> Approve Action
                  </button>
                </div>
              </div>
            </div>

            {/* Column 2: 5-Signal Risk Formula Breakdown (5 cols) */}
            <div className="lg:col-span-5 p-5 rounded-2xl bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 text-amber-500" />
                  Explainable Risk Score
                </span>
                <span className="text-lg font-black text-red-600 dark:text-red-400 tabular-nums">
                  {sc.riskScore}/100 ({sc.riskClass})
                </span>
              </div>

              <div className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-amber-500 to-red-500 transition-all duration-500"
                  style={{ width: `${sc.riskScore}%` }}
                />
              </div>

              <div className="space-y-2.5 pt-1">
                {sc.signals.map((sig) => (
                  <div key={sig.name} className="space-y-1">
                    <div className="flex items-center justify-between text-[0.7rem]">
                      <span className="text-slate-600 dark:text-slate-300 font-medium">
                        {sig.name}
                      </span>
                      <span className="font-mono text-slate-500 dark:text-slate-400">
                        {sig.weight} → <strong className="text-slate-800 dark:text-white">+{sig.val}</strong>
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-indigo-500 transition-all duration-500"
                        style={{ width: `${Math.min(100, sig.val * 3.33)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Data Visualizations Row: Model Benchmark & Risk Weights */}
        <div className="grid md:grid-cols-2 gap-6">
          {/* Chart 1: Quantum vs Classical Benchmark */}
          <div className="rounded-2xl border border-border bg-white dark:bg-[#111827] p-6 shadow-sm">
            <div className="flex items-center justify-between mb-4">
              <div>
                <span className="text-[0.65rem] font-bold uppercase tracking-widest text-indigo-600 dark:text-indigo-400">
                  Comparative Detection Study
                </span>
                <h3 className="text-lg font-bold text-foreground mt-0.5">
                  Classical ML vs Quantum VQC Accuracy
                </h3>
              </div>
              <Cpu className="w-6 h-6 text-indigo-500 opacity-80" />
            </div>
            <p className="text-xs text-muted-foreground mb-4">
              Tested on KDDTest+ benchmark: XGBoost delivers 99.1% accuracy at sub-millisecond latency,
              validating production deployment alongside our Quantum VQC research baseline.
            </p>
            <ResponsiveContainer width="100%" height={190}>
              <BarChart data={MODEL_BENCHMARK_DATA} layout="vertical" margin={{ left: 10, right: 24 }}>
                <XAxis
                  type="number"
                  domain={[0, 100]}
                  tick={{ fontSize: 10, fill: "#94a3b8" }}
                  unit="%"
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={120}
                  tick={{ fontSize: 11, fill: "#64748b", fontWeight: 600 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  formatter={(value: unknown) => [`${value}%`, "Accuracy"]}
                  contentStyle={{
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="accuracy" radius={[0, 8, 8, 0]} barSize={24}>
                  {MODEL_BENCHMARK_DATA.map((entry, idx) => (
                    <Cell key={idx} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          {/* Chart 2: Explainable Risk Scoring Breakdown */}
          <div className="rounded-2xl border border-border bg-white dark:bg-[#111827] p-6 shadow-sm">
            <div className="flex items-center justify-between mb-4">
              <div>
                <span className="text-[0.65rem] font-bold uppercase tracking-widest text-cyan-600 dark:text-cyan-400">
                  Auditable Formula (0–100)
                </span>
                <h3 className="text-lg font-bold text-foreground mt-0.5">
                  5-Signal Weighted Risk Engine
                </h3>
              </div>
              <FileCode2 className="w-6 h-6 text-cyan-500 opacity-80" />
            </div>
            <p className="text-xs text-muted-foreground mb-2">
              Every LLM judgment is cross-checked by a transparent 5-signal formula combining
              ML confidence, AbuseIPDB intel, YARA signatures, ATT&amp;CK tier, and source weight.
            </p>
            <div className="flex flex-col sm:flex-row items-center gap-4">
              <div className="w-[170px] h-[170px] shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={RISK_WEIGHTS_DATA}
                      cx="50%"
                      cy="50%"
                      innerRadius={42}
                      outerRadius={70}
                      paddingAngle={3}
                      dataKey="value"
                      stroke="none"
                    >
                      {RISK_WEIGHTS_DATA.map((entry, idx) => (
                        <Cell key={idx} fill={entry.fill} />
                      ))}
                    </Pie>
                    <Tooltip formatter={(value: unknown) => [`${value}%`, "Weight"]} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-col gap-2 flex-1 w-full">
                {RISK_WEIGHTS_DATA.map((w) => (
                  <div key={w.name} className="flex items-center gap-2 text-xs">
                    <span
                      className="w-3 h-3 rounded-sm shrink-0"
                      style={{ backgroundColor: w.fill }}
                    />
                    <span className="text-foreground flex-1 font-medium">{w.name}</span>
                    <span className="font-mono font-bold text-foreground">{w.value}%</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Supported Input Channels Bar */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { icon: "📡", title: "Live Scapy Sniffer", sub: "Real-time Wi-Fi & Ethernet packet inspection" },
            { icon: "🛡️", title: "Suricata 7.0 IDS", sub: "47,000+ Emerging Threats signatures" },
            { icon: "🍯", title: "Decoy Honeypot", sub: "Port :8899 zero-false-positive trap" },
            { icon: "📁", title: "Multi-Schema CSV", sub: "NSL-KDD, CICIDS2017 & UNSW-NB15 upload" },
          ].map((ch) => (
            <div
              key={ch.title}
              className="rounded-xl border border-border bg-white/70 dark:bg-[#111827] p-4 flex items-start gap-3"
            >
              <div className="text-2xl leading-none">{ch.icon}</div>
              <div>
                <div className="text-sm font-bold text-foreground">{ch.title}</div>
                <div className="text-xs text-muted-foreground mt-0.5">{ch.sub}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

