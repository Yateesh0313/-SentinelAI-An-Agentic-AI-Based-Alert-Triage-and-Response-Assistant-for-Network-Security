"use client";

import { useMemo } from "react";
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  AreaChart,
  Area,
  Legend,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  Radar,
} from "recharts";

/* ═══════════════════════════════════════════════════════════════════════════
   Shared constants
   ═══════════════════════════════════════════════════════════════════════════ */

const SEV_COLORS: Record<string, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#22c55e",
  CRITICAL: "#ef4444",
  HIGH: "#f97316",
  MEDIUM: "#eab308",
  LOW: "#22c55e",
};

const SOURCE_COLORS: Record<string, string> = {
  replay: "#6366f1",
  ml_replay: "#6366f1",
  suricata: "#06b6d4",
  honeypot: "#d946ef",
  live_capture: "#10b981",
  dataset_upload: "#8b5cf6",
  external_api: "#f97316",
  api: "#f59e0b",
};

const SOURCE_LABELS: Record<string, string> = {
  replay: "ML Replay",
  ml_replay: "ML Replay",
  suricata: "Suricata IDS",
  honeypot: "Honeypot",
  live_capture: "Live Sniffer",
  dataset_upload: "CSV Upload",
  external_api: "External IP",
  api: "API Ingest",
};

/* ═══════════════════════════════════════════════════════════════════════════
   Custom Tooltip
   ═══════════════════════════════════════════════════════════════════════════ */

function ChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: Array<{ name: string; value: number; color?: string }>;
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-white dark:bg-[#1E293B] border border-slate-200 dark:border-slate-700 rounded-lg shadow-xl px-3 py-2 text-xs z-50">
      {label && (
        <div className="font-semibold text-slate-700 dark:text-slate-200 mb-1">
          {label}
        </div>
      )}
      {payload.map((p, i) => (
        <div key={i} className="flex items-center gap-2">
          <span
            className="w-2.5 h-2.5 rounded-full"
            style={{ backgroundColor: p.color || "#6366f1" }}
          />
          <span className="text-slate-500 dark:text-slate-400">{p.name}:</span>
          <span className="font-bold text-slate-800 dark:text-white tabular-nums">
            {p.value}
          </span>
        </div>
      ))}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   1. Severity Donut Chart
   ═══════════════════════════════════════════════════════════════════════════ */

export function SeverityDonutChart({
  data,
  title = "AI Severity Breakdown",
}: {
  data: Record<string, number>;
  title?: string;
}) {
  const chartData = useMemo(() => {
    const order = ["Critical", "High", "Medium", "Low"];
    return Object.entries(data)
      .filter(([, v]) => v > 0)
      .sort((a, b) => {
        const ia = order.indexOf(a[0]);
        const ib = order.indexOf(b[0]);
        return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      })
      .map(([name, value]) => ({ name, value }));
  }, [data]);

  const total = chartData.reduce((a, b) => a + b.value, 0);

  if (total === 0) return null;

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] p-5 shadow-sm flex flex-col">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-1 h-5 rounded-full bg-gradient-to-b from-red-500 to-amber-400" />
        <span className="text-xs font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
          {title}
        </span>
      </div>
      <div className="flex items-center gap-4 my-auto">
        <div className="w-[136px] h-[136px] relative shrink-0">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={chartData}
                cx="50%"
                cy="50%"
                innerRadius={38}
                outerRadius={60}
                paddingAngle={3}
                dataKey="value"
                stroke="none"
                animationBegin={0}
                animationDuration={700}
              >
                {chartData.map((entry) => (
                  <Cell
                    key={entry.name}
                    fill={SEV_COLORS[entry.name] || "#94a3b8"}
                  />
                ))}
              </Pie>
              <Tooltip content={<ChartTooltip />} />
            </PieChart>
          </ResponsiveContainer>
          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
            <span className="text-xl font-black text-slate-800 dark:text-white leading-none tabular-nums">
              {total}
            </span>
            <span className="text-[0.55rem] text-slate-400 uppercase tracking-wider mt-0.5">
              Triaged
            </span>
          </div>
        </div>
        <div className="flex flex-col gap-2 flex-1 min-w-0">
          {chartData.map((d) => (
            <div key={d.name} className="flex items-center gap-2 text-xs">
              <span
                className="w-2.5 h-2.5 rounded-sm shrink-0"
                style={{ backgroundColor: SEV_COLORS[d.name] || "#94a3b8" }}
              />
              <span className="text-slate-600 dark:text-slate-300 flex-1 truncate">
                {d.name}
              </span>
              <span className="font-bold text-slate-800 dark:text-white tabular-nums">
                {d.value}
              </span>
              <span className="text-slate-400 w-9 text-right tabular-nums text-[0.7rem]">
                {total > 0 ? Math.round((d.value / total) * 100) : 0}%
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   2. Detection Source Bar Chart
   ═══════════════════════════════════════════════════════════════════════════ */

export function SourceBarChart({ data }: { data: Record<string, number> }) {
  const chartData = useMemo(
    () =>
      Object.entries(data)
        .filter(([, v]) => v > 0)
        .sort((a, b) => b[1] - a[1])
        .map(([key, value]) => ({
          name: SOURCE_LABELS[key] || key,
          value,
          fill: SOURCE_COLORS[key] || "#6366f1",
        })),
    [data]
  );

  if (chartData.length === 0) return null;

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] p-5 shadow-sm flex flex-col">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-1 h-5 rounded-full bg-gradient-to-b from-indigo-500 to-cyan-400" />
        <span className="text-xs font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
          Detection Engines
        </span>
      </div>
      <ResponsiveContainer width="100%" height={160}>
        <BarChart data={chartData} barCategoryGap="22%">
          <CartesianGrid
            strokeDasharray="3 3"
            stroke="#e2e8f0"
            strokeOpacity={0.25}
            vertical={false}
          />
          <XAxis
            dataKey="name"
            tick={{ fontSize: 10, fill: "#94a3b8" }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fontSize: 10, fill: "#94a3b8" }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
          />
          <Tooltip content={<ChartTooltip />} />
          <Bar
            dataKey="value"
            name="Alerts"
            radius={[6, 6, 0, 0]}
            animationDuration={700}
          >
            {chartData.map((entry, i) => (
              <Cell key={i} fill={entry.fill} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   3. Live Event Timeline (chronological oldest -> newest)
   ═══════════════════════════════════════════════════════════════════════════ */

interface TimelineEvent {
  prediction: string;
  severity?: string | null;
  timestamp?: string | number;
}

export function EventTimelineChart({ events }: { events: TimelineEvent[] }) {
  const chartData = useMemo(() => {
    if (events.length < 2) return [];
    // events state is newest-first; reverse for chronological left-to-right plot
    const chrono = [...events].reverse();
    const buckets = Math.min(10, chrono.length);
    const sliceSize = Math.max(1, Math.ceil(chrono.length / buckets));
    const result: { slot: string; normal: number; threat: number }[] = [];
    for (let i = 0; i < chrono.length; i += sliceSize) {
      const slice = chrono.slice(i, i + sliceSize);
      const normal = slice.filter((e) => e.prediction === "normal").length;
      const threat = slice.length - normal;
      result.push({
        slot: `#${i + 1}${slice.length > 1 ? `-${Math.min(i + sliceSize, chrono.length)}` : ""}`,
        normal,
        threat,
      });
    }
    return result;
  }, [events]);

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] p-5 shadow-sm flex flex-col">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-1 h-5 rounded-full bg-gradient-to-b from-emerald-500 to-cyan-400" />
        <span className="text-xs font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
          Session Stream Timeline
        </span>
        <span className="text-[0.65rem] text-slate-400 ml-auto tabular-nums">
          {events.length} events
        </span>
      </div>
      {chartData.length < 2 ? (
        <div className="h-[160px] flex flex-col items-center justify-center text-center text-xs text-slate-400 bg-slate-50/50 dark:bg-slate-900/40 rounded-lg border border-dashed border-slate-200 dark:border-slate-800 px-4">
          <span>Awaiting live events to plot stream trend…</span>
          <span className="text-[0.65rem] mt-1 opacity-75">
            Start Replay, Live Sniffer, or send an external alert
          </span>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={160}>
          <AreaChart data={chartData}>
            <defs>
              <linearGradient id="gNormal" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#22c55e" stopOpacity={0.3} />
                <stop offset="100%" stopColor="#22c55e" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id="gThreat" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ef4444" stopOpacity={0.35} />
                <stop offset="100%" stopColor="#ef4444" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid
              strokeDasharray="3 3"
              stroke="#e2e8f0"
              strokeOpacity={0.25}
              vertical={false}
            />
            <XAxis
              dataKey="slot"
              tick={{ fontSize: 9, fill: "#94a3b8" }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              tick={{ fontSize: 10, fill: "#94a3b8" }}
              axisLine={false}
              tickLine={false}
              allowDecimals={false}
            />
            <Tooltip content={<ChartTooltip />} />
            <Legend iconSize={8} wrapperStyle={{ fontSize: 10, paddingTop: 4 }} />
            <Area
              type="monotone"
              dataKey="normal"
              name="Normal"
              stroke="#22c55e"
              fill="url(#gNormal)"
              strokeWidth={2}
              animationDuration={700}
            />
            <Area
              type="monotone"
              dataKey="threat"
              name="Flagged Threat"
              stroke="#ef4444"
              fill="url(#gThreat)"
              strokeWidth={2}
              animationDuration={700}
            />
          </AreaChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   4. Risk Comparison Radar (LLM vs Formula)
   ═══════════════════════════════════════════════════════════════════════════ */

export function RiskComparisonRadar({
  llmSeverity,
  riskClass,
}: {
  llmSeverity: Record<string, number>;
  riskClass: Record<string, number>;
}) {
  const chartData = useMemo(() => {
    const levels = ["Critical", "High", "Medium", "Low"];
    return levels.map((lev) => ({
      level: lev,
      "AI Severity": llmSeverity[lev] ?? 0,
      "Formula Risk": riskClass[lev.toUpperCase()] ?? 0,
    }));
  }, [llmSeverity, riskClass]);

  const hasData = chartData.some(
    (d) => d["AI Severity"] > 0 || d["Formula Risk"] > 0
  );
  if (!hasData) return null;

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] p-5 shadow-sm flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <div className="w-1 h-5 rounded-full bg-gradient-to-b from-violet-500 to-indigo-400" />
          <span className="text-xs font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
            AI Judgment vs Formula Score
          </span>
        </div>
        <span className="text-[0.6rem] text-slate-400">Dual calibration</span>
      </div>
      <ResponsiveContainer width="100%" height={195}>
        <RadarChart data={chartData}>
          <PolarGrid stroke="#94a3b8" strokeOpacity={0.25} />
          <PolarAngleAxis
            dataKey="level"
            tick={{ fontSize: 10, fill: "#94a3b8" }}
          />
          <Radar
            name="AI Severity"
            dataKey="AI Severity"
            stroke="#6366f1"
            fill="#6366f1"
            fillOpacity={0.2}
            strokeWidth={2}
            animationDuration={700}
          />
          <Radar
            name="Formula Risk"
            dataKey="Formula Risk"
            stroke="#f59e0b"
            fill="#f59e0b"
            fillOpacity={0.14}
            strokeWidth={2}
            animationDuration={700}
          />
          <Legend iconSize={8} wrapperStyle={{ fontSize: 10, paddingTop: 4 }} />
          <Tooltip content={<ChartTooltip />} />
        </RadarChart>
      </ResponsiveContainer>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   5. MITRE ATT&CK Technique Frequency Chart
   ═══════════════════════════════════════════════════════════════════════════ */

interface AttackTechEvent {
  attack_techniques?: Array<{ id: string; name: string }> | null;
}

export function MitreAttackChart({ events }: { events: AttackTechEvent[] }) {
  const chartData = useMemo(() => {
    const counts = new Map<string, { id: string; name: string; count: number }>();
    for (const ev of events) {
      for (const tech of ev.attack_techniques || []) {
        const cur = counts.get(tech.id) || { id: tech.id, name: tech.name, count: 0 };
        cur.count += 1;
        counts.set(tech.id, cur);
      }
    }
    return [...counts.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 6)
      .map((item) => ({
        label: `${item.id}`,
        fullName: `${item.id} — ${item.name}`,
        count: item.count,
      }));
  }, [events]);

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] p-5 shadow-sm flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <div className="w-1 h-5 rounded-full bg-gradient-to-b from-cyan-500 to-blue-500" />
          <span className="text-xs font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
            MITRE ATT&amp;CK Techniques
          </span>
        </div>
        <span className="text-[0.6rem] text-slate-400">Live session</span>
      </div>
      {chartData.length === 0 ? (
        <div className="h-[195px] flex flex-col items-center justify-center text-center text-xs text-slate-400 bg-slate-50/50 dark:bg-slate-900/40 rounded-lg border border-dashed border-slate-200 dark:border-slate-800 px-4">
          <span>No ATT&amp;CK techniques matched in current session yet</span>
          <span className="text-[0.65rem] mt-1 opacity-75">
            Maps T1046 (Scan), T1498 (DoS), T1110 (Brute Force), T1041 (Exfil)…
          </span>
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={195}>
          <BarChart data={chartData} layout="vertical" margin={{ left: 6, right: 16 }}>
            <CartesianGrid
              strokeDasharray="3 3"
              stroke="#e2e8f0"
              strokeOpacity={0.25}
              horizontal={false}
            />
            <XAxis
              type="number"
              tick={{ fontSize: 10, fill: "#94a3b8" }}
              axisLine={false}
              tickLine={false}
              allowDecimals={false}
            />
            <YAxis
              type="category"
              dataKey="label"
              width={56}
              tick={{ fontSize: 10, fill: "#94a3b8", fontWeight: 600 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null;
                const d = payload[0].payload as { fullName: string; count: number };
                return (
                  <div className="bg-white dark:bg-[#1E293B] border border-slate-200 dark:border-slate-700 rounded-lg shadow-xl px-3 py-2 text-xs">
                    <div className="font-semibold text-slate-800 dark:text-white">{d.fullName}</div>
                    <div className="text-indigo-600 dark:text-indigo-400 font-bold mt-0.5">
                      {d.count} detection{d.count === 1 ? "" : "s"}
                    </div>
                  </div>
                );
              }}
            />
            <Bar dataKey="count" name="Matches" fill="#06b6d4" radius={[0, 6, 6, 0]} animationDuration={700} />
          </BarChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   6. Top Attackers Table
   ═══════════════════════════════════════════════════════════════════════════ */

interface AttackerEvent {
  ip_enrichment?: {
    ip?: string;
    ip_type?: string;
    geolocation?: { country?: string | null; city?: string | null } | null;
    reputation?: { abuse_confidence_score?: number | null } | null;
  } | null;
  network_meta?: { src_ip?: string } | null;
  honeypot_meta?: { src_ip?: string } | null;
  source_ip?: string | null;
  prediction: string;
}

export function TopAttackersPanel({ events }: { events: AttackerEvent[] }) {
  const attackers = useMemo(() => {
    const ipMap = new Map<
      string,
      { count: number; country: string; abuse: number; isReal: boolean }
    >();
    for (const ev of events) {
      if (ev.prediction === "normal") continue;
      const ip =
        ev.ip_enrichment?.ip ||
        ev.network_meta?.src_ip ||
        ev.honeypot_meta?.src_ip ||
        ev.source_ip;
      if (!ip || ip === "N/A" || ip === "unknown") continue;
      const existing = ipMap.get(ip) || {
        count: 0,
        country: "Local / Unknown",
        abuse: 0,
        isReal: ev.ip_enrichment?.ip_type === "real" || Boolean(ev.network_meta?.src_ip || ev.honeypot_meta?.src_ip),
      };
      existing.count++;
      if (ev.ip_enrichment?.geolocation?.country) {
        existing.country = ev.ip_enrichment.geolocation.country;
      }
      if (typeof ev.ip_enrichment?.reputation?.abuse_confidence_score === "number") {
        existing.abuse = Math.max(
          existing.abuse,
          ev.ip_enrichment.reputation.abuse_confidence_score
        );
      }
      ipMap.set(ip, existing);
    }
    return [...ipMap.entries()]
      .sort((a, b) => b[1].count - a[1].count)
      .slice(0, 5);
  }, [events]);

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111827] p-5 shadow-sm flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <div className="w-1 h-5 rounded-full bg-gradient-to-b from-red-500 to-orange-400" />
          <span className="text-xs font-bold uppercase tracking-widest text-slate-500 dark:text-slate-400">
            Top Threat Source IPs
          </span>
        </div>
        <span className="text-[0.6rem] text-slate-400">Live session</span>
      </div>
      {attackers.length === 0 ? (
        <div className="h-[195px] flex flex-col items-center justify-center text-center text-xs text-slate-400 bg-slate-50/50 dark:bg-slate-900/40 rounded-lg border border-dashed border-slate-200 dark:border-slate-800 px-4">
          <span>No threat source IPs flagged in active stream yet</span>
          <span className="text-[0.65rem] mt-1 opacity-75">
            Replay, Honeypot probes, Suricata, and External alerts appear here
          </span>
        </div>
      ) : (
        <div className="space-y-2">
          {attackers.map(([ip, info], i) => (
            <div
              key={ip}
              className="flex items-center gap-2.5 text-xs p-2 rounded-lg bg-slate-50/60 dark:bg-slate-800/40 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <span className="w-5 h-5 rounded-full bg-red-100 dark:bg-red-950/60 text-red-600 dark:text-red-400 font-black flex items-center justify-center text-[0.6rem] shrink-0">
                {i + 1}
              </span>
              <code className="font-mono text-slate-700 dark:text-slate-200 truncate">
                {ip}
              </code>
              {info.isReal && (
                <span className="text-[0.55rem] font-bold uppercase px-1.5 py-0.5 rounded bg-teal-50 text-teal-700 border border-teal-200 dark:bg-teal-950/50 dark:text-teal-300 dark:border-teal-800">
                  live
                </span>
              )}
              <span className="text-slate-400 text-[0.7rem] ml-auto truncate max-w-[110px]">
                {info.country}
              </span>
              <span className="font-bold text-slate-800 dark:text-white tabular-nums shrink-0">
                {info.count}×
              </span>
              {info.abuse > 0 && (
                <span
                  className={`text-[0.6rem] font-bold px-1.5 py-0.5 rounded-full shrink-0 ${
                    info.abuse >= 75
                      ? "bg-red-100 text-red-700 dark:bg-red-950/50 dark:text-red-400"
                      : info.abuse >= 25
                      ? "bg-amber-100 text-amber-700 dark:bg-amber-950/50 dark:text-amber-400"
                      : "bg-slate-100 text-slate-500"
                  }`}
                >
                  abuse:{info.abuse}%
                </span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
