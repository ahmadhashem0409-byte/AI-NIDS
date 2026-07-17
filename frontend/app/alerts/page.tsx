'use client'

import { useEffect, useState } from 'react'

type Log = {
  Timestamp: string
  'Src IP': string
  'Dst IP': string
  Protocol: string
  Prediction: string
  Confidence: number
  Is_Attack: boolean
}

export default function AlertsPage() {
  const [logs, setLogs] = useState<Log[]>([])

  // =========================
  // FETCH ALERT LOGS
  // =========================
  useEffect(() => {
    const fetchLogs = async () => {
      try {
        const res = await fetch('http://localhost:5000/alerts')
        const data = await res.json()
        setLogs(data)
      } catch (err) {
        console.error('Failed to fetch alerts:', err)
      }
    }

    fetchLogs()
    const interval = setInterval(fetchLogs, 3000)

    return () => clearInterval(interval)
  }, [])

  

  // =========================
  // FILTER ATTACKS
  // =========================
  const attacks = logs.filter(
    (l) => l.Is_Attack || l.Confidence * 100 >= 50
  )

  return (
    <div className="min-h-screen bg-[#0A0A0C] text-white relative overflow-hidden">

      {/* background */}
      <div className="absolute inset-0 cyber-grid opacity-40" />
      <div className="absolute inset-0 bg-gradient-to-br from-[#00D4FF]/10 via-transparent to-transparent" />

      <div className="relative z-10 p-6 space-y-6">

        {/* HEADER */}
        <div>
          <h1 className="text-3xl font-bold text-[#00D4FF] cyber-glow-text">
            Alerts Dashboard
          </h1>
          <p className="text-gray-400 text-sm">
            Detected attacks and suspicious activities
          </p>
        </div>

        {/* STATS */}
        <div className="grid grid-cols-3 gap-4">

          <div className="bg-[#111115] border border-[#00D4FF]/20 p-4 rounded-xl">
            <p className="text-gray-400 text-sm">Total Alerts</p>
            <p className="text-2xl text-[#00D4FF] font-bold">
              {logs.length}
            </p>
          </div>

          <div className="bg-[#111115] border border-yellow-500/30 p-4 rounded-xl">
            <p className="text-gray-400 text-sm">Attacks (≥50%)</p>
            <p className="text-2xl text-yellow-400 font-bold">
              {attacks.length}
            </p>
          </div>

          <div className="bg-[#111115] border border-red-500/30 p-4 rounded-xl">
            <p className="text-gray-400 text-sm">High Risk (≥80%)</p>
            <p className="text-2xl text-red-400 font-bold">
              {logs.filter(l => l.Confidence * 100 >= 80).length}
            </p>
          </div>

        </div>

        {/* TABLE */}
        <div className="bg-[#111115] border border-[#00D4FF]/20 rounded-xl overflow-hidden">

          <div className="p-4 border-b border-[#00D4FF]/10">
            <h2 className="text-[#00D4FF] font-semibold">
              Attack Logs
            </h2>
          </div>

          <div className="overflow-x-auto">

            <table className="w-full text-sm">

              <thead className="bg-[#0F0F12] text-gray-300">
                <tr>
                  <th className="p-3 text-left">Time</th>
                  <th className="p-3 text-left">Src IP</th>
                  <th className="p-3 text-left">Dst IP</th>
                  <th className="p-3 text-left">Protocol</th>
                  <th className="p-3 text-left">Prediction</th>
                  <th className="p-3 text-left">Confidence</th>
                </tr>
              </thead>

              <tbody>
                {[...attacks].reverse().map((log, i) => {
                  const ip = log['Src IP']

                  return (
                    <tr
                      key={i}
                      className="border-t border-[#1f1f24] hover:bg-red-500/10 transition"
                    >
                      <td className="p-3 text-gray-300">{log.Timestamp}</td>
                      <td className="p-3">{ip}</td>
                      <td className="p-3">{log['Dst IP']}</td>
                     <td className="p-3 text-gray-400">
                      {Number(log.Protocol) === 6
                        ? 'TCP'
                        : Number(log.Protocol) === 17
                        ? 'UDP'
                        : log.Protocol}
                    </td>
                      <td className="p-3 text-red-400 font-semibold">
                        {log.Prediction}
                      </td>

                      <td className="p-3 text-cyan-400">
                        {(log.Confidence * 100).toFixed(1)}%
                      </td>

                    </tr>
                  )
                })}
              </tbody>

            </table>

          </div>
        </div>

      </div>

      {/* CYBER STYLE */}
      <style jsx>{`
        .cyber-glow-text {
          text-shadow: 0 0 12px rgba(0, 212, 255, 0.6);
        }

        .cyber-grid {
          background-image:
            linear-gradient(rgba(0, 212, 255, 0.05) 1px, transparent 1px),
            linear-gradient(90deg, rgba(0, 212, 255, 0.05) 1px, transparent 1px);
          background-size: 40px 40px;
        }
      `}</style>

    </div>
  )
}