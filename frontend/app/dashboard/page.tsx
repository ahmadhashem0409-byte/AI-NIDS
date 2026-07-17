'use client'

import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'


export default function DashboardPage() {
  const [logs, setLogs] = useState<any[]>([])
  const router = useRouter()


  // =========================
  // AUTH
  // =========================
  useEffect(() => {
    const auth = localStorage.getItem('auth')

    if (auth !== 'true') {
      router.push('/login')
    }
  }, [router])


  // =========================
  // FETCH LOGS
  // =========================
  useEffect(() => {
    const fetchLogs = async () => {
      try {
        const res = await fetch('http://localhost:5000/logs')
        const data = await res.json()
        setLogs(data)
      } catch (err) {
        console.error('Failed to fetch logs:', err)
      }
    }

    fetchLogs()

    const interval = setInterval(fetchLogs, 3000)

    return () => clearInterval(interval)
  }, [])


  return (
    <div className="min-h-screen bg-[#0A0A0C] text-white relative overflow-hidden">

      {/* Cyber grid background */}
      <div className="absolute inset-0 cyber-grid opacity-40" />

      {/* Blue glow overlay */}
      <div className="absolute inset-0 bg-gradient-to-br from-[#00D4FF]/10 via-transparent to-transparent" />


      {/* Main container */}
      <div className="relative z-10 p-6 space-y-6">


        {/* ========================= */}
        {/* HEADER */}
        {/* ========================= */}
        <div className="flex items-center justify-between">

          <div>
            <h1 className="text-3xl font-bold text-[#00D4FF] cyber-glow-text">
              AI-IDS Dashboard
            </h1>

            <p className="text-gray-400 text-sm">
              Live Intrusion Detection System Monitoring
            </p>
          </div>

        </div>



        {/* ========================= */}
        {/* STATS */}
        {/* ========================= */}
        <div className="grid grid-cols-3 gap-4">


          <div className="bg-[#111115] border border-[#00D4FF]/20 p-4 rounded-xl">
            <p className="text-gray-400 text-sm">
              Total Logs
            </p>

            <p className="text-2xl text-[#00D4FF] font-bold">
              {logs.length}
            </p>
          </div>



          <div className="bg-[#111115] border border-red-500/30 p-4 rounded-xl">
            <p className="text-gray-400 text-sm">
              Anomalities
            </p>

            <p className="text-2xl text-red-500 font-bold">
              {logs.filter(l => l.Is_Attack).length}
            </p>
          </div>



          <div className="bg-[#111115] border border-green-500/30 p-4 rounded-xl">
            <p className="text-gray-400 text-sm">
              Safe Traffic
            </p>

            <p className="text-2xl text-green-400 font-bold">
              {logs.filter(l => !l.Is_Attack).length}
            </p>
          </div>


        </div>



        {/* ========================= */}
        {/* TABLE */}
        {/* ========================= */}
        <div className="bg-[#111115] border border-[#00D4FF]/20 rounded-xl overflow-hidden">


          <div className="p-4 border-b border-[#00D4FF]/10">
            <h2 className="text-[#00D4FF] font-semibold">
              Live Network Logs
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

                 {[...logs].reverse().map((log, i) => (

                  <tr
                    key={i}
                    className={`
                      border-t border-[#1f1f24]
                      ${log.Is_Attack
                        ? 'bg-red-500/10 hover:bg-red-500/20'
                        : 'hover:bg-[#00D4FF]/5'
                      }
                      transition
                    `}
                  >


                    <td className="p-3 text-gray-300">
                      {log.Timestamp}
                    </td>


                    <td className="p-3">
                      {log['Src IP']}
                    </td>


                    <td className="p-3">
                      {log['Dst IP']}
                    </td>


                    <td className="p-3 text-gray-400">
                    {log.Protocol === 6
                      ? 'TCP'
                      : log.Protocol === 17
                      ? 'UDP'
                      : log.Protocol}
                  </td>


                    <td
                      className={`p-3 font-semibold ${
                        log.Is_Attack
                          ? 'text-red-400'
                          : 'text-green-400'
                      }`}
                    >
                      {log.Prediction}
                    </td>


                    <td className="p-3 text-[#00D4FF]">
                      {(log.Confidence * 100).toFixed(1)}%
                    </td>


                  </tr>

                ))}

              </tbody>


            </table>

          </div>


        </div>


      </div>



      {/* ========================= */}
      {/* STYLE */}
      {/* ========================= */}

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