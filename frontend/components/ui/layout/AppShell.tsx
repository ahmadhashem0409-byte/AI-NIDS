'use client'

import { useEffect, useState, useCallback } from 'react'
import Sidebar from './sidebar'
import { Menu } from 'lucide-react'

export default function AppShell({
  children,
}: {
  children: React.ReactNode
}) {
  const [collapsed, setCollapsed] = useState(false)
  const [isLoggedIn, setIsLoggedIn] = useState(false)
  const [loading, setLoading] = useState(true)

  // ✅ Function to check auth status
  const checkAuth = useCallback(() => {
    const auth = localStorage.getItem('auth')
    const loggedIn = auth === 'true'
    console.log('🔍 Auth check:', auth, loggedIn) // DEBUG
    setIsLoggedIn(loggedIn)
  }, [])

  // 🔥 Initial load
  useEffect(() => {
    checkAuth()
    setLoading(false)
  }, [checkAuth])

  // ✅ Poll localStorage every 500ms (catches changes in same tab)
  useEffect(() => {
    const interval = setInterval(() => {
      checkAuth()
    }, 500)

    return () => clearInterval(interval)
  }, [checkAuth])

  // 🔥 Also listen for storage changes (other tabs)
  useEffect(() => {
    window.addEventListener('storage', checkAuth)
    window.addEventListener('authChanged', checkAuth)

    return () => {
      window.removeEventListener('storage', checkAuth)
      window.removeEventListener('authChanged', checkAuth)
    }
  }, [checkAuth])

  if (loading) {
    return (
      <div className="min-h-screen bg-[#0A0A0C] text-white flex items-center justify-center">
        Loading...
      </div>
    )
  }

  return (
    <div className="flex h-screen bg-[#0A0A0C]">

      {/* Sidebar */}
      {isLoggedIn && (
        <div
          className={`transition-all duration-300 border-r border-[#00D4FF]/20
          ${collapsed ? 'w-16' : 'w-64'}`}
        >
          <Sidebar collapsed={collapsed} />
        </div>
      )}

      {/* Main */}
      <div className="flex-1 flex flex-col">

        {isLoggedIn && (
          <div className="h-14 flex items-center border-b border-[#00D4FF]/10 px-4">
            <button
              onClick={() => setCollapsed(!collapsed)}
              className="text-[#00D4FF] hover:bg-[#00D4FF]/10 p-2 rounded"
            >
              <Menu size={20} />
            </button>
          </div>
        )}

        <main className="flex-1 overflow-auto p-6">
          {children}
        </main>

      </div>
    </div>
  )
}