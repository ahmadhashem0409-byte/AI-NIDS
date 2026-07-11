'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { cn } from '@/lib/utils'
import {
  LayoutDashboard,
  AlertTriangle,
  Shield,
  LogOut,
} from 'lucide-react'

export default function Sidebar({
  collapsed,
}: {
  collapsed: boolean
}) {
  const pathname = usePathname()

  const links = [
    {
      name: 'Dashboard',
      href: '/dashboard',
      icon: LayoutDashboard,
    },
    {
      name: 'Alerts',
      href: '/alerts',
      icon: AlertTriangle,
    },
  ]

  return (
    <div className="h-full flex flex-col bg-[#0A0A0C]">

      {/* Logo */}
      <div className="p-4 border-b border-[#00D4FF]/10">
        <div className="text-[#00D4FF] font-bold text-lg tracking-wider">
          {collapsed ? 'IDS' : 'AI-IDS'}
        </div>

        {!collapsed && (
          <p className="text-xs text-gray-500 mt-1">
            Security Dashboard
          </p>
        )}
      </div>

      {/* Navigation */}
      <div className="flex-1 p-2 space-y-2">

        {links.map((link) => {
          const Icon = link.icon
          const active = pathname === link.href

          return (
            <Link
              key={link.name}
              href={link.href}
              className={cn(
                'flex items-center gap-3 px-3 py-3 rounded-lg transition-all duration-200',
                'hover:bg-[#00D4FF]/10 hover:text-[#00D4FF]',
                active
                  ? 'bg-[#00D4FF]/15 text-[#00D4FF] border border-[#00D4FF]/30'
                  : 'text-gray-400'
              )}
            >
              <Icon size={20} />

              {!collapsed && (
                <span className="text-sm font-medium">
                  {link.name}
                </span>
              )}
            </Link>
          )
        })}
      </div>

      {/* Logout */}
      <div className="p-3 border-t border-[#00D4FF]/10">
        <button
          onClick={() => {
            localStorage.removeItem('auth')
            window.location.href = '/login'
          }}
          className={cn(
            'flex items-center gap-3 w-full px-3 py-3 rounded-lg',
            'text-gray-400 hover:text-red-400 hover:bg-red-500/10 transition'
          )}
        >
          <LogOut size={20} />
          {!collapsed && <span className="text-sm">Logout</span>}
        </button>
      </div>
    </div>
  )
}