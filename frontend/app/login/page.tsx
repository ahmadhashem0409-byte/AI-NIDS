'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Shield, Eye, EyeOff, Lock, User, AlertCircle } from 'lucide-react'
import { cn } from '@/lib/utils'


export default function LoginPage() {

  const router = useRouter()

  const [showPassword, setShowPassword] = useState(false)

  const [isLoading, setIsLoading] = useState(false)

  const [error, setError] = useState('')

  const [email, setEmail] = useState('')

  const [password, setPassword] = useState('')

  // =========================
  // FORM VALIDATION
  // =========================

  const validateForm = () => {

    const cleanEmail = email.trim()

    const cleanPassword = password.trim()
    if (!cleanEmail) {
      return "Email is required"
    }

    const emailRegex =
      /^[^\s@]+@[^\s@]+\.[^\s@]+$/

    if (!emailRegex.test(cleanEmail)) {

      return "Please enter a valid email address"
    }

    if (!cleanPassword) {
      return "Password is required"
    }
    if (cleanPassword.length < 8) {
      return "Password must contain at least 8 characters"
    }

    return ""

  }

  // =========================
  // LOGIN SUBMIT
  // =========================
  const handleSubmit = async (e: React.FormEvent) => {

    e.preventDefault()
    setError("")

    const validationError = validateForm()

    if (validationError) {
      setError(validationError)
      return
    }
    setIsLoading(true)

    try {
      const response = await fetch("/api/login", {
        method:"POST",
        headers:{
          "Content-Type":"application/json"
        },

        body:JSON.stringify({
          email: email.trim(),
          password: password.trim()
        })

      })
      const data = await response.json()

      if(data.success){
        localStorage.setItem(
          "auth",
          "true"
        )
        router.push("/dashboard")

      }
      else{
        setError(
          data.message || "Invalid email or password"
        )
      }

    }
    catch(error){
      console.error(error)
      setError(
        "Authentication server unavailable"
      )
    }
    finally{
      setIsLoading(false)
    }

  }
  return (
    <div className="relative min-h-screen flex items-center justify-center bg-[#0D0D0F] overflow-hidden">
      {/* Animated background grid */}
      <div className="absolute inset-0 cyber-grid opacity-50" />

      {/* Gradient overlays */}
      <div className="absolute inset-0 bg-gradient-to-br from-primary/5 via-transparent to-transparent" />
      <div className="absolute inset-0 bg-gradient-to-tl from-destructive/5 via-transparent to-transparent" />

      {/* Scan line effect */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <div
          className="absolute w-full h-[2px] bg-gradient-to-r from-transparent via-primary/30 to-transparent"
          style={{
            animation: 'scan-line 8s linear infinite',
            top: 0,
          }}
        />
      </div>

      {/* Floating particles */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        {[...Array(20)].map((_, i) => (
          <div
            key={i}
            className="absolute w-1 h-1 rounded-full bg-primary/30"
            style={{
              left: `${(i * 5) % 100}%`,
              top: `${(i * 7) % 100}%`,
              animation: `float ${4 + (i % 3)}s ease-in-out infinite`,
              animationDelay: `${i * 0.2}s`,
            }}
          />
        ))}
      </div>

      {/* Login Card */}
      <Card className="relative z-10 w-full max-w-md mx-4 border-border bg-card/80 backdrop-blur-xl shadow-2xl">
        <div className="absolute inset-0 rounded-xl bg-gradient-to-br from-primary/10 via-transparent to-transparent pointer-events-none" />

        <CardHeader className="text-center space-y-4 pb-2">
          {/* Logo */}
          <div className="flex justify-center">
            <div className="relative">
              <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-primary/10 border border-primary/30">
                <Shield className="h-8 w-8 text-primary" />
              </div>
              <div className="absolute inset-0 h-16 w-16 rounded-2xl bg-primary/20 blur-xl" />
              <div className="absolute -bottom-1 -right-1 h-4 w-4 rounded-full bg-green-500 border-2 border-card shadow-[0_0_10px_rgba(16,185,129,0.5)]" />
            </div>
          </div>

          <div className="space-y-1">
            <CardTitle className="text-2xl font-bold tracking-tight">
              <span className="text-primary">AI-IDS</span>{' '}
              <span className="text-foreground">Admin</span>
            </CardTitle>

            <CardDescription className="text-muted-foreground">
              Secure access to Intrusion Detection System
            </CardDescription>
          </div>
        </CardHeader>

        <CardContent className="pt-4">
          <form onSubmit={handleSubmit} className="space-y-5">
            {/* Error Alert */}
            {error && (
              <div className="flex items-center gap-2 rounded-lg bg-red-500/10 border border-red-500/30 p-3 text-sm text-red-500">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {/* Email Field */}
            <div className="space-y-2">
              <Label htmlFor="email" className="text-foreground">
                Email Address
              </Label>

              <div className="relative">
                <User className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />

                <Input
                  id="email"
                  type="email"
                  placeholder="admin@company.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="bg-muted/50 border-border pl-10 h-11 focus:border-primary focus:ring-primary/20 transition-all duration-200"
                  required
                />
              </div>
            </div>

            {/* Password Field */}
            <div className="space-y-2">
              <Label htmlFor="password" className="text-foreground">
                Password
              </Label>

              <div className="relative">
                <Lock className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />

                <Input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  placeholder="Enter your password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="bg-muted/50 border-border pl-10 pr-10 h-11 focus:border-primary focus:ring-primary/20 transition-all duration-200"
                  required
                />

                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
                >
                  {showPassword ? (
                    <EyeOff className="h-4 w-4" />
                  ) : (
                    <Eye className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>

            {/* Forgot Password */}
            

            {/* Submit */}
            <Button
              type="submit"
              disabled={isLoading}
              className={cn(
                'w-full h-11 bg-primary text-primary-foreground font-medium transition-all duration-300',
                'hover:bg-primary/90 hover:shadow-[0_0_20px_rgba(0,212,255,0.3)]',
                'disabled:opacity-50 disabled:cursor-not-allowed'
              )}
            >
              {isLoading ? (
                <div className="flex items-center gap-2">
                  <div className="h-4 w-4 border-2 border-primary-foreground/30 border-t-primary-foreground rounded-full animate-spin" />
                  <span>Authenticating...</span>
                </div>
              ) : (
                <span>Sign In</span>
              )}
            </Button>
          </form>

          {/* Security Notice */}
          
        </CardContent>
      </Card>

      {/* Footer */}
      <div className="absolute bottom-4 left-0 right-0 text-center">
        <p className="text-xs text-muted-foreground/50">
          AI-IDS v2.4.1 | System Status:{' '}
          <span className="text-green-500">Online</span>
        </p>
      </div>

      {/* Animations */}
      <style jsx>{`
        @keyframes float {
          0%,
          100% {
            transform: translateY(0) translateX(0);
            opacity: 0.3;
          }

          50% {
            transform: translateY(-20px) translateX(10px);
            opacity: 0.6;
          }
        }

        @keyframes scan-line {
          0% {
            transform: translateY(-100vh);
          }

          100% {
            transform: translateY(100vh);
          }
        }
      `}</style>
    </div>
  )
}