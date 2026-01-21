import { create } from 'zustand'
import { User } from '../types'
import { authAPI } from '../api/auth'

interface AuthStore {
  user: User | null
  token: string | null
  isAuthenticated: boolean
  isInitializing: boolean
  setAuth: (user: User, token: string) => void
  logout: () => void
  setUser: (user: User) => void
  initialize: () => Promise<void>
}

/** Helper to safely parse JSON from localStorage */
const getStoredUser = (): User | null => {
  try {
    const stored = localStorage.getItem('user')
    return stored ? JSON.parse(stored) : null
  } catch {
    return null
  }
}

export const useAuthStore = create<AuthStore>((set, get) => ({
  user: getStoredUser(),
  token: localStorage.getItem('token'),
  isAuthenticated: !!localStorage.getItem('token'),
  isInitializing: !!localStorage.getItem('token'), // Start initializing if we have a token

  setAuth: (user: User, token: string) => {
    localStorage.setItem('token', token)
    localStorage.setItem('user', JSON.stringify(user))
    set({ user, token, isAuthenticated: true, isInitializing: false })
  },

  logout: () => {
    localStorage.removeItem('token')
    localStorage.removeItem('user')
    set({ user: null, token: null, isAuthenticated: false, isInitializing: false })
  },

  setUser: (user: User) => {
    localStorage.setItem('user', JSON.stringify(user))
    set({ user })
  },

  /** Validate stored token by fetching current user from API */
  initialize: async () => {
    const token = get().token

    // No token, nothing to initialize
    if (!token) {
      set({ isInitializing: false })
      return
    }

    try {
      // Validate token by fetching current user
      const user = await authAPI.getMe()
      localStorage.setItem('user', JSON.stringify(user))
      set({ user, isAuthenticated: true, isInitializing: false })
    } catch {
      // Token is invalid or expired - clear auth state
      localStorage.removeItem('token')
      localStorage.removeItem('user')
      set({ user: null, token: null, isAuthenticated: false, isInitializing: false })
    }
  },
}))
