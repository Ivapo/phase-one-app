import apiClient from './client'
import { AuthResponse } from '../types'
import { User } from '../types'

export const authAPI = {
  register: async (email: string, username: string, password: string) => {
    const response = await apiClient.post<AuthResponse>('/auth/register', {
      email,
      username,
      password,
    })
    return response.data
  },

  login: async (email: string, password: string) => {
    const response = await apiClient.post<AuthResponse>('/auth/login', {
      email,
      password,
    })
    return response.data
  },

  logout: async () => {
    await apiClient.post('/auth/logout')
  },

  /** Fetch current user using stored JWT token */
  getMe: async () => {
    const response = await apiClient.get<User>('/auth/me')
    return response.data
  },
}
