import { useMutation } from '@tanstack/react-query'
import { useAuthStore } from '../store/authStore'
import { authAPI } from '../api/auth'
import { useUiStore } from '../store/uiStore'

export const useAuth = () => {
  const { setAuth, logout } = useAuthStore()
  const { addToast } = useUiStore()

  const registerMutation = useMutation({
    mutationFn: (data: { email: string; username: string; password: string }) =>
      authAPI.register(data.email, data.username, data.password),
    onSuccess: (data) => {
      setAuth(data.user, data.token)
      addToast('Registration successful!', 'success')
    },
    onError: (error: any) => {
      addToast(error.response?.data?.error || 'Registration failed', 'error')
    },
  })

  const loginMutation = useMutation({
    mutationFn: (data: { email: string; password: string }) =>
      authAPI.login(data.email, data.password),
    onSuccess: (data) => {
      setAuth(data.user, data.token)
      addToast('Login successful!', 'success')
    },
    onError: (error: any) => {
      addToast(error.response?.data?.error || 'Login failed', 'error')
    },
  })

  const logoutMutation = useMutation({
    mutationFn: () => authAPI.logout(),
    onSuccess: () => {
      logout()
      addToast('Logged out successfully', 'success')
    },
  })

  return {
    register: registerMutation.mutate,
    isRegistering: registerMutation.isPending,
    login: loginMutation.mutate,
    isLogging: loginMutation.isPending,
    logout: logoutMutation.mutate,
    isLoggingOut: logoutMutation.isPending,
  }
}
