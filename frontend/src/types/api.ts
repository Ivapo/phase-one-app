export interface User {
  id: string
  email: string
  username: string
  created_at: string
}

export interface AuthResponse {
  user: User
  token: string
}

export interface ApiError {
  error: string
  status: number
}
