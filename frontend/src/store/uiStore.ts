import { create } from 'zustand'

interface Toast {
  id: string
  message: string
  type: 'success' | 'error' | 'info' | 'warning'
  duration?: number
}

interface UiStore {
  toasts: Toast[]
  isLoading: boolean
  showModal: boolean
  modalContent: string
  addToast: (message: string, type: Toast['type'], duration?: number) => void
  removeToast: (id: string) => void
  clearToasts: () => void
  setLoading: (loading: boolean) => void
  setShowModal: (show: boolean) => void
  setModalContent: (content: string) => void
}

export const useUiStore = create<UiStore>((set) => ({
  toasts: [],
  isLoading: false,
  showModal: false,
  modalContent: '',

  addToast: (message: string, type: Toast['type'], duration = 3000) =>
    set((state) => {
      const id = `${Date.now()}`
      const newToast = { id, message, type, duration }
      setTimeout(() => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })), duration)
      return { toasts: [...state.toasts, newToast] }
    }),

  removeToast: (id: string) =>
    set((state) => ({
      toasts: state.toasts.filter((t) => t.id !== id),
    })),

  clearToasts: () => set({ toasts: [] }),
  setLoading: (loading: boolean) => set({ isLoading: loading }),
  setShowModal: (show: boolean) => set({ showModal: show }),
  setModalContent: (content: string) => set({ modalContent: content }),
}))
