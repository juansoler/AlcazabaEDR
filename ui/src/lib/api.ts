// ============================================
// CLIENTE API
// Centraliza las llamadas al backend e inyecta
// la API key en todas las peticiones.
// ============================================

export const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080/api/v1';
export const API_KEY = process.env.NEXT_PUBLIC_API_KEY || '';

/** Fetch con autenticación: añade el header X-API-Key a todas las peticiones. */
export async function apiFetch(path: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  if (API_KEY) {
    headers.set('X-API-Key', API_KEY);
  }
  return fetch(`${API_URL}${path}`, { ...options, headers });
}

/** Fetch a rutas relativas /api/v1 (proxy de Next.js) con API key. */
export async function apiFetchRelative(path: string, options: RequestInit = {}): Promise<Response> {
  const headers = new Headers(options.headers);
  if (API_KEY) {
    headers.set('X-API-Key', API_KEY);
  }
  return fetch(`/api/v1${path}`, { ...options, headers });
}
