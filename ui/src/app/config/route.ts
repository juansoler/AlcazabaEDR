import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

/**
 * Runtime configuration endpoint for container deployments (e.g. GHCR images).
 * Allows the prebuilt Next.js image to read API URL, WebSocket URL, and API key
 * from runtime environment variables instead of baking them at build time.
 */
export function GET() {
  return NextResponse.json(
    {
      apiUrl: process.env.SENTINEL_API_URL || process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080/api/v1',
      wsUrl: process.env.SENTINEL_WS_URL || process.env.NEXT_PUBLIC_WS_URL || 'ws://localhost:8080/api/v1/ws',
      apiKey: process.env.SENTINEL_API_KEY || process.env.NEXT_PUBLIC_API_KEY || '',
      version: process.env.SENTINEL_VERSION || process.env.NEXT_PUBLIC_UI_VERSION || '',
    },
    {
      headers: {
        'Cache-Control': 'no-store',
      },
    }
  );
}
