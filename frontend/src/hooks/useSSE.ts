import { useEffect, useRef, useState } from 'react';

export type SSEEventType =
  | 'ATTACK_DETECTED'
  | 'ATTACK_STAGE_UPDATE'
  | 'REMEDIATION_COMPLETE'
  | 'SYSTEM_RESET';

export interface SSEPayload {
  event: SSEEventType;
  timestamp: string;
  data: Record<string, any>;
}

export function useSSE(
  endpoint: string,
  onEvent: (payload: SSEPayload) => void
) {
  const [isConnected, setIsConnected] = useState<boolean>(false);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    let evtSource: EventSource | null = null;
    let reconnectTimeout: ReturnType<typeof setTimeout> | null = null;

    function connect() {
      try {
        evtSource = new EventSource(endpoint);

        evtSource.onopen = () => {
          setIsConnected(true);
        };

        // Standard Message Fallback
        evtSource.onmessage = (e: MessageEvent) => {
          try {
            const parsed = JSON.parse(e.data);
            onEventRef.current({
              event: (parsed.event || 'ATTACK_STAGE_UPDATE') as SSEEventType,
              timestamp: parsed.timestamp || new Date().toISOString(),
              data: parsed.data || parsed,
            });
          } catch (err) {
            console.error('[SSE] Failed to parse message event:', err);
          }
        };

        // Real-Time CLI Attack Stage Progressions (sts, iam, s3)
        evtSource.addEventListener('ATTACK_STAGE_UPDATE', (e: MessageEvent) => {
          try {
            const parsed = JSON.parse(e.data);
            onEventRef.current({
              event: 'ATTACK_STAGE_UPDATE',
              timestamp: parsed.timestamp || new Date().toISOString(),
              data: parsed.data || parsed,
            });
          } catch (err) {
            console.error('[SSE] Failed to parse ATTACK_STAGE_UPDATE event:', err);
          }
        });

        evtSource.addEventListener('ATTACK_DETECTED', (e: MessageEvent) => {
          try {
            const parsed = JSON.parse(e.data);
            onEventRef.current({
              event: 'ATTACK_DETECTED',
              timestamp: parsed.timestamp || new Date().toISOString(),
              data: parsed.data || parsed,
            });
          } catch (err) {
            console.error('[SSE] Failed to parse ATTACK_DETECTED event:', err);
          }
        });

        evtSource.addEventListener('REMEDIATION_COMPLETE', (e: MessageEvent) => {
          try {
            const parsed = JSON.parse(e.data);
            onEventRef.current({
              event: 'REMEDIATION_COMPLETE',
              timestamp: parsed.timestamp || new Date().toISOString(),
              data: parsed.data || parsed,
            });
          } catch (err) {
            console.error('[SSE] Failed to parse REMEDIATION_COMPLETE event:', err);
          }
        });

        evtSource.addEventListener('SYSTEM_RESET', (e: MessageEvent) => {
          try {
            const parsed = JSON.parse(e.data);
            onEventRef.current({
              event: 'SYSTEM_RESET',
              timestamp: parsed.timestamp || new Date().toISOString(),
              data: parsed.data || parsed,
            });
          } catch (err) {
            console.error('[SSE] Failed to parse SYSTEM_RESET event:', err);
          }
        });

        evtSource.onerror = () => {
          setIsConnected(false);
          if (evtSource) {
            evtSource.close();
            evtSource = null;
          }
          reconnectTimeout = setTimeout(connect, 2000);
        };
      } catch (err) {
        setIsConnected(false);
        reconnectTimeout = setTimeout(connect, 3000);
      }
    }

    connect();

    return () => {
      if (evtSource) {
        evtSource.close();
      }
      if (reconnectTimeout) {
        clearTimeout(reconnectTimeout);
      }
    };
  }, [endpoint]);

  return { isConnected };
}
