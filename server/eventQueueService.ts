import { createChildLogger } from "./logger";
import { randomBytes } from "crypto";
const queueLog = createChildLogger("queue");
/**
 * Enterprise Event Queue Service
 * Handles 500K+ events per second with:
 * - Priority lanes (critical, high, medium, low)
 * - Back-pressure handling
 * - Batch processing
 * - Dead letter queue
 * - Circuit breaker pattern
 */

export type EventPriority = 'critical' | 'high' | 'medium' | 'low';

export interface QueuedEvent {
  id: string;
  tenantId: string;
  type: 'log' | 'alert' | 'threat' | 'ioc' | 'offense';
  priority: EventPriority;
  payload: any;
  timestamp: number;
  retryCount: number;
  maxRetries: number;
}

interface QueueStats {
  totalEnqueued: number;
  totalProcessed: number;
  totalFailed: number;
  criticalQueueSize: number;
  highQueueSize: number;
  mediumQueueSize: number;
  lowQueueSize: number;
  eventsPerSecond: number;
  avgProcessingTime: number;
  backPressureActive: boolean;
}

interface ProcessorCallback {
  (events: QueuedEvent[]): Promise<{ success: boolean; failedIds?: string[] }>;
}

export class EventQueueService {
  private static instance: EventQueueService;
  
  // In-memory queues (would be Redis in production)
  private queues: Map<EventPriority, QueuedEvent[]> = new Map();
  private deadLetterQueue: QueuedEvent[] = [];
  private processingBatch: Set<string> = new Set();
  // One processor per lane: the interval fired again while the previous
  // batch was still awaiting the DB, stacking concurrent processors.
  private laneBusy: Set<EventPriority> = new Set();
  
  // Configuration
  private readonly config = {
    batchSize: {
      critical: 100,
      high: 250,
      medium: 500,
      low: 1000
    },
    maxQueueSize: {
      critical: 100000,
      high: 250000,
      medium: 500000,
      low: 1000000
    },
    processingInterval: {
      critical: 10,   // 10ms - immediate
      high: 50,       // 50ms
      medium: 100,    // 100ms
      low: 500        // 500ms
    },
    backPressureThreshold: 0.8, // 80% capacity triggers back-pressure
    circuitBreakerThreshold: 10, // 10 consecutive failures opens circuit
    circuitBreakerResetTime: 30000, // 30 seconds
    // Every priority queue above is capacity-bounded; the dead-letter queue must
    // be too. It holds each event's full raw payload across ALL tenants, and it
    // grows on two unbounded paths (no-processor events, retry-exhausted events).
    // A sustained downstream outage or a flood of events whose type has no
    // registered processor would otherwise grow it until the shared pipeline OOMs.
    maxDeadLetterSize: 10000
  };
  
  // Metrics
  private stats: QueueStats = {
    totalEnqueued: 0,
    totalProcessed: 0,
    totalFailed: 0,
    criticalQueueSize: 0,
    highQueueSize: 0,
    mediumQueueSize: 0,
    lowQueueSize: 0,
    eventsPerSecond: 0,
    avgProcessingTime: 0,
    backPressureActive: false
  };
  
  // Circuit breaker state
  private circuitBreaker = {
    failures: 0,
    isOpen: false,
    lastFailure: 0,
    openedAt: 0
  };
  
  // Metrics tracking
  private recentEvents: number[] = [];
  private processingTimes: number[] = [];
  
  // Processors
  private processors: Map<string, ProcessorCallback> = new Map();
  private processingIntervals: Map<EventPriority, NodeJS.Timeout> = new Map();
  private metricsInterval: NodeJS.Timeout | null = null;

  private constructor() {
    this.queues.set('critical', []);
    this.queues.set('high', []);
    this.queues.set('medium', []);
    this.queues.set('low', []);

    // Start metrics collector — handle stored so it is cleared on shutdown
    this.metricsInterval = setInterval(() => this.updateMetrics(), 1000);
    if (this.metricsInterval.unref) this.metricsInterval.unref();
  }
  
  static getInstance(): EventQueueService {
    if (!EventQueueService.instance) {
      EventQueueService.instance = new EventQueueService();
    }
    return EventQueueService.instance;
  }
  
  /**
   * Enqueue an event with priority
   */
  enqueue(event: Omit<QueuedEvent, 'id' | 'timestamp' | 'retryCount'>): { 
    success: boolean; 
    eventId?: string; 
    backPressure?: boolean;
    dropped?: boolean;
  } {
    const priority = event.priority;
    const queue = this.queues.get(priority)!;
    const maxSize = this.config.maxQueueSize[priority];
    
    // Check capacity
    if (queue.length >= maxSize) {
      if (priority === 'critical') {
        // The critical lane must stay bounded like every other lane. The old
        // code dropped an unrelated LOW event and then FELL THROUGH to push onto
        // the still-full critical queue — so critical had no effective cap (a
        // sustained burst grew it without bound → OOM) AND a low event was shed
        // for a slot that was never used. Instead, evict the OLDEST critical
        // event to admit the newest (freshest detections win) and keep memory
        // bounded at maxSize.
        queue.shift();
        this.stats.totalFailed++;
      } else {
        this.stats.totalFailed++;
        return { success: false, dropped: true };
      }
    }
    
    const queuedEvent: QueuedEvent = {
      ...event,
      id: this.generateEventId(),
      timestamp: Date.now(),
      retryCount: 0,
      maxRetries: event.maxRetries || 3
    };
    
    queue.push(queuedEvent);
    this.stats.totalEnqueued++;
    this.recentEvents.push(Date.now());
    
    // Check back-pressure
    const utilization = queue.length / maxSize;
    const backPressure = utilization >= this.config.backPressureThreshold;
    
    if (backPressure && !this.stats.backPressureActive) {
      this.stats.backPressureActive = true;
      queueLog.warn(`[EventQueue] Back-pressure activated for ${priority} queue (${(utilization * 100).toFixed(1)}% full)`);
    }
    
    return { success: true, eventId: queuedEvent.id, backPressure };
  }
  
  /**
   * Enqueue multiple events (optimized for bulk ingestion)
   */
  enqueueBatch(events: Array<Omit<QueuedEvent, 'id' | 'timestamp' | 'retryCount'>>): {
    success: number;
    failed: number;
    backPressure: boolean;
  } {
    let success = 0;
    let failed = 0;
    let backPressure = false;
    
    for (const event of events) {
      const result = this.enqueue(event);
      if (result.success) {
        success++;
        if (result.backPressure) backPressure = true;
      } else {
        failed++;
      }
    }
    
    return { success, failed, backPressure };
  }
  
  /**
   * Register a processor for event types
   */
  registerProcessor(eventType: string, callback: ProcessorCallback): void {
    this.processors.set(eventType, callback);
  }
  
  /**
   * Start processing queues
   */
  startProcessing(): void {
    const priorities: EventPriority[] = ['critical', 'high', 'medium', 'low'];
    
    for (const priority of priorities) {
      const interval = setInterval(() => {
        if (this.laneBusy.has(priority)) return;
        this.laneBusy.add(priority);
        this.processQueue(priority).catch(() => {}).finally(() => this.laneBusy.delete(priority));
      }, this.config.processingInterval[priority]);
      if (interval.unref) interval.unref();
      this.processingIntervals.set(priority, interval);
    }
    
    queueLog.info('[EventQueue] Processing started for all priority lanes');
  }
  
  /**
   * Stop processing
   */
  stopProcessing(): void {
    for (const interval of this.processingIntervals.values()) {
      clearInterval(interval);
    }
    this.processingIntervals.clear();
    if (this.metricsInterval !== null) {
      clearInterval(this.metricsInterval);
      this.metricsInterval = null;
    }
    queueLog.info('[EventQueue] Processing stopped');
  }
  
  /**
   * Process a priority queue
   */
  private async processQueue(priority: EventPriority): Promise<void> {
    // Check circuit breaker
    if (this.circuitBreaker.isOpen) {
      if (Date.now() - this.circuitBreaker.openedAt > this.config.circuitBreakerResetTime) {
        this.circuitBreaker.isOpen = false;
        this.circuitBreaker.failures = 0;
        queueLog.info('[EventQueue] Circuit breaker reset');
      } else {
        return; // Skip processing while circuit is open
      }
    }
    
    const queue = this.queues.get(priority)!;
    if (queue.length === 0) return;
    
    const batchSize = this.config.batchSize[priority];
    const batch = queue.splice(0, batchSize);
    
    // Mark as processing
    for (const event of batch) {
      this.processingBatch.add(event.id);
    }
    
    const startTime = Date.now();
    
    try {
      // Group by event type
      const groupedEvents = new Map<string, QueuedEvent[]>();
      for (const event of batch) {
        const existing = groupedEvents.get(event.type) || [];
        existing.push(event);
        groupedEvents.set(event.type, existing);
      }
      
      // Process each group
      const failedEvents: QueuedEvent[] = [];
      
      for (const [eventType, events] of groupedEvents) {
        const processor = this.processors.get(eventType);
        
        if (processor) {
          try {
            const result = await processor(events);
            
            if (!result.success) {
              // failedIds enumerates a PARTIAL failure; its ABSENCE on a
              // !success result means the WHOLE batch failed (e.g. downstream
              // down). The old `&& result.failedIds` guard skipped the body in
              // that case, so a whole-batch failure re-queued nothing — the
              // events (already spliced out of the live queue) were lost, never
              // retried or dead-lettered, counted as processed, and the circuit
              // breaker was reset as if it had succeeded. Treat missing failedIds
              // as "all events failed".
              const failed = result.failedIds
                ? events.filter(e => result.failedIds!.includes(e.id))
                : events;
              failedEvents.push(...failed);
              this.handleProcessorFailure();
            } else {
              this.circuitBreaker.failures = 0; // Reset only on real success
            }
          } catch (error) {
            queueLog.error(`[EventQueue] Processor error for ${eventType}: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
            failedEvents.push(...events);
            this.handleProcessorFailure();
          }
        } else {
          // No processor - send to dead letter queue
          queueLog.warn(`[EventQueue] No processor for event type: ${eventType}`);
          this.pushDeadLetter(...events);
        }
      }

      // Handle failed events
      for (const event of failedEvents) {
        if (event.retryCount < event.maxRetries) {
          event.retryCount++;
          queue.push(event); // Re-queue for retry
        } else {
          this.pushDeadLetter(event);
          this.stats.totalFailed++;
        }
      }
      
      this.stats.totalProcessed += batch.length - failedEvents.length;
      
    } finally {
      // Remove from processing set
      for (const event of batch) {
        this.processingBatch.delete(event.id);
      }
      
      // Track processing time
      const processingTime = Date.now() - startTime;
      this.processingTimes.push(processingTime);
      if (this.processingTimes.length > 100) {
        this.processingTimes.shift();
      }
    }
  }
  
  /**
   * Append to the dead-letter queue with a hard size cap (drop-oldest ring
   * buffer). Prevents unbounded memory growth when many events have no
   * processor or exhaust their retries during a downstream outage. Evicted
   * events are counted as failed so the metric still reflects the loss.
   */
  private pushDeadLetter(...events: QueuedEvent[]): void {
    for (const event of events) {
      this.deadLetterQueue.push(event);
      if (this.deadLetterQueue.length > this.config.maxDeadLetterSize) {
        this.deadLetterQueue.shift(); // drop oldest
        this.stats.totalFailed++;
      }
    }
  }

  /**
   * Handle processor failure (circuit breaker)
   */
  private handleProcessorFailure(): void {
    this.circuitBreaker.failures++;
    this.circuitBreaker.lastFailure = Date.now();
    
    if (this.circuitBreaker.failures >= this.config.circuitBreakerThreshold) {
      this.circuitBreaker.isOpen = true;
      this.circuitBreaker.openedAt = Date.now();
      queueLog.error('[EventQueue] Circuit breaker opened due to consecutive failures');
    }
  }
  
  /**
   * Update metrics
   */
  private updateMetrics(): void {
    const now = Date.now();
    const oneSecondAgo = now - 1000;
    
    // Calculate EPS
    this.recentEvents = this.recentEvents.filter(ts => ts > oneSecondAgo);
    this.stats.eventsPerSecond = this.recentEvents.length;
    
    // Calculate average processing time
    if (this.processingTimes.length > 0) {
      this.stats.avgProcessingTime = 
        this.processingTimes.reduce((a, b) => a + b, 0) / this.processingTimes.length;
    }
    
    // Update queue sizes
    this.stats.criticalQueueSize = this.queues.get('critical')!.length;
    this.stats.highQueueSize = this.queues.get('high')!.length;
    this.stats.mediumQueueSize = this.queues.get('medium')!.length;
    this.stats.lowQueueSize = this.queues.get('low')!.length;
    
    // Check if back-pressure can be released
    const totalCapacity = 
      this.stats.criticalQueueSize / this.config.maxQueueSize.critical +
      this.stats.highQueueSize / this.config.maxQueueSize.high +
      this.stats.mediumQueueSize / this.config.maxQueueSize.medium +
      this.stats.lowQueueSize / this.config.maxQueueSize.low;
    
    if (totalCapacity / 4 < this.config.backPressureThreshold * 0.5) {
      if (this.stats.backPressureActive) {
        this.stats.backPressureActive = false;
        queueLog.info('[EventQueue] Back-pressure released');
      }
    }
  }
  
  /**
   * Get current statistics
   */
  getStats(): QueueStats & { 
    deadLetterQueueSize: number;
    circuitBreakerOpen: boolean;
    processingCount: number;
  } {
    return {
      ...this.stats,
      deadLetterQueueSize: this.deadLetterQueue.length,
      circuitBreakerOpen: this.circuitBreaker.isOpen,
      processingCount: this.processingBatch.size
    };
  }
  
  /**
   * Get dead letter queue contents
   */
  // tenantId scopes the result to a single tenant (multi-tenant isolation — the
  // dead-letter queue is a process-global array carrying every tenant's raw
  // payloads). Pass null/undefined ONLY for a superadmin cross-tenant view.
  getDeadLetterQueue(limit = 100, tenantId?: string | null): QueuedEvent[] {
    const src = tenantId ? this.deadLetterQueue.filter(e => e.tenantId === tenantId) : this.deadLetterQueue;
    return src.slice(0, limit);
  }

  /**
   * Retry dead letter queue events. tenantId scopes which events may be acted on
   * (an admin can only retry their OWN tenant's events); null = superadmin/all.
   */
  retryDeadLetter(eventIds?: string[], tenantId?: string | null): number {
    let retried = 0;
    const owned = (e: QueuedEvent) => !tenantId || e.tenantId === tenantId;

    if (eventIds) {
      for (const id of eventIds) {
        const index = this.deadLetterQueue.findIndex(e => e.id === id && owned(e));
        if (index !== -1) {
          const event = this.deadLetterQueue.splice(index, 1)[0];
          event.retryCount = 0;
          this.enqueue(event);
          retried++;
        }
      }
    } else {
      // Retry all (that the caller owns).
      for (let i = this.deadLetterQueue.length - 1; i >= 0; i--) {
        if (!owned(this.deadLetterQueue[i])) continue;
        const event = this.deadLetterQueue.splice(i, 1)[0];
        event.retryCount = 0;
        this.enqueue(event);
        retried++;
      }
    }
    
    return retried;
  }
  
  /**
   * Flush all queues (for shutdown)
   */
  async flush(): Promise<{ processed: number; remaining: number }> {
    this.stopProcessing();
    
    let processed = 0;
    const priorities: EventPriority[] = ['critical', 'high', 'medium', 'low'];

    for (const priority of priorities) {
      const queue = this.queues.get(priority)!;
      while (queue.length > 0) {
        const before = queue.length;
        await this.processQueue(priority);
        // processQueue can return WITHOUT draining — most importantly when the
        // circuit breaker is open (it early-returns), but also if every event
        // in the batch fails and is re-queued for retry. Without a progress
        // check this loop spins forever (and, since each iteration only awaits
        // an already-resolved promise, it starves the event loop so timers
        // never fire) — hanging shutdown, which is exactly when the breaker is
        // likely open. Stop when a pass makes no progress and let the caller
        // see the undrained `remaining` count.
        if (queue.length >= before) break;
        processed += before - queue.length;
      }
    }
    
    const remaining = 
      this.queues.get('critical')!.length +
      this.queues.get('high')!.length +
      this.queues.get('medium')!.length +
      this.queues.get('low')!.length;
    
    return { processed, remaining };
  }
  
  /**
   * Generate unique event ID
   */
  private generateEventId(): string {
    return `evt_${Date.now().toString(36)}_${randomBytes(4).toString("hex")}`;
  }
  
  /**
   * Determine priority based on event content
   */
  static determinePriority(event: { 
    severity?: string; 
    threatScore?: number;
    type?: string;
  }): EventPriority {
    // By threat score
    if (event.threatScore !== undefined) {
      if (event.threatScore >= 9) return 'critical';
      if (event.threatScore >= 7) return 'high';
      if (event.threatScore >= 4) return 'medium';
      return 'low';
    }
    
    // By severity
    if (event.severity) {
      switch (event.severity.toLowerCase()) {
        case 'critical': return 'critical';
        case 'high': return 'high';
        case 'medium': return 'medium';
        case 'low': 
        default: return 'low';
      }
    }
    
    // By type
    if (event.type) {
      switch (event.type) {
        case 'threat':
        case 'offense': return 'high';
        case 'alert': return 'medium';
        default: return 'low';
      }
    }
    
    return 'low';
  }
}

export const eventQueue = EventQueueService.getInstance();
