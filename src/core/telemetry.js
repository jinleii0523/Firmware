import crypto from 'node:crypto';

/**
 * Lightweight OpenTelemetry-compatible tracer & metrics collector.
 * Produces W3C TraceContext IDs, nested spans, stage latencies, and OTLP-shaped exports.
 */
export class TelemetryRecorder {
  constructor({ serviceName = 'unit42-firmwarex', onSpanEnd = null } = {}) {
    this.serviceName = serviceName;
    this.onSpanEnd = onSpanEnd;
    this.spans = [];
    this.metrics = {
      stages_executed: 0,
      findings_emitted: 0,
      secrets_redacted: 0,
      egress_blocks: 0,
      quota_terminations: 0,
    };
  }

  newTraceId() {
    return crypto.randomBytes(16).toString('hex');
  }

  newSpanId() {
    return crypto.randomBytes(8).toString('hex');
  }

  startSpan(name, { traceId, parentSpanId = null, jobId = null, firmwareId = null, attributes = {} } = {}) {
    const tId = traceId || this.newTraceId();
    const spanId = this.newSpanId();
    const startNs = process.hrtime.bigint();
    const startedAt = new Date().toISOString();

    const span = {
      trace_id: tId,
      span_id: spanId,
      parent_span_id: parentSpanId,
      traceparent: `00-${tId}-${spanId}-01`,
      job_id: jobId,
      firmware_id: firmwareId,
      service_name: this.serviceName,
      name,
      status: 'UNSET',
      started_at: startedAt,
      ended_at: null,
      duration_ms: 0,
      attributes: { ...attributes },
      events: [],
    };

    return {
      span,
      addEvent: (eventName, attrs = {}) => {
        span.events.push({
          name: eventName,
          timestamp: new Date().toISOString(),
          attributes: attrs,
        });
      },
      setAttributes: (attrs = {}) => {
        Object.assign(span.attributes, attrs);
      },
      end: (status = 'OK', errorMsg = null) => {
        const endNs = process.hrtime.bigint();
        span.ended_at = new Date().toISOString();
        span.duration_ms = Number(((endNs - startNs) * 100n) / 1_000_000n) / 100;
        span.status = status;
        if (errorMsg) {
          span.attributes['error.message'] = errorMsg;
        }
        this.metrics.stages_executed += 1;
        this.spans.push(span);
        if (this.onSpanEnd) {
          this.onSpanEnd(span);
        }
        return span;
      },
    };
  }

  incrementMetric(name, by = 1) {
    if (Object.hasOwn(this.metrics, name)) {
      this.metrics[name] += by;
    } else {
      this.metrics[name] = by;
    }
  }

  toOTLP() {
    return {
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: this.serviceName } },
              { key: 'service.namespace', value: { stringValue: 'unit42' } },
            ],
          },
          scopeSpans: [
            {
              scope: { name: 'firmwarex.pipeline', version: '1.0.0' },
              spans: this.spans.map((s) => ({
                traceId: s.trace_id,
                spanId: s.span_id,
                parentSpanId: s.parent_span_id || '',
                name: s.name,
                startTimeUnixNano: String(Date.parse(s.started_at) * 1_000_000),
                endTimeUnixNano: String(Date.parse(s.ended_at || s.started_at) * 1_000_000),
                status: { code: s.status === 'ERROR' ? 2 : 1 },
                attributes: Object.entries(s.attributes).map(([k, v]) => ({
                  key: k,
                  value: { stringValue: String(v) },
                })),
              })),
            },
          ],
        },
      ],
    };
  }
}
