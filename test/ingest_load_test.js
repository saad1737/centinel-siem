import ws from 'k6/ws';
import { check } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';

/*
 * Centinel SIEM — WebSocket Batch Ingestion Load Test (k6/ws)
 *
 * Measures sustained flagged-log ingestion throughput (DB writes/sec) against
 * ws://127.0.0.1:8765/ws/ingest using the exact Stop-and-Wait "ACK" protocol
 * and final "FLUSH" commit barrier.
 *
 * Environment variables:
 *   WS_URL           WebSocket endpoint (default: ws://127.0.0.1:8765/ws/ingest)
 *   VUS              Concurrent WebSocket producers (default: 4)
 *   DURATION_SEC     Blast duration per VU in seconds before FLUSH (default: 20)
 *   LINES_PER_FRAME  Flagged NDJSON lines per WS frame (default: 20, ~3.6 KB;
 *                    must stay <= 4000 bytes so k6/ws gorilla/websocket does not
 *                    fragment frames across FIN=0 + continuation opcode=0)
 */

const WS_URL = __ENV.WS_URL || 'ws://127.0.0.1:8765/ws/ingest';
const VUS = Math.max(1, parseInt(__ENV.VUS || '4', 10));
const DURATION_SEC = Math.max(2, parseInt(__ENV.DURATION_SEC || '20', 10));
const LINES_PER_FRAME = Math.max(1, parseInt(__ENV.LINES_PER_FRAME || '20', 10));

// Custom metrics
const logsShipped = new Counter('centinel_logs_shipped');
const framesAcked = new Counter('centinel_frames_acked');
const busyRetries = new Counter('centinel_busy_retries');
const wsErrors = new Counter('centinel_ws_errors');
const wsConnectRate = new Rate('centinel_ws_connect_success');
const ackValidRate = new Rate('centinel_ack_valid');
const wsAckDuration = new Trend('centinel_ws_ack_duration', true);
const flushAckDuration = new Trend('centinel_flush_ack_duration', true);

export const options = {
    scenarios: {
        ws_batch_ingest: {
            executor: 'per-vu-iterations',
            vus: VUS,
            iterations: 1,
            maxDuration: `${DURATION_SEC + 30}s`,
        },
    },
    thresholds: {
        centinel_ws_connect_success: ['rate==1'],
        centinel_ack_valid: ['rate==1'],
        centinel_ws_errors: ['count==0'],
    },
};

// Pre-build a 100%-flagged NDJSON frame once at init time (zero hot-loop JSON overhead)
function buildFlaggedFrame(linesCount) {
    const baseTs = Math.floor(Date.now() / 1000);
    const lines = [];

    for (let i = 0; i < linesCount; i++) {
        const mod = i % 3;
        const octet = (i % 250) + 1;
        let file;
        let msg;

        if (mod === 0) {
            // Matches flag_engine.c: ssh_failed_password (FLAG_SSH_BF)
            file = '/var/log/auth.log';
            msg = `Dec 31 17:15:00 centinel-srv sshd[${40000 + i}]: Failed password for invalid user admin from 203.0.113.${octet} port ${50000 + i} ssh2`;
        } else if (mod === 1) {
            // Matches flag_engine.c: web_sqli (FLAG_WEB_ATTACK)
            file = '/var/log/nginx/access.log';
            msg = `Dec 31 17:15:00 centinel-srv nginx[${41000 + i}]: 198.51.100.${octet} - - [31/Dec/2026:17:15:00 +0600] "GET /login?id=1 union select 1 HTTP/1.1" 403 162`;
        } else {
            // Matches flag_engine.c: sudo_dangerous_cmd (FLAG_SUDO_ABUSE, no IP -> SQL NULL)
            file = '/var/log/auth.log';
            msg = `Dec 31 17:15:00 centinel-srv sudo: dev_intern : TTY=pts/0 ; PWD=/home/dev_intern ; USER=root ; COMMAND=/bin/bash`;
        }

        lines.push(JSON.stringify({ ts: baseTs, file, msg }));
    }

    const payload = lines.join('\n') + '\n';
    // k6/ws uses gorilla/websocket with a 4096-byte write buffer; payloads > 4096 bytes
    // get split into fragmented frames (FIN=0 + opcode=0) which CWEB does not reassemble.
    if (payload.length > 4000) {
        throw new Error(
            `Pre-built frame is ${payload.length} bytes (> 4000-byte single-frame limit for k6/ws). ` +
            `Lower LINES_PER_FRAME (currently ${linesCount}; max ~22).`
        );
    }
    return payload;
}

const FRAME_PAYLOAD = buildFlaggedFrame(LINES_PER_FRAME);

export default function () {
    let connected = false;

    const res = ws.connect(WS_URL, null, function (socket) {
        let startMs = 0;
        let lastSendMs = 0;
        let flushing = false;
        let closed = false;

        socket.on('open', function () {
            connected = true;
            startMs = Date.now();
            lastSendMs = startMs;
            socket.send(FRAME_PAYLOAD);
        });

        socket.on('message', function (msg) {
            const nowMs = Date.now();
            const rtt = nowMs - lastSendMs;

            if (msg === 'BUSY') {
                ackValidRate.add(true);
                busyRetries.add(1);
                // Back off 5ms and resend the exact same frame (or FLUSH) without dropping logs
                socket.setTimeout(function () {
                    if (!closed) {
                        lastSendMs = Date.now();
                        socket.send(flushing ? 'FLUSH' : FRAME_PAYLOAD);
                    }
                }, 5);
                return;
            }

            wsAckDuration.add(rtt);

            const isAck = msg === 'ACK';
            ackValidRate.add(isAck);

            if (flushing) {
                flushAckDuration.add(rtt);
                closed = true;
                socket.close();
                return;
            }

            framesAcked.add(1);
            logsShipped.add(LINES_PER_FRAME);

            if (nowMs - startMs < DURATION_SEC * 1000) {
                lastSendMs = Date.now();
                socket.send(FRAME_PAYLOAD);
            } else {
                flushing = true;
                lastSendMs = Date.now();
                socket.send('FLUSH');
            }
        });

        socket.on('error', function (e) {
            wsErrors.add(1);
            console.error(`[VU ${__VU}] WebSocket error: ${e.error()}`);
        });

        // Safety deadline: force flush if stuck, hard close if server dies
        socket.setTimeout(function () {
            if (!flushing && !closed) {
                flushing = true;
                lastSendMs = Date.now();
                socket.send('FLUSH');
            }
        }, (DURATION_SEC + 5) * 1000);

        socket.setTimeout(function () {
            if (!closed) {
                wsErrors.add(1);
                socket.close();
            }
        }, (DURATION_SEC + 15) * 1000);
    });

    const ok = check(res, {
        'ws handshake upgraded (101)': r => r && r.status === 101 && connected,
    });
    wsConnectRate.add(ok);
}
